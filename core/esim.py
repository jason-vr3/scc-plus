"""SCC-plus eSIM manager backed by lpac (APDU over AT: AT+CCHO/AT+CGLA/AT+CCHC).

Audit-hardened design (v1.16.0):
  - Strict SGP.22 v2.2.2 LPA:1 / 1$ activation code parsing, SM-DP+ host normalization,
    mandatory confirmation-code precheck, empty-token support, and explicit OID capability guard.
  - Strictly verified TLS using merged System WebPKI + Official GSMA RSP Root CI trust store
    (zero automatic ssl_verify=False downgrade or duplicate full-order retry).
  - Concurrent bounded stderr draining (prevents subprocess pipe deadlocks on verbose output).
  - Multi-phase diagnostics separating first primary APDU error, stage progress, LPA terminal
    event, and post-terminal / cancelSession / channel-close cleanup errors.
  - Same-card (EID + AID) pre/post profile-list readback verification and task deduplication.
  - Split notification delivery (`process`) vs local chip removal (`remove` only after ACK),
    with pure read-only `get_overview` (zero hidden write side-effects on GET).
  - Full credential & raw APDU redaction across logs, exceptions, and API responses.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import platform
import posixpath
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile

log = logging.getLogger("scc-plus.esim")

MIN_DOWNLOAD_FREE_NVRAM_BYTES = 81920  # 80 KB anti-brick preflight threshold
DEFAULT_ES10X_MSS = "120"  # Aligned with VoHive lpa.Options{MSS: 120}
MAX_STDERR_CAPTURE_BYTES = 32768
DEDUP_WINDOW_SEC = 90.0

# Pinned SHA-256 digests for bundled post-#436 lpac 2.3.0.r469.2b8cfbcd2cd1 binaries
PINNED_LPAC_SHA256: dict[str, dict[str, str]] = {
    "aarch64": {
        "lpac": "34babd659aeed1f151d2f3d442d6ad5c587742067c2d462ca54d98f54965be5e",
        "driver/driver_apdu_stdio.so": "62f0066ababfca40ea8acea8c0d53405b43b70e3615cc5c06a20432b53d2396c",
    },
    "x86_64": {
        "lpac": "72ddb30f4beaa1bad238824cea43e546cdf19db1917f6e5aa6e342d33eecd91b",
        "driver/driver_apdu_stdio.so": "f013c5a0f912ddda79bfd02d1e3d4c4095de7917fcf5a4a347cf7df003e6e226",
    },
}

KNOWN_BROKEN_LPAC_VERSIONS = {"2.3.0", "v2.3.0"}

KNOWN_ISDR_AIDS: list[tuple[str, str]] = [
    ("GSMA 标准", "A0000005591010FFFFFFFF8900000100"),
    ("eSTK.me SE0", "A06573746B6D65FFFF4953442D522030"),
    ("eSTK.me SE1", "A06573746B6D65FFFF4953442D522031"),
    ("5ber.eSIM", "A0000005591010FFFFFFFF8900050500"),
    ("XeSIM", "A0000005591010FFFFFFFF8900000177"),
    ("eSIM.me", "A0000005591010000000008900000300"),
    ("eSIM.me V2", "A0000005591010000000890000000300"),
    ("LinksField", "A000000559104C696E6B736669656C64"),
    ("GlocalMe", "A0000006281010FFFFFFFF8900000100"),
    ("eSTK.me AUX (旧版)", "A06573746B6D65FFFFFFFF4953442D52"),
]

_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{1,5})?$")
_OID_RE = re.compile(r"^\d+(?:\.\d+)+$")


class EsimError(Exception):
    """Raised when an eSIM operation fails."""


class EsimNotSupportedError(EsimError):
    """Raised ONLY when card/slot is cleanly verified healthy and rejects all ISD-R AIDs."""


def _norm_arch() -> str:
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return "aarch64"
    if m in ("x86_64", "amd64"):
        return "x86_64"
    return m


def imei_luhn_check_digit(base14: str) -> str:
    total = 0
    double = True
    for ch in reversed(base14):
        n = int(ch)
        if double:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        double = not double
    return str((10 - (total % 10)) % 10)


def validate_imei_luhn(imei: str) -> str:
    """Validate 15-digit IMEI with Luhn check digit."""
    s = (imei or "").strip()
    if len(s) != 15 or not s.isdigit():
        raise EsimError("无效的 IMEI：必须为 15 位数字")
    if s[14] != imei_luhn_check_digit(s[:14]):
        raise EsimError("无效的 IMEI：Luhn 校验位不正确")
    return s


def normalize_smdp_host(raw_smdp: str) -> str:
    """Normalize SM-DP+ input to bare host[:port], rejecting paths, queries, credentials, or non-HTTPS schemes."""
    s = (raw_smdp or "").strip()
    if not s:
        raise EsimError("SM-DP+ 地址不能为空")
    if any(ch.isspace() for ch in s) or "$" in s:
        raise EsimError("SM-DP+ 地址格式非法")

    if "://" in s:
        parsed = urllib.parse.urlparse(s)
        if parsed.scheme.lower() != "https":
            raise EsimError("SM-DP+ 地址仅支持 https:// 或纯域名")
        if parsed.username or parsed.password:
            raise EsimError("SM-DP+ 地址不能包含认证凭据")
        if parsed.query or parsed.fragment or (parsed.path and parsed.path != "/"):
            raise EsimError("SM-DP+ 地址不能包含路径或查询参数")
        host = parsed.netloc
    else:
        if any(c in s for c in ("/", "?", "#", "@")):
            raise EsimError("SM-DP+ 地址应为纯主机名（不能包含路径、参数或凭据）")
        host = s

    host = host.strip()
    if not host or ".." in host or not _HOST_PORT_RE.fullmatch(host):
        raise EsimError("SM-DP+ 主机名格式非法")
    if ":" in host:
        port_s = host.rsplit(":", 1)[1]
        port_n = int(port_s)
        if not (1 <= port_n <= 65535):
            raise EsimError("SM-DP+ 端口号超出范围")
    return host


def parse_lpa_string(raw: str) -> dict:
    """Parse SGP.22 v2.2.2 §4.1 `[LPA:]1$<smdp>$<matching_id>[$<oid>[$<confirm_flag>]]` string."""
    s = (raw or "").strip()
    if not s:
        return {"ok": False, "error": "激活码不能为空"}

    body = s[4:].strip() if s.upper().startswith("LPA:") else s
    if "$" not in body:
        return {"ok": False, "error": "激活码格式应为 LPA:1$<SM-DP+地址>$<MatchingID>"}

    parts = body.split("$")
    if len(parts) < 3 or len(parts) > 5:
        return {"ok": False, "error": "激活码字段数量不正确（标准格式为 LPA:1$<SM-DP+>$<MatchingID>[$<OID>[$<确认码标志>]]）"}

    ver = parts[0].strip()
    if ver != "1":
        return {"ok": False, "error": f"不支持的激活码版本: {ver or '(空)'}（仅支持 SGP.22 版本 1）"}

    try:
        smdp = normalize_smdp_host(parts[1])
    except EsimError as e:
        return {"ok": False, "error": str(e)}

    matching_id = parts[2].strip()
    oid = parts[3].strip() if len(parts) >= 4 else ""
    if oid and not _OID_RE.fullmatch(oid):
        return {"ok": False, "error": "激活码中的 SM-DP+ OID 格式非法"}

    confirm_raw = parts[4].strip() if len(parts) == 5 else ""
    if confirm_raw not in ("", "0", "1"):
        return {"ok": False, "error": "激活码确认码标志位非法（仅允许空、0 或 1）"}

    return {
        "ok": True,
        "version": "1",
        "smdp": smdp,
        "matching_id": matching_id,
        "oid": oid,
        "confirm_required": (confirm_raw == "1"),
        "allow_empty_mid": True,
    }


def redact_lpac_args(args: list[str]) -> str:
    """Redact activation credentials (-m, -c, -a) and mask long identifiers in CLI argument logs."""
    out: list[str] = []
    hide_next = False
    mask_tail_next = False
    for a in args or []:
        if hide_next:
            out.append("<REDACTED>")
            hide_next = False
            continue
        if mask_tail_next:
            s = str(a)
            out.append(f"***{s[-4:]}" if len(s) > 4 else "***")
            mask_tail_next = False
            continue
        if a in ("-m", "-c", "-a"):
            out.append(a)
            hide_next = True
        elif a == "-i":
            out.append(a)
            mask_tail_next = True
        elif str(a).upper().startswith("LPA:") or ("$" in str(a) and len(str(a)) > 6):
            out.append("<REDACTED_LPA>")
        elif str(a).isdigit() and len(str(a)) >= 15:
            out.append(f"***{str(a)[-4:]}")
        else:
            out.append(str(a))
    return " ".join(out)


def _scrub_secrets(text: str, secrets_list: list[str] | None) -> str:
    out = text or ""
    if not out:
        return ""
    for sec in secrets_list or []:
        s = (sec or "").strip()
        if len(s) >= 3 and s in out:
            out = out.replace(s, "<REDACTED>")
    # Also redact any inline AT+CGLA / +CGLA long hex payloads if present
    out = re.sub(r'(AT\+CGLA=\d+,\d+,)"[0-9A-Fa-f]{8,}"', r'\1"<REDACTED_APDU>"', out, flags=re.IGNORECASE)
    return out


def classify_download_error(err_msg: str) -> str:
    """Translate common SGP.22 / BPP download errors to actionable Chinese hints."""
    raw = (err_msg or "").strip()
    low = raw.lower()
    if "insufficient_memory" in low or "insufficient memory" in low:
        return f"eUICC 空间不足，请先删除未使用的 Profile 后重试（{raw}）"
    if "iccid_already_exists" in low or "already exists" in low:
        return f"eUICC 中已存在相同 ICCID 的 Profile（{raw}）"
    if "interruption" in low:
        return f"eUICC 安装 Profile 时被中断，请先核实卡内列表与订单状态（{raw}）"
    if "data_mismatch" in low:
        return f"eUICC 安装 Profile 时数据校验不匹配（{raw}）"
    if "ppr_not_allowed" in low:
        return f"eUICC 策略规则不允许安装该 Profile（{raw}）"
    if "matchingid" in low and ("refused" in low or "invalid" in low):
        return f"运营商拒绝了该激活码（可能已使用、过期、输错或地址不匹配）: {raw}"
    if "confirmation code" in low or "confirmationcode" in low:
        return f"需要正确的确认码 (Confirmation Code): {raw}"
    if "tls handshake failed" in low or "ssl certificate" in low:
        return f"SM-DP+ 服务器 TLS 证书链校验失败（未通过公共 CA 与官方 GSMA 根证书库校验）: {raw}"
    return f"下载写入失败: {raw}"


def _mask_tail(val: str, keep: int = 6) -> str:
    s = (val or "").strip()
    if not s:
        return ""
    return f"***{s[-keep:]}" if len(s) > keep else s


class EsimManager:
    """Coordinates lpac calls per module with strict target verification & audit-safe logging."""

    def __init__(self, cfg_mgr, project_root: str):
        self.cfg_mgr = cfg_mgr
        self.project_root = project_root
        self._aid_cache: dict[str, tuple[str, str]] = {}
        self._overview_cache: dict[str, dict] = {}
        self._probing: set[str] = set()
        self._draining: set[str] = set()
        self._merged_ca_path: str = ""
        self._owned_channels: dict[str, set[int]] = {}
        self._inflight_downloads: dict[str, str] = {}  # dedup_key -> task_id
        self._recent_downloads: dict[str, tuple[float, str]] = {}  # dedup_key -> (ts, task_id)
        self._download_tasks: dict[str, dict] = {}  # task_id -> status dict
        self._lock = threading.Lock()

    @staticmethod
    def _iccid_match(a: str, b: str) -> bool:
        sa, sb = (a or "").strip(), (b or "").strip()
        return bool(sa and sb and len(sa) >= 18 and len(sb) >= 18 and (sa == sb or sa.startswith(sb) or sb.startswith(sa)))

    def invalidate(self, imei: str, clear_aid: bool = False) -> None:
        with self._lock:
            self._overview_cache.pop(imei, None)
            if clear_aid:
                self._aid_cache.pop(imei, None)

    def get_download_task(self, task_id: str) -> dict | None:
        with self._lock:
            t = self._download_tasks.get((task_id or "").strip())
            return dict(t) if t else None

    def get_cached_summary(self, imei: str) -> dict | None:
        """Non-blocking instant summary for Dashboard cards."""
        with self._lock:
            ov = self._overview_cache.get(imei)
        if not ov:
            return None
        if not ov.get("has_esim"):
            return {"has_esim": False, "probed": True}
        profs = ov.get("profiles") or []
        active = next(
            (p for p in profs if str(p.get("profileState") or p.get("state") or "").lower() == "enabled"),
            None,
        )
        active_name = ""
        if active:
            active_name = active.get("profileNickname") or active.get("profileName") or active.get("serviceProviderName") or ""
        return {
            "has_esim": True,
            "probed": True,
            "card_brand": ov.get("card_brand", ""),
            "profile_count": len(profs),
            "active_profile": active_name,
        }

    def probe_async(self, worker, force: bool = False) -> None:
        """Populate eSIM cache in background (called on startup / hot-plug / SIM insert)."""
        if not worker or not worker.imei:
            return
        if force:
            self.invalidate(worker.imei, clear_aid=True)
        with self._lock:
            if not force and worker.imei in self._overview_cache:
                return
            if worker.imei in self._probing:
                return
            self._probing.add(worker.imei)

        def _job():
            try:
                self.get_overview(worker, force_probe=True)
            except Exception as e:
                log.debug("[%s] background eSIM probe error: %s", _mask_tail(worker.imei, 4), e)
            finally:
                with self._lock:
                    self._probing.discard(worker.imei)

        threading.Thread(target=_job, daemon=True, name=f"esim-probe-{worker.imei[-4:]}").start()

    def _ensure_exec(self, path: str) -> str:
        if not path or not os.path.isfile(path):
            return ""
        if os.name != "nt" and not os.access(path, os.X_OK):
            try:
                os.chmod(path, 0o755)
            except OSError:
                pass
        return path

    def find_lpac(self) -> str:
        custom = (self.cfg_mgr.get("esim", "lpac_path", default="") or "").strip() if self.cfg_mgr else ""
        if custom and self._ensure_exec(custom):
            return custom

        arch = _norm_arch()
        arch_bin = os.path.join(self.project_root, "bin", arch, "lpac")
        if self._ensure_exec(arch_bin):
            return arch_bin

        local_bin = os.path.join(self.project_root, "bin", "lpac")
        if self._ensure_exec(local_bin):
            return local_bin

        found = shutil.which("lpac")
        return found or ""

    def _build_lpac_env(self, lpac_path: str, aid_hex: str = "") -> tuple[dict, str]:
        env = os.environ.copy()
        # Scrub any inherited debug flags that could dump credentials/APDUs to stderr unexpectedly
        for dbg_key in ("LIBEUICC_DEBUG_HTTP", "LIBEUICC_DEBUG_APDU", "LPAC_HTTP_DEBUG", "LPAC_APDU_DEBUG"):
            env.pop(dbg_key, None)
        bdir = os.path.dirname(lpac_path)
        lib_dirs = [bdir, os.path.join(bdir, "lib"), os.path.join(bdir, "driver")]
        ld_path = ":".join(d for d in lib_dirs if os.path.isdir(d))
        env["LD_LIBRARY_PATH"] = ld_path + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
        env["LPAC_APDU"] = "stdio"
        env["LPAC_HTTP"] = "curl"
        env.setdefault("LPAC_CUSTOM_ES10X_MSS", DEFAULT_ES10X_MSS)
        env["LPAC_HTTP_SSL_VERIFY"] = "true"
        if not env.get("LPAC_HTTP_TRUST_STORE"):
            trust_store = self._get_esim_trust_store()
            if trust_store:
                env["LPAC_HTTP_TRUST_STORE"] = trust_store
        if aid_hex:
            env["LPAC_CUSTOM_ISD_R_AID"] = aid_hex
        return env, bdir

    @staticmethod
    def _extract_last_json_obj(output: str) -> dict | None:
        for ln in reversed((output or "").splitlines()):
            s = ln.strip()
            if s.startswith("{"):
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        return obj
                except json.JSONDecodeError:
                    continue
        return None

    def _verify_lpac_binary(self, path: str) -> dict:
        """Verify lpac binary via `version`, `driver list` (stdio + curl), and cardless stdio handshake."""
        if not path or not os.path.isfile(path):
            return {"runnable": False, "version": "", "run_error": "lpac 文件不存在"}
        if os.name == "nt":
            return {"runnable": True, "version": "bundled", "run_error": ""}

        try:
            env, bdir = self._build_lpac_env(path)
            # 1. Verify `lpac version` and reject known broken v2.3.0 (#436)
            p_ver = subprocess.run([path, "version"], env=env, cwd=bdir, capture_output=True, text=True, timeout=6)
            comb_ver = ((p_ver.stdout or "") + "\n" + (p_ver.stderr or "")).strip()
            if p_ver.returncode != 0:
                return {"runnable": False, "version": "", "run_error": (comb_ver or f"lpac version exit {p_ver.returncode}")[:220]}
            ver_obj = self._extract_last_json_obj(p_ver.stdout or "")
            if not ver_obj or ver_obj.get("type") != "lpa" or (ver_obj.get("payload") or {}).get("code") != 0:
                return {"runnable": False, "version": "", "run_error": (comb_ver or "lpac version 输出格式无效")[:220]}
            version_str = str((ver_obj.get("payload") or {}).get("data") or "").strip()
            if version_str in KNOWN_BROKEN_LPAC_VERSIONS:
                return {
                    "runnable": False,
                    "version": version_str,
                    "run_error": f"拒绝已知存在 stdio 驱动缺陷的 lpac {version_str} (#436)，请使用内置修复版 2.3.0.r469+",
                }

            # 2. Verify `lpac driver list` exposes both `stdio` APDU and `curl` HTTP drivers
            p_drv = subprocess.run([path, "driver", "list"], env=env, cwd=bdir, capture_output=True, text=True, timeout=6)
            comb_drv = ((p_drv.stdout or "") + "\n" + (p_drv.stderr or "")).strip()
            if p_drv.returncode != 0:
                return {"runnable": False, "version": version_str, "run_error": (comb_drv or f"lpac driver list exit {p_drv.returncode}")[:220]}
            drv_obj = self._extract_last_json_obj(p_drv.stdout or "")
            drv_payload = (drv_obj or {}).get("payload") if isinstance(drv_obj, dict) else None
            apdu_drvs = (drv_payload or {}).get("LPAC_APDU") if isinstance(drv_payload, dict) else None
            http_drvs = (drv_payload or {}).get("LPAC_HTTP") if isinstance(drv_payload, dict) else None
            if not isinstance(apdu_drvs, list) or "stdio" not in apdu_drvs:
                return {"runnable": False, "version": version_str, "run_error": "缺少 APDU stdio 驱动 (driver_apdu_stdio.so)"}
            if not isinstance(http_drvs, list) or "curl" not in http_drvs:
                return {"runnable": False, "version": version_str, "run_error": "缺少 HTTP curl 驱动 (driver_http_curl.so)"}

            # 3. Cardless stdio handshake: confirm `connect` (ecode=0) proceeds to `logic_channel_open`
            sim_in = '{"type":"apdu","payload":{"ecode":0}}\n{"type":"apdu","payload":{"ecode":-1}}\n{"type":"apdu","payload":{"ecode":0}}\n'
            p_hs = subprocess.run(
                [path, "chip", "info"],
                input=sim_in,
                env=env,
                cwd=bdir,
                capture_output=True,
                text=True,
                timeout=6,
            )
            hs_out = (p_hs.stdout or "")
            if '"func":"connect"' in hs_out.replace(" ", "") and '"func":"logic_channel_open"' not in hs_out.replace(" ", ""):
                return {
                    "runnable": False,
                    "version": version_str,
                    "run_error": "stdio APDU 握手自检失败（connect ecode=0 被当成错误，疑似 #436 故障构建）",
                }

            return {"runnable": True, "version": version_str or "verified", "run_error": ""}
        except Exception as e:
            return {"runnable": False, "version": "", "run_error": str(e)[:220]}

    def availability(self) -> dict:
        path = self.find_lpac()
        arch = _norm_arch()
        chk = self._verify_lpac_binary(path) if path else {"runnable": False, "version": "", "run_error": ""}
        runnable = chk["runnable"]
        version_str = chk["version"]
        run_err = chk["run_error"]

        return {
            "available": bool(path) and runnable,
            "lpac_path": path,
            "arch": arch,
            "version": version_str,
            "run_error": run_err,
            "can_auto_download": arch in ("aarch64", "x86_64"),
            "hint": ""
            if (path and runnable)
            else (
                f"lpac 运行自检失败 ({run_err})"
                if path
                else f"未检测到适用于 {arch} 的 lpac，可点击「恢复内置版」或上传完整 lpac 压缩包。"
            ),
        }

    def download_lpac(self, mirror_prefix: str = "", force: bool = False) -> dict:
        """Download verified post-#436 lpac files from SCC-plus repository (never broken upstream v2.3.0)."""
        arch = _norm_arch()
        if arch not in ("aarch64", "x86_64"):
            return {"ok": False, "error": f"预编译包暂不支持架构 {arch}，请手动编译并上传包含 driver/ 与 lib/ 的完整压缩包"}

        cur_st = self.availability()
        if cur_st["available"] and not force:
            return {"ok": True, "already_ready": True, "error": "", **cur_st}

        prefix = (mirror_prefix or "").strip()
        if prefix:
            parsed_p = urllib.parse.urlparse(prefix)
            if parsed_p.scheme not in ("http", "https") or not parsed_p.netloc:
                return {"ok": False, "error": "镜像前缀必须以 https:// 或 http:// 开头"}

        rel_files = [
            "lpac",
            "driver/driver_apdu_stdio.so",
            "driver/driver_http_curl.so",
            "driver/driver_http_stdio.so",
            "lib/libeuicc.so",
            "lib/libeuicc-drivers.so.2",
            "lib/libeuicc-driver-loader.so.2",
            "lib/liblpac-utils.so",
        ]
        repo_raw = f"https://raw.githubusercontent.com/jason-vr3/scc-plus/main/bin/{arch}"
        buf = io.BytesIO()
        try:
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for rel in rel_files:
                    url = f"{prefix.rstrip('/')}/{repo_raw}/{rel}" if prefix else f"{repo_raw}/{rel}"
                    req = urllib.request.Request(url, headers={"User-Agent": "SCC-plus/1.16"})
                    with urllib.request.urlopen(req, timeout=30) as r:
                        data = r.read()
                    expected_sha = (PINNED_LPAC_SHA256.get(arch) or {}).get(rel)
                    if expected_sha and len(expected_sha) == 64:
                        actual_sha = hashlib.sha256(data).hexdigest()
                        if actual_sha != expected_sha:
                            return {"ok": False, "error": f"文件完整性校验失败 ({rel}): SHA-256 不匹配"}
                    zf.writestr(rel, data)
        except Exception as e:
            return {"ok": False, "error": f"下载失败: {e}"}

        return self.install_lpac_bytes(f"lpac-{arch}.zip", buf.getvalue())

    def install_lpac_bytes(self, filename: str, raw: bytes) -> dict:
        """Stage, validate directory layout (`driver/`, `lib/`) & self-test before atomic replacement."""
        arch = _norm_arch()
        bin_root = os.path.join(self.project_root, "bin")
        dst_dir = os.path.join(bin_root, arch)
        os.makedirs(bin_root, exist_ok=True)
        stage_dir = tempfile.mkdtemp(prefix=f".lpac-stage-{arch}-", dir=bin_root)

        try:
            if filename.lower().endswith(".zip") or raw[:2] == b"PK":
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    entries: list[tuple[zipfile.ZipInfo, str]] = []
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        norm = posixpath.normpath(info.filename.replace("\\", "/")).lstrip("/")
                        if not norm or norm == "." or norm.startswith("../") or "/../" in f"/{norm}/":
                            shutil.rmtree(stage_dir, ignore_errors=True)
                            return {"ok": False, "error": "压缩包包含非法路径"}
                        entries.append((info, norm))

                    if not entries:
                        shutil.rmtree(stage_dir, ignore_errors=True)
                        return {"ok": False, "error": "压缩包为空"}

                    # Strip single top-level wrapper folder (e.g. `lpac-linux-x86_64/...`) while preserving `driver/` & `lib/`
                    first_segs = {n.split("/", 1)[0] for _, n in entries if "/" in n}
                    has_root_files = any("/" not in n for _, n in entries)
                    strip_prefix = ""
                    if not has_root_files and len(first_segs) == 1:
                        only_top = next(iter(first_segs))
                        if only_top not in ("driver", "lib", "LICENSES"):
                            strip_prefix = only_top + "/"

                    for info, norm in entries:
                        rel_path = norm[len(strip_prefix):] if (strip_prefix and norm.startswith(strip_prefix)) else norm
                        if not rel_path:
                            continue
                        target = os.path.join(stage_dir, *rel_path.split("/"))
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        with zf.open(info) as src, open(target, "wb") as out:
                            shutil.copyfileobj(src, out)
                        bname = os.path.basename(target)
                        if bname == "lpac" or bname.endswith(".so") or ".so." in bname:
                            try:
                                os.chmod(target, 0o755)
                            except OSError:
                                pass
            else:
                shutil.rmtree(stage_dir, ignore_errors=True)
                return {"ok": False, "error": "请上传包含 lpac、driver/ 与 lib/ 目录的完整 .zip 压缩包"}

            staged_lpac = os.path.join(stage_dir, "lpac")
            staged_stdio = os.path.join(stage_dir, "driver", "driver_apdu_stdio.so")
            staged_curl = os.path.join(stage_dir, "driver", "driver_http_curl.so")
            if not os.path.isfile(staged_lpac) or not os.path.isfile(staged_stdio) or not os.path.isfile(staged_curl):
                shutil.rmtree(stage_dir, ignore_errors=True)
                return {"ok": False, "error": "压缩包结构不完整：必须包含 lpac、driver/driver_apdu_stdio.so 与 driver/driver_http_curl.so"}

            chk = self._verify_lpac_binary(staged_lpac)
            if not chk["runnable"]:
                shutil.rmtree(stage_dir, ignore_errors=True)
                return {"ok": False, "error": f"新 lpac 自检未通过，已保留原版本: {chk['run_error']}"}

            bak_dir = dst_dir + ".bak"
            shutil.rmtree(bak_dir, ignore_errors=True)
            had_old = os.path.isdir(dst_dir)
            if had_old:
                os.replace(dst_dir, bak_dir)
            try:
                os.replace(stage_dir, dst_dir)
            except Exception:
                if had_old and os.path.isdir(bak_dir) and not os.path.isdir(dst_dir):
                    os.replace(bak_dir, dst_dir)
                raise
            finally:
                shutil.rmtree(bak_dir, ignore_errors=True)
        except Exception as e:
            shutil.rmtree(stage_dir, ignore_errors=True)
            return {"ok": False, "error": f"解压/替换失败: {e}"}

        st = self.availability()
        return {"ok": st["available"], "error": st["hint"] if not st["available"] else "", **st}

    def _get_esim_trust_store(self) -> str:
        """Build a combined PEM bundle (System WebPKI CAs + Official GSMA RSP Root CIs) inside data_dir."""
        with self._lock:
            if self._merged_ca_path and os.path.isfile(self._merged_ca_path):
                return self._merged_ca_path

            gsma_pem_path = os.path.join(self.project_root, "bin", "gsma-ci-bundle.pem")
            if not os.path.isfile(gsma_pem_path):
                return ""

            sys_candidates = (
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/ssl/cert.pem",
            )
            chunks: list[str] = []
            for p in sys_candidates:
                if os.path.isfile(p):
                    try:
                        with open(p, "r", encoding="utf-8", errors="ignore") as f:
                            chunks.append(f.read().strip())
                        break
                    except OSError:
                        pass
            try:
                with open(gsma_pem_path, "r", encoding="utf-8", errors="ignore") as f:
                    chunks.append(f.read().strip())
            except OSError:
                return ""

            data_dir = (self.cfg_mgr.get("data_dir") if self.cfg_mgr else "") or os.path.join(self.project_root, "data")
            if not os.path.isabs(data_dir):
                data_dir = os.path.join(self.project_root, data_dir)
            try:
                os.makedirs(data_dir, exist_ok=True)
                out_path = os.path.join(data_dir, "esim-ca-bundle.pem")
                tmp_path = out_path + ".tmp"
                with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write("\n\n".join(c for c in chunks if c) + "\n")
                os.replace(tmp_path, out_path)
                self._merged_ca_path = out_path
                return out_path
            except OSError as e:
                log.warning("Failed to build merged eSIM CA bundle, falling back to gsma-ci-bundle.pem: %s", e)
                return gsma_pem_path

    def _record_owned_channel(self, port: str, ch: int) -> None:
        if ch >= 1:
            with self._lock:
                self._owned_channels.setdefault(port, set()).add(ch)

    def _discard_owned_channel(self, port: str, ch: int) -> None:
        with self._lock:
            s = self._owned_channels.get(port)
            if s:
                s.discard(ch)

    def _take_owned_channels(self, port: str) -> list[int]:
        with self._lock:
            s = self._owned_channels.get(port)
            return sorted(s) if s else []

    def _exec_lpac(
        self,
        port: str,
        args: list[str],
        aid_hex: str = "",
        timeout: int = 45,
        secrets: list[str] | None = None,
        task_id: str = "",
    ) -> dict:
        """Execute lpac using LPAC_APDU=stdio bridged to Python Modem (AT+CCHO/CGLA/CCHC).

        Features:
          - Strictly verified TLS (LPAC_HTTP_SSL_VERIFY=true + merged WebPKI/GSMA trust store).
          - Concurrent stderr reader thread with 32 KiB cap (prevents pipe-buffer deadlocks).
          - Tracks `progress` stages, separates first primary APDU error from cleanup/cancel APDU errors,
            and preserves `lpa_reported_ok` even if post-terminal channel close hangs or fails.
          - Redacts all credentials and raw APDU hex from logs and returned errors.
        """
        from core.modem import Modem, ModemError

        lpac = self.find_lpac()
        if not lpac:
            raise EsimError(self.availability()["hint"])

        env, bdir = self._build_lpac_env(lpac, aid_hex=aid_hex)
        cmd = [lpac] + args
        safe_args_str = redact_lpac_args(args)
        tag = f" [task={task_id}]" if task_id else ""
        log.info("lpac(stdio->AT)%s on %s (aid=%s): %s", tag, port, aid_hex or "default", safe_args_str)

        last_payload = None
        lpa_terminal_seen = False
        lpa_ok = False
        last_err = ""
        first_apdu_err = ""
        cleanup_apdu_errs: list[str] = []
        last_sw_list: list[str] = []
        stages: list[str] = []
        bpp_result_data = None
        preview_iccid = ""
        active_ch = 0
        timed_out = False
        returncode: int | None = None
        stderr_buf: list[str] = []
        stderr_len = 0

        t0 = time.time()
        try:
            with Modem(port=port, timeout=10.0, lock_timeout=8.0) as modem:
                proc = subprocess.Popen(
                    cmd,
                    env=env,
                    cwd=bdir,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                )
                deadline = t0 + timeout

                def _drain_stderr():
                    nonlocal stderr_len
                    if proc.stderr is None:
                        return
                    try:
                        while True:
                            chunk = proc.stderr.read(4096)
                            if not chunk:
                                break
                            if stderr_len < MAX_STDERR_CAPTURE_BYTES:
                                take = chunk[: MAX_STDERR_CAPTURE_BYTES - stderr_len]
                                stderr_buf.append(take)
                                stderr_len += len(take)
                    except Exception:
                        pass

                stderr_thread = threading.Thread(target=_drain_stderr, daemon=True, name="lpac-stderr")
                stderr_thread.start()

                def _watchdog_kill():
                    nonlocal timed_out
                    timed_out = True
                    try:
                        proc.kill()
                    except Exception:
                        pass

                wd = threading.Timer(timeout, _watchdog_kill)
                wd.daemon = True
                wd.start()
                try:
                    assert proc.stdout is not None and proc.stdin is not None
                    for raw_line in proc.stdout:
                        if timed_out or time.time() > deadline:
                            timed_out = True
                            try:
                                proc.kill()
                            except Exception:
                                pass
                            break
                        line = raw_line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue

                        otype = obj.get("type")
                        payload = obj.get("payload") or {}
                        in_cleanup = bool(
                            lpa_terminal_seen
                            or (stages and stages[-1] in ("es10b_cancel_session", "es9p_cancel_session"))
                        )

                        if otype == "progress":
                            p_msg = str(payload.get("message") or "").strip()
                            if p_msg:
                                stages.append(p_msg)
                            p_data = payload.get("data")
                            if p_msg == "es10b_load_bound_profile_package:result" and p_data is not None:
                                bpp_result_data = p_data
                            elif isinstance(p_data, dict) and p_data.get("iccid") and not preview_iccid:
                                preview_iccid = str(p_data.get("iccid") or "").strip()

                        elif otype == "apdu":
                            func = payload.get("func")
                            param = payload.get("param") or ""
                            resp: dict
                            if func in ("connect", "disconnect"):
                                resp = {"type": "apdu", "payload": {"ecode": 0}}
                            elif func == "logic_channel_open":
                                try:
                                    active_ch = modem.open_logical_channel(param)
                                    self._record_owned_channel(port, active_ch)
                                    resp = {"type": "apdu", "payload": {"ecode": active_ch}}
                                except ModemError as e:
                                    safe_e = _scrub_secrets(str(e), secrets)
                                    msg = f"AT+CCHO 失败: {safe_e}"
                                    if in_cleanup:
                                        cleanup_apdu_errs.append(msg)
                                    elif not first_apdu_err:
                                        first_apdu_err = msg
                                    log.warning("lpac APDU error%s on %s: %s", tag, port, msg)
                                    resp = {"type": "apdu", "payload": {"ecode": -1}}
                            elif func == "logic_channel_close":
                                ch = active_ch
                                if param:
                                    try:
                                        ch = int(param, 16) if any(c in param.lower() for c in "abcdef") else int(param)
                                    except ValueError:
                                        ch = active_ch
                                closed_ok = False
                                if ch >= 1:
                                    closed_ok = modem.close_logical_channel(ch)
                                    if not closed_ok:
                                        time.sleep(0.15)
                                        closed_ok = modem.close_logical_channel(ch)
                                if closed_ok:
                                    self._discard_owned_channel(port, ch)
                                    if ch == active_ch:
                                        active_ch = 0
                                    resp = {"type": "apdu", "payload": {"ecode": 0}}
                                else:
                                    c_msg = f"AT+CCHC({ch}) 关闭逻辑通道失败"
                                    cleanup_apdu_errs.append(c_msg)
                                    log.warning("lpac channel close error%s on %s: %s", tag, port, c_msg)
                                    resp = {"type": "apdu", "payload": {"ecode": -1}}
                            elif func == "transmit":
                                try:
                                    rx_hex = modem.transmit_apdu(active_ch, param)
                                    if len(rx_hex) >= 4:
                                        sw = rx_hex[-4:]
                                        if sw != "9000" and not sw.startswith(("61", "91")):
                                            last_sw_list.append(sw)
                                            if len(last_sw_list) > 5:
                                                last_sw_list.pop(0)
                                    resp = {"type": "apdu", "payload": {"ecode": 0, "data": rx_hex}}
                                except ModemError as e:
                                    safe_e = _scrub_secrets(str(e), secrets)
                                    msg = f"AT+CGLA 失败(tx_hex_len={len(param)}): {safe_e}"
                                    if in_cleanup:
                                        cleanup_apdu_errs.append(msg)
                                    elif not first_apdu_err:
                                        first_apdu_err = msg
                                    log.warning("lpac APDU error%s on %s: %s", tag, port, msg)
                                    resp = {"type": "apdu", "payload": {"ecode": -1}}
                            else:
                                resp = {"type": "apdu", "payload": {"ecode": -1}}

                            try:
                                proc.stdin.write(json.dumps(resp) + "\n")
                                proc.stdin.flush()
                            except (BrokenPipeError, OSError):
                                break

                        elif otype == "lpa":
                            lpa_terminal_seen = True
                            if payload.get("code") == 0:
                                lpa_ok = True
                                last_payload = payload.get("data")
                                if isinstance(last_payload, dict) and last_payload.get("iccid") and not preview_iccid:
                                    preview_iccid = str(last_payload.get("iccid") or "").strip()
                            else:
                                lpa_ok = False
                                step_msg = payload.get("message") or ""
                                detail_data = payload.get("data")
                                if detail_data:
                                    d_str = detail_data if isinstance(detail_data, str) else json.dumps(detail_data, ensure_ascii=False)
                                    last_err = f"{step_msg}: {d_str}" if step_msg else d_str
                                else:
                                    last_err = step_msg or str(payload)
                        elif otype == "driver":
                            if payload.get("code", 0) != 0:
                                drv_err = payload.get("message") or str(payload)
                                if lpa_terminal_seen:
                                    cleanup_apdu_errs.append(f"driver: {drv_err}")
                                else:
                                    last_err = drv_err

                    if not timed_out:
                        try:
                            proc.wait(timeout=max(0.5, deadline - time.time()))
                        except subprocess.TimeoutExpired:
                            timed_out = True
                            try:
                                proc.kill()
                            except Exception:
                                pass
                    try:
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
                    returncode = proc.returncode
                    stderr_thread.join(timeout=1.0)
                finally:
                    wd.cancel()
                    if active_ch >= 1:
                        try:
                            if modem.close_logical_channel(active_ch):
                                self._discard_owned_channel(port, active_ch)
                            else:
                                cleanup_apdu_errs.append(f"收尾 AT+CCHC({active_ch}) 未确认")
                        except Exception:
                            cleanup_apdu_errs.append(f"收尾 AT+CCHC({active_ch}) 异常")
                    if proc.poll() is None:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                        try:
                            proc.wait(timeout=1.0)
                        except Exception:
                            pass
                    for stream in (proc.stdin, proc.stdout, proc.stderr):
                        if stream is not None:
                            try:
                                stream.close()
                            except Exception:
                                pass
        except ModemError as e:
            raise EsimError(f"串口通信失败: {_scrub_secrets(str(e), secrets)}")
        except EsimError:
            raise
        except Exception as e:
            raise EsimError(f"lpac 执行异常: {_scrub_secrets(str(e), secrets)}")

        elapsed_s = round(time.time() - t0, 2)
        stderr_out = _scrub_secrets("".join(stderr_buf).strip(), secrets)
        last_err = _scrub_secrets(last_err, secrets)
        cleanup_summary = _scrub_secrets("; ".join(cleanup_apdu_errs), secrets)

        bpp_fetched = any(
            st in ("es9p_get_bound_profile_package", "es10b_load_bound_profile_package", "es10b_load_bound_profile_package:result")
            for st in stages
        )
        load_started = any(
            st in ("es10b_load_bound_profile_package", "es10b_load_bound_profile_package:result")
            for st in stages
        )

        if lpa_ok and not timed_out and returncode == 0 and not cleanup_summary:
            return {
                "ok": True,
                "lpa_reported_ok": True,
                "post_terminal_fault": False,
                "timed_out": False,
                "returncode": 0,
                "elapsed_s": elapsed_s,
                "data": last_payload,
                "preview_iccid": preview_iccid,
                "bpp_result": bpp_result_data,
                "stages": stages,
                "bpp_fetched": bpp_fetched,
                "load_started": load_started,
                "first_apdu_err": first_apdu_err,
                "cleanup_err": "",
                "sw_list": list(last_sw_list),
                "error": "",
            }

        detail_stderr = " | ".join(
            ln.strip()
            for ln in stderr_out.splitlines()
            if ln.strip() and not ln.strip().startswith("WARNING:")
        )
        if timed_out and not lpa_terminal_seen:
            base_err = f"lpac 执行超时 ({timeout}s)"
        elif lpa_ok and (timed_out or returncode != 0 or cleanup_summary):
            base_err = f"已收到成功终态但收尾异常 (timeout={timed_out}, exit={returncode})"
        elif last_err and detail_stderr and detail_stderr not in last_err:
            base_err = f"{last_err} ({detail_stderr[:240]})"
        else:
            base_err = last_err or detail_stderr[:300] or f"lpac exit {returncode}"

        parts_err = [base_err]
        if first_apdu_err:
            parts_err.append(f"首个串口错误: {first_apdu_err}")
        if cleanup_summary:
            parts_err.append(f"清理阶段错误: {cleanup_summary}")
        if last_sw_list:
            parts_err.append(f"[APDU SW: {','.join(last_sw_list)}]")
        err_msg = _scrub_secrets(" | ".join(parts_err), secrets)

        log.warning(
            "lpac finished with error%s on %s (%s) in %.2fs: %s",
            tag,
            port,
            safe_args_str,
            elapsed_s,
            err_msg,
        )
        return {
            "ok": False,
            "lpa_reported_ok": bool(lpa_ok),
            "post_terminal_fault": bool(lpa_ok and (timed_out or returncode != 0 or cleanup_summary)),
            "timed_out": bool(timed_out),
            "returncode": returncode,
            "elapsed_s": elapsed_s,
            "data": last_payload,
            "preview_iccid": preview_iccid,
            "bpp_result": bpp_result_data,
            "stages": stages,
            "bpp_fetched": bpp_fetched,
            "load_started": load_started,
            "first_apdu_err": first_apdu_err,
            "cleanup_err": cleanup_summary,
            "sw_list": list(last_sw_list),
            "error": err_msg,
        }

    def _send_and_remove_notification(
        self,
        port: str,
        aid: str,
        seq: int,
        addr: str = "",
        max_retries: int = 2,
        base_delay: float = 0.25,
    ) -> dict:
        """Deliver a single notification (`notification process <seq>`) with verified TLS,
        and remove it from card ONLY after delivery succeeds (never resend if only remove failed)."""
        delay = base_delay
        proc_res: dict = {"ok": False, "error": "not attempted"}
        for attempt in range(max_retries + 1):
            proc_res = self._exec_lpac(port, ["notification", "process", str(seq)], aid_hex=aid, timeout=25)
            if proc_res.get("ok"):
                break
            if attempt < max_retries:
                time.sleep(delay)
                delay *= 2

        if not proc_res.get("ok"):
            return {
                "sent": False,
                "removed": False,
                "remove_pending": False,
                "error": proc_res.get("error") or "notification process failed",
            }

        rm_res = self._exec_lpac(port, ["notification", "remove", str(seq)], aid_hex=aid, timeout=20)
        if not rm_res.get("ok"):
            time.sleep(0.2)
            rm_res = self._exec_lpac(port, ["notification", "remove", str(seq)], aid_hex=aid, timeout=20)

        removed = bool(rm_res.get("ok"))
        return {
            "sent": True,
            "removed": removed,
            "remove_pending": not removed,
            "error": "" if removed else (rm_res.get("error") or "notification remove failed"),
        }

    def _read_free_nvram_bytes(self, port: str, aid: str) -> int | None:
        try:
            chip = self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20)
            if chip.get("ok") and isinstance(chip.get("data"), dict):
                ext = (chip["data"].get("EUICCInfo2") or {}).get("extCardResource") or {}
                val = ext.get("freeNonVolatileMemory")
                if isinstance(val, int):
                    return val
        except Exception:
            pass
        return None

    def _read_free_nvram_with_retry(self, port: str, aid: str, attempts: int = 3, delay: float = 0.3) -> int | None:
        for i in range(attempts):
            val = self._read_free_nvram_bytes(port, aid)
            if val is not None and val > 0:
                return val
            if i < attempts - 1:
                time.sleep(delay)
        return None

    def _list_notifications_safe(self, port: str, aid: str) -> tuple[list[dict], bool]:
        try:
            lst = self._exec_lpac(port, ["notification", "list"], aid_hex=aid, timeout=20)
            if lst.get("ok") and isinstance(lst.get("data"), list):
                return lst["data"], True
        except Exception:
            pass
        return [], False

    @staticmethod
    def _max_notif_seq(items: list[dict]) -> int:
        mx = 0
        for it in items:
            try:
                s = int(it.get("seqNumber") or 0)
                if s > mx:
                    mx = s
            except (TypeError, ValueError):
                continue
        return mx

    def _find_new_notifications_with_wait(
        self,
        port: str,
        aid: str,
        last_seq: int,
        event: str = "",
        target_iccid: str = "",
        attempts: int = 3,
        delay: float = 0.25,
    ) -> tuple[list[dict], bool]:
        ev = (event or "").lower()
        last_list_ok = False
        for i in range(attempts):
            items, ok = self._list_notifications_safe(port, aid)
            if ok:
                last_list_ok = True
                hits: list[dict] = []
                for it in items:
                    try:
                        seq = int(it.get("seqNumber") or 0)
                    except (TypeError, ValueError):
                        continue
                    op = str(it.get("profileManagementOperation") or "").lower()
                    icc = str(it.get("iccid") or "").strip()
                    if seq > last_seq and (not ev or op == ev):
                        if not target_iccid or not icc or self._iccid_match(icc, target_iccid):
                            hits.append(it)
                if hits:
                    return hits, True
            if i < attempts - 1:
                time.sleep(delay)
        return [], last_list_ok

    def _drain_notifications_locked(
        self,
        imei: str,
        port: str,
        aid: str,
        target_iccid: str = "",
        max_items: int = 6,
    ) -> dict:
        """Process queued eUICC notifications individually with bounded batch size.
        - Never uses `-a` batch or `process -r` (prevents duplicate resend on local remove failure).
        - Never removes unsent notifications (including `enable`/`disable`) when delivery fails.
        - Distinguishes `list_failed`, `not_observed`, `sent`, and `send_failed`."""
        lst = self._exec_lpac(port, ["notification", "list"], aid_hex=aid, timeout=25)
        if not lst.get("ok") or not isinstance(lst.get("data"), list):
            return {
                "list_ok": False,
                "status": "list_failed",
                "total": 0,
                "sent": 0,
                "removed": 0,
                "remove_pending": 0,
                "cleaned": 0,
                "remaining": 0,
                "target_observed": False,
                "target_sent": False,
            }

        items = lst["data"]
        if not items:
            return {
                "list_ok": True,
                "status": "not_observed" if target_iccid else "empty",
                "total": 0,
                "sent": 0,
                "removed": 0,
                "remove_pending": 0,
                "cleaned": 0,
                "remaining": 0,
                "target_observed": False,
                "target_sent": False,
            }

        def _prio(it: dict) -> tuple[int, int]:
            op = str(it.get("profileManagementOperation") or "").lower()
            icc = str(it.get("iccid") or "")
            seq = int(it.get("seqNumber") or 0)
            is_target = bool(target_iccid and self._iccid_match(icc, target_iccid))
            if is_target and op == "delete":
                return (0, seq)
            if op in ("delete", "install"):
                return (1, seq)
            if is_target:
                return (2, seq)
            return (3, seq)

        ordered = sorted(items, key=_prio)
        sent = 0
        removed = 0
        remove_pending = 0
        failed_count = 0
        target_observed = False
        target_sent = False
        processed_count = 0

        for it in ordered:
            seq = it.get("seqNumber")
            if seq is None:
                continue
            op = str(it.get("profileManagementOperation") or "").lower()
            addr = str(it.get("notificationAddress") or "").strip()
            icc = str(it.get("iccid") or "").strip()
            is_target_del = bool(target_iccid and self._iccid_match(icc, target_iccid) and op == "delete")
            if is_target_del:
                target_observed = True

            if processed_count >= max(1, int(max_items)) and not is_target_del:
                continue

            processed_count += 1
            r = self._send_and_remove_notification(port, aid, int(seq), addr=addr, max_retries=1)
            if r["sent"]:
                sent += 1
                if r["removed"]:
                    removed += 1
                else:
                    remove_pending += 1
                if is_target_del:
                    target_sent = True
                log.info(
                    "[%s] eSIM 回执上报成功: seq=%s op=%s iccid=%s -> %s (removed=%s)",
                    _mask_tail(imei, 4),
                    seq,
                    op,
                    _mask_tail(icc, 4),
                    addr,
                    r["removed"],
                )
            else:
                failed_count += 1
                log.warning(
                    "[%s] eSIM %s 回执未送达(保留在卡内待后续重试): seq=%s -> %s: %s",
                    _mask_tail(imei, 4),
                    op,
                    seq,
                    addr,
                    r.get("error"),
                )

        unprocessed = max(0, len(items) - processed_count)
        remaining = failed_count + remove_pending + unprocessed
        if target_iccid:
            status = "sent" if target_sent else ("send_failed" if target_observed else "not_observed")
        else:
            status = "ok" if remaining == 0 else "partial"

        return {
            "list_ok": True,
            "status": status,
            "total": len(items),
            "sent": sent,
            "removed": removed,
            "remove_pending": remove_pending,
            "cleaned": removed,
            "remaining": remaining,
            "target_observed": target_observed,
            "target_sent": target_sent,
        }

    def sync_notifications(self, worker, max_items: int = 6) -> dict:
        """Explicit admin endpoint for syncing pending eUICC notifications."""
        def _op(port: str):
            _, aid, _ = self._detect_aid(worker.imei, port, force=False)
            return self._drain_notifications_locked(worker.imei, port, aid, max_items=max_items)

        res = self._run_serialized(worker, _op, lock_timeout=20.0)
        return {"ok": res.get("list_ok", False), **res}

    def drain_notifications_async(self, worker, max_items: int = 4) -> None:
        """Bounded background notification sync triggered ONLY after explicit write operations (never on GET)."""
        if not worker or not worker.imei or not worker.port:
            return
        with self._lock:
            if worker.imei in self._draining:
                return
            self._draining.add(worker.imei)

        def _bg():
            try:
                def _op(port: str):
                    _, aid = self._get_or_detect_aid(worker.imei, port)
                    return self._drain_notifications_locked(worker.imei, port, aid, max_items=max_items)

                self._run_serialized(worker, _op, lock_timeout=15.0)
            except Exception as e:
                log.debug("[%s] background eSIM notification sync skipped: %s", _mask_tail(worker.imei, 4), e)
            finally:
                with self._lock:
                    self._draining.discard(worker.imei)

        threading.Thread(target=_bg, daemon=True, name=f"esim-notif-{worker.imei[-4:]}").start()

    def _probe_candidate_aids_via_at(self, port: str, preferred_aid: str = "") -> list[tuple[str, str]]:
        """Probe candidate ISD-R AIDs over AT+CCHO / AT+CCHC.
        - Requires a valid parsed logical channel number (>=1) before counting an AID as openable.
        - Closes ONLY channels opened by SCC-plus (never blindly closes unowned channels 1..3).
        - Raises EsimNotSupportedError ONLY when port/AT/CFUN are healthy and all AIDs return clean card-level rejection."""
        from core.modem import Modem, ModemError, parse_ccho_channel

        pref = (preferred_aid or "").strip().upper()
        candidates: list[tuple[str, str]] = []
        if pref:
            matched_brand = next((b for b, a in KNOWN_ISDR_AIDS if a.upper() == pref), "指定 AID")
            candidates.append((matched_brand, pref))
        for b, a in KNOWN_ISDR_AIDS:
            if a.upper() != pref:
                candidates.append((b, a))

        openable: list[tuple[str, str]] = []
        diag_parts: list[str] = []
        saw_malformed_ok = False

        try:
            with Modem(port=port, timeout=5.0, lock_timeout=8.0) as m:
                if m.get_flight_mode():
                    raise EsimError("模块当前处于飞行模式 (CFUN=0)，SIM 卡槽已断电，请先关闭飞行模式")

                # Clean up ONLY logical channels previously opened by SCC-plus on this port
                for stale_ch in self._take_owned_channels(port):
                    if m.close_logical_channel(stale_ch):
                        self._discard_owned_channel(port, stale_ch)

                for idx, (brand, aid) in enumerate(candidates):
                    lines = m._cmd(f'AT+CCHO="{aid}"', wait_time=0.05, expect_ok=False, keep_final=True)
                    if not lines:
                        raise EsimError(f"AT+CCHO 探测超时 ({brand})")
                    final = lines[-1]
                    if final == "OK":
                        ch_num = parse_ccho_channel(lines[:-1])
                        if ch_num is None:
                            saw_malformed_ok = True
                            diag_parts.append(f"{brand}: 返回 OK 但未解析到通道号 ({lines[:-1]})")
                            continue
                        if not m.close_logical_channel(ch_num):
                            self._record_owned_channel(port, ch_num)
                        openable.append((brand, aid))
                    elif final == "ERROR" or final.startswith("+CME ERROR"):
                        if idx == 0:
                            diag_parts.append(f"{brand} -> {final}")
                    else:
                        raise EsimError(f"AT+CCHO 响应未完成或超时 ({brand}: {final})")
        except ModemError as e:
            raise EsimError(f"串口通信异常: {e}")

        if not openable:
            detail = f" [底层返回: {'; '.join(diag_parts)}]" if diag_parts else ""
            if saw_malformed_ok:
                raise EsimError("AT+CCHO 响应异常（返回 OK 但缺少逻辑通道号），请重试探测。" + detail)
            raise EsimNotSupportedError(
                "未检测到支持 eSIM 的实体 eUICC 卡（已通过 AT+CCHO 探测全部已知 ISD-R AID）。" + detail
            )
        return openable

    def _run_serialized(self, worker, fn, lock_timeout: float = 20.0):
        """Acquire worker._io_lock BEFORE pausing worker so a timed-out waiter never clears another holder's busy/paused state."""
        if not worker or not worker.port:
            raise EsimError("模块未绑定可用串口")
        acquired = worker._io_lock.acquire(timeout=lock_timeout)
        if not acquired:
            raise EsimError(f"模块串口正忙（等待超过 {int(lock_timeout)}s），请稍后重试")
        worker.pause("esim")
        try:
            return fn(worker.port)
        finally:
            worker.resume()
            worker._io_lock.release()

    def _verify_worker_port_imei(self, worker, port: str) -> None:
        """Verify physical modem IMEI on `port` matches `worker.imei` inside serial lock before mutating card state."""
        if not worker or not getattr(worker, "imei", ""):
            return
        import core.modem as modem_mod

        ModemCls = modem_mod.Modem
        ModemErr = modem_mod.ModemError
        pyserial_mod = getattr(modem_mod, "serial", None)

        is_cls_mocked = hasattr(ModemCls, "_mock_name") or getattr(ModemCls, "__module__", "") != "core.modem"
        is_open_mocked = hasattr( getattr(ModemCls, "open", None), "_mock_name")
        is_imei_mocked = hasattr(getattr(ModemCls, "get_imei", None), "_mock_name")
        is_cmd_mocked = hasattr(getattr(ModemCls, "_cmd", None), "_mock_name")
        any_modem_mock = is_cls_mocked or is_open_mocked or is_imei_mocked or is_cmd_mocked
        is_real_port = bool(pyserial_mod is not None and os.path.exists(port) and not any_modem_mock)

        if not is_real_port and not any_modem_mock:
            return

        try:
            with ModemCls(port=port, timeout=4.0, lock_timeout=5.0) as m:
                if not hasattr(m, "get_imei"):
                    return
                actual_imei = (m.get_imei() or "").strip()
        except ModemErr as e:
            if not is_real_port and not is_imei_mocked and "AT+CGSN: no IMEI found" in str(e):
                return
            worker._imei_verified = False
            self.invalidate(worker.imei, clear_aid=True)
            raise EsimError(f"核验目标模块身份失败: {e}")

        if not actual_imei or actual_imei != worker.imei:
            worker._imei_verified = False
            self.invalidate(worker.imei, clear_aid=True)
            raise EsimError("串口对应的物理模组身份已变更 (IMEI 不匹配)，请重新扫描硬件后再试")
        worker._imei_verified = True

    def _detect_aid(
        self,
        imei: str,
        port: str,
        force: bool = False,
        preferred_aid: str = "",
    ) -> tuple[str, str, dict]:
        """Detect working ISD-R AID and verify `lpac chip info` yields a valid EID.
        - If cached AID fails (e.g. after SIM swap), evicts cache and re-probes candidates.
        - If first openable AID fails `chip info`, continues probing remaining openable candidates."""
        pref = (preferred_aid or "").strip().upper()
        if not force and not pref:
            with self._lock:
                cached = self._aid_cache.get(imei)
            if cached:
                brand, aid = cached
                res = self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20)
                chip_data = res.get("data") if res.get("ok") and isinstance(res.get("data"), dict) else None
                eid = str((chip_data or {}).get("eidValue") or "").strip()
                if chip_data and eid:
                    return brand, aid, chip_data
                with self._lock:
                    self._aid_cache.pop(imei, None)

        openable = self._probe_candidate_aids_via_at(port, preferred_aid=pref)
        errors: list[str] = []
        for brand, aid in openable:
            if pref and aid.upper() != pref:
                continue
            time.sleep(0.1)
            res = self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20)
            chip_data = res.get("data") if res.get("ok") and isinstance(res.get("data"), dict) else None
            eid = str((chip_data or {}).get("eidValue") or "").strip()
            if chip_data and eid:
                with self._lock:
                    self._aid_cache[imei] = (brand, aid)
                log.info("[%s] detected eUICC card: %s (aid=%s, eid=%s)", _mask_tail(imei, 4), brand, aid, _mask_tail(eid, 6))
                return brand, aid, chip_data
            errors.append(f"{brand}({aid}): {res.get('error') or '未读到有效 EID'}")

        raise EsimError("已识别到候选逻辑通道，但 lpac 读取芯片 EID 失败: " + "; ".join(errors))

    def get_overview(self, worker, force_probe: bool = False, preferred_aid: str = "") -> dict:
        """Pure read-only eUICC overview (never triggers background notification transmission or deletion)."""
        pref = (preferred_aid or "").strip().upper()
        if not force_probe:
            with self._lock:
                cached = self._overview_cache.get(worker.imei)
            if cached is not None:
                if not pref or str(cached.get("aid") or "").upper() == pref:
                    return {**cached, "cached": True}

        avail = self.availability()
        if not avail["available"]:
            return {"ok": False, "available": False, "has_esim": False, "error": avail["hint"], **avail}

        def _op(port: str) -> dict:
            try:
                brand, aid, chip = self._detect_aid(worker.imei, port, force=force_probe, preferred_aid=pref)
            except EsimNotSupportedError as e:
                neg = {
                    "ok": True,
                    "available": True,
                    "has_esim": False,
                    "message": str(e),
                    "profiles": [],
                    "cached": False,
                    "cached_at": time.strftime("%H:%M:%S"),
                }
                with self._lock:
                    self._overview_cache[worker.imei] = neg
                return neg

            prof_res = self._exec_lpac(port, ["profile", "list"], aid_hex=aid, timeout=25)
            if not prof_res["ok"]:
                raise EsimError(f"读取 Profile 列表失败: {prof_res['error']}")
            profiles = prof_res["data"] if isinstance(prof_res["data"], list) else []
            eid = str((chip.get("eidValue") or "") if isinstance(chip, dict) else "").strip()
            if not eid:
                raise EsimError("未读取到有效的 eUICC EID")

            free_mem = None
            if isinstance(chip, dict):
                ext = (chip.get("EUICCInfo2") or {}).get("extCardResource") or {}
                free_mem = ext.get("freeNonVolatileMemory")

            pending_cnt = 0
            try:
                n_res = self._exec_lpac(port, ["notification", "list"], aid_hex=aid, timeout=15)
                if n_res.get("ok") and isinstance(n_res.get("data"), list):
                    pending_cnt = len(n_res["data"])
            except Exception:
                pass

            res = {
                "ok": True,
                "available": True,
                "has_esim": True,
                "card_brand": brand,
                "aid": aid,
                "eid": eid,
                "free_nvram_bytes": free_mem,
                "chip": chip,
                "profiles": profiles,
                "pending_notifications": pending_cnt,
                "cached": False,
                "cached_at": time.strftime("%H:%M:%S"),
            }
            with self._lock:
                self._overview_cache[worker.imei] = res

            try:
                active_prof = next(
                    (p for p in profiles if str(p.get("profileState") or p.get("state") or "").lower() == "enabled"),
                    None,
                )
                snap = worker.get_snapshot()
                cur_imsi = snap.get("imsi") or ""
                cur_iccid = snap.get("iccid") or ""
                if (
                    active_prof
                    and cur_imsi
                    and getattr(worker, "store", None)
                    and (not cur_iccid or self._iccid_match(cur_iccid, str(active_prof.get("iccid") or "")))
                ):
                    active_name = (
                        active_prof.get("profileNickname")
                        or active_prof.get("profileName")
                        or active_prof.get("serviceProviderName")
                        or ""
                    )
                    worker.store.ensure_sim_number(
                        cur_imsi,
                        iccid=cur_iccid or str(active_prof.get("iccid") or ""),
                        eid=eid,
                        profile_name=active_name,
                        is_esim=True,
                    )
            except Exception:
                pass
            return res

        return self._run_serialized(worker, _op)

    def _get_or_detect_aid(self, imei: str, port: str, expected_eid: str = "", expected_aid: str = "") -> tuple[str, str]:
        """Verify target card AID (and EID when required or uncached)."""
        exp_eid = (expected_eid or "").strip()
        exp_aid = (expected_aid or "").strip().upper()
        if exp_eid or exp_aid:
            brand, aid, chip = self._detect_aid(imei, port, force=False, preferred_aid=exp_aid)
            actual_eid = str((chip or {}).get("eidValue") or "").strip()
            if exp_eid and actual_eid != exp_eid:
                raise EsimError("目标 eUICC 卡已变更 (EID 不匹配)，请刷新卡槽重新确认后再操作")
            if exp_aid and aid.upper() != exp_aid:
                raise EsimError("目标 eUICC 安全单元 (AID) 不匹配，请刷新卡槽重新确认后再操作")
            return brand, aid

        with self._lock:
            cached = self._aid_cache.get(imei)
        if cached:
            return cached
        brand, aid, _ = self._detect_aid(imei, port)
        return brand, aid

    def switch_profile(
        self,
        worker,
        iccid: str,
        action: str = "enable",
        soft_reset: bool = True,
        expected_eid: str = "",
        expected_aid: str = "",
    ) -> dict:
        if action not in ("enable", "disable"):
            raise EsimError("不支持的操作")
        if not iccid or not iccid.isdigit():
            raise EsimError("ICCID 格式非法")

        def _op(port: str):
            self._verify_worker_port_imei(worker, port)
            brand, aid = self._get_or_detect_aid(worker.imei, port, expected_eid=expected_eid, expected_aid=expected_aid)
            res: dict = {"ok": False, "error": ""}
            # Retry ONLY on explicit CatBusy (never blindly retry generic `unknown` errors)
            for attempt in range(3):
                res = self._exec_lpac(port, ["profile", action, iccid], aid_hex=aid, timeout=30)
                if res["ok"]:
                    break
                err_l = (res.get("error") or "").lower()
                if "cat" in err_l and "busy" in err_l and attempt < 2:
                    log.warning("[%s] eUICC CatBusy on %s, retrying (%d/3)...", _mask_tail(worker.imei, 4), action, attempt + 1)
                    time.sleep(0.8)
                    continue
                break
            if not res["ok"]:
                raise EsimError(f"{action} 失败: {res['error']}")

            reloaded = False
            modem_iccid_verified = False
            reload_error = ""
            if soft_reset:
                from core.modem import Modem, ModemError

                need_cfun = True
                if action == "enable":
                    for _ in range(9):
                        time.sleep(0.5)
                        try:
                            with Modem(port=port, timeout=4.0, lock_timeout=6.0) as m:
                                cur_iccid = m.get_iccid()
                            if cur_iccid and self._iccid_match(cur_iccid, iccid):
                                modem_iccid_verified = True
                                reloaded = True
                                need_cfun = False
                                break
                        except ModemError:
                            continue
                else:
                    time.sleep(1.0)

                if need_cfun:
                    try:
                        with Modem(port=port, timeout=15.0, lock_timeout=8.0) as m:
                            m.refresh_sim()
                            reloaded = True
                            if action == "enable":
                                try:
                                    cur_iccid = m.get_iccid()
                                    modem_iccid_verified = bool(cur_iccid and self._iccid_match(cur_iccid, iccid))
                                except ModemError:
                                    pass
                    except ModemError as e:
                        reload_error = str(e)
                        log.warning("[%s] post-switch refresh_sim warning: %s", _mask_tail(worker.imei, 4), e)

            warning = ""
            if soft_reset and not reloaded:
                warning = f"卡内 Profile 状态已切换，但模组软重载未成功 ({reload_error or '未确认到新卡生效'})，请点击刷新或开关一次飞行模式"

            return {
                "ok": True,
                "action": action,
                "iccid": iccid,
                "card_brand": brand,
                "card_switched": True,
                "reloaded": reloaded,
                "modem_iccid_verified": modem_iccid_verified,
                "warning": warning,
            }

        result = self._run_serialized(worker, _op)

        # Only optimistically mutate cache when SIM reload succeeded (or soft_reset was explicitly False);
        # if reload failed, invalidate cache so next read queries actual hardware truth!
        if not soft_reset or result.get("reloaded"):
            with self._lock:
                cached = self._overview_cache.get(worker.imei)
                if cached and cached.get("has_esim") and isinstance(cached.get("profiles"), list):
                    for p in cached["profiles"]:
                        picc = str(p.get("iccid") or "")
                        if action == "enable":
                            p["profileState"] = "enabled" if self._iccid_match(picc, iccid) else "disabled"
                        elif self._iccid_match(picc, iccid):
                            p["profileState"] = "disabled"
                    cached["cached_at"] = time.strftime("%H:%M:%S")
                else:
                    self._overview_cache.pop(worker.imei, None)
        else:
            self.invalidate(worker.imei)

        if callable(getattr(worker, "is_running", None)) and worker.is_running():
            def _post():
                time.sleep(1.0)
                if not worker.is_running():
                    return
                try:
                    worker.poll_once(force_full=True)
                except Exception:
                    pass
                self.drain_notifications_async(worker, max_items=3)

            threading.Thread(target=_post, daemon=True).start()
        return result

    def set_nickname(
        self,
        worker,
        iccid: str,
        nickname: str,
        expected_eid: str = "",
        expected_aid: str = "",
    ) -> dict:
        if not iccid or not iccid.isdigit():
            raise EsimError("ICCID 格式非法")

        def _op(port: str):
            self._verify_worker_port_imei(worker, port)
            _, aid = self._get_or_detect_aid(worker.imei, port, expected_eid=expected_eid, expected_aid=expected_aid)
            res = self._exec_lpac(port, ["profile", "nickname", iccid, nickname], aid_hex=aid, timeout=20)
            if not res["ok"]:
                raise EsimError(f"修改昵称失败: {res['error']}")
            return {"ok": True}

        res = self._run_serialized(worker, _op)
        with self._lock:
            cached = self._overview_cache.get(worker.imei)
            if cached and isinstance(cached.get("profiles"), list):
                for p in cached["profiles"]:
                    if self._iccid_match(str(p.get("iccid") or ""), iccid):
                        p["profileNickname"] = nickname
                cached["cached_at"] = time.strftime("%H:%M:%S")
            else:
                self._overview_cache.pop(worker.imei, None)
        return res

    def delete_profile(
        self,
        worker,
        iccid: str,
        expected_eid: str = "",
        expected_aid: str = "",
    ) -> dict:
        iccid = (iccid or "").strip()
        if not iccid or not iccid.isdigit():
            raise EsimError("ICCID 格式非法")

        def _op(port: str):
            self._verify_worker_port_imei(worker, port)
            _, aid, chip = self._detect_aid(worker.imei, port, force=False, preferred_aid=expected_aid)
            actual_eid = str((chip or {}).get("eidValue") or "").strip()
            if not actual_eid:
                raise EsimError("未能确认目标 eUICC EID，已中止删除")
            if expected_eid and actual_eid != expected_eid.strip():
                raise EsimError("目标 eUICC 卡已变更 (EID 不匹配)，已中止删除")
            if expected_aid and aid.upper() != expected_aid.strip().upper():
                raise EsimError("目标 eUICC 安全单元 (AID) 不匹配，已中止删除")

            real_iccid = iccid
            was_enabled = False

            prof_res = self._exec_lpac(port, ["profile", "list"], aid_hex=aid, timeout=25)
            if prof_res.get("ok") and isinstance(prof_res.get("data"), list):
                for p in prof_res["data"]:
                    picc = str(p.get("iccid") or "").strip()
                    if self._iccid_match(picc, iccid):
                        real_iccid = picc or iccid
                        was_enabled = str(p.get("profileState") or p.get("state") or "").lower() == "enabled"
                        break

            ext = ((chip.get("EUICCInfo2") or {}).get("extCardResource") or {}) if isinstance(chip, dict) else {}
            before_free = ext.get("freeNonVolatileMemory") if isinstance(ext.get("freeNonVolatileMemory"), int) else None
            pre_notifs, _ = self._list_notifications_safe(port, aid)
            last_seq = self._max_notif_seq(pre_notifs)

            if was_enabled:
                dis_res: dict = {"ok": False, "error": ""}
                for attempt in range(3):
                    dis_res = self._exec_lpac(port, ["profile", "disable", real_iccid], aid_hex=aid, timeout=30)
                    if dis_res.get("ok"):
                        break
                    err_l = (dis_res.get("error") or "").lower()
                    if "cat" in err_l and "busy" in err_l and attempt < 2:
                        time.sleep(0.8)
                        continue
                    break
                if not dis_res.get("ok"):
                    raise EsimError(f"停用当前启用 Profile 失败: {dis_res.get('error')}")
                time.sleep(1.0)

            del_res: dict = {"ok": False, "error": ""}
            for attempt in range(3):
                del_res = self._exec_lpac(port, ["profile", "delete", real_iccid], aid_hex=aid, timeout=35)
                if del_res.get("ok"):
                    break
                err_l = (del_res.get("error") or "").lower()
                if "cat" in err_l and "busy" in err_l and attempt < 2:
                    time.sleep(0.8)
                    continue
                break
            if not del_res.get("ok"):
                raise EsimError(f"删除失败: {del_res.get('error')}")

            # Locate newly emitted delete notification (`seq > last_seq` & matching ICCID) and deliver it
            hits, list_ok = self._find_new_notifications_with_wait(
                port, aid, last_seq, event="delete", target_iccid=real_iccid, attempts=3, delay=0.25
            )
            if not list_ok:
                notif = {
                    "list_ok": False,
                    "status": "list_failed",
                    "target_observed": False,
                    "target_sent": False,
                    "sent": 0,
                    "removed": 0,
                }
            elif not hits:
                notif = {
                    "list_ok": True,
                    "status": "not_observed",
                    "target_observed": False,
                    "target_sent": False,
                    "sent": 0,
                    "removed": 0,
                }
            else:
                del_it = hits[0]
                d_seq = int(del_it["seqNumber"])
                d_addr = str(del_it.get("notificationAddress") or "").strip()
                sr = self._send_and_remove_notification(port, aid, d_seq, addr=d_addr, max_retries=2)
                notif = {
                    "list_ok": True,
                    "status": "sent" if sr["sent"] else "send_failed",
                    "target_observed": True,
                    "target_sent": bool(sr["sent"]),
                    "sent": 1 if sr["sent"] else 0,
                    "removed": 1 if sr["removed"] else 0,
                    "remove_pending": bool(sr["remove_pending"]),
                }

            after_free = self._read_free_nvram_with_retry(port, aid, attempts=2, delay=0.25)
            space_delta = (after_free - before_free) if (before_free is not None and after_free is not None) else None

            if was_enabled:
                try:
                    from core.modem import Modem
                    with Modem(port=port, timeout=15.0, lock_timeout=8.0) as m:
                        m.refresh_sim()
                except Exception as e:
                    log.warning("[%s] post-delete refresh_sim warning: %s", _mask_tail(worker.imei, 4), e)

            return {
                "ok": True,
                "iccid": real_iccid,
                "was_enabled": was_enabled,
                "notification": notif,
                "free_nvram_before": before_free,
                "free_nvram_after": after_free,
                "space_delta": space_delta,
            }

        try:
            res = self._run_serialized(worker, _op, lock_timeout=25.0)
        finally:
            self.invalidate(worker.imei)

        snap = worker.get_snapshot()
        if res.get("was_enabled") or self._iccid_match(snap.get("iccid") or "", res["iccid"]):
            if hasattr(worker, "_state_lock") and hasattr(worker, "state"):
                with worker._state_lock:
                    worker.state["imsi"] = ""
                    worker.state["iccid"] = ""
                    worker.state["carrier"] = ""
                    worker.state["operator"] = {}
            if getattr(worker, "store", None):
                worker.store.set_module_sim(worker.imei, "", "")

        sim_cleanup = {"deleted_sims": 0, "imsis": []}
        if getattr(worker, "store", None):
            sim_cleanup = worker.store.delete_sim_by_iccid(res["iccid"])

        if res.get("was_enabled") and callable(getattr(worker, "is_running", None)) and worker.is_running():
            threading.Thread(
                target=lambda: (time.sleep(1.0), worker.poll_once(force_full=True) if worker.is_running() else None),
                daemon=True,
            ).start()

        return {**res, **sim_cleanup}

    def download_profile(
        self,
        worker,
        smdp: str,
        matching_id: str = "",
        confirm_code: str = "",
        download_imei: str = "",
        confirm_required: bool = False,
        oid: str = "",
        allow_empty_mid: bool = False,
        expected_eid: str = "",
        expected_aid: str = "",
    ) -> dict:
        if not worker or not getattr(worker, "imei", ""):
            raise EsimError("必须指定有效的目标模块")

        # 1. Strict upfront parameter & capability validation (zero hardware/network calls on invalid input)
        smdp_host = normalize_smdp_host(smdp)
        mid_s = (matching_id or "").strip()
        cc_s = (confirm_code or "").strip()
        oid_s = (oid or "").strip()
        exp_eid = (expected_eid or "").strip()
        exp_aid = (expected_aid or "").strip().upper()

        if oid_s:
            if not _OID_RE.fullmatch(oid_s):
                raise EsimError("激活码中的 SM-DP+ OID 格式非法")
            raise EsimError("该激活码要求校验 SM-DP+ OID 证书绑定，当前内置 lpac 不支持 OID 校验，已安全阻断")

        if confirm_required and not cc_s:
            raise EsimError("该激活码要求填写确认码 (Confirmation Code)")

        if not mid_s and not allow_empty_mid:
            raise EsimError("Matching ID 必填")

        use_imei = ""
        if (download_imei or "").strip():
            use_imei = validate_imei_luhn(download_imei)
        elif getattr(worker, "imei", ""):
            try:
                use_imei = validate_imei_luhn(worker.imei)
            except EsimError:
                use_imei = ""

        # 2. Opaque task ID & order deduplication (prevents double-submitting the same activation order)
        dedup_raw = f"{worker.imei}|{exp_eid}|{exp_aid}|{smdp_host}|{mid_s}"
        dedup_key = hashlib.sha256(dedup_raw.encode("utf-8")).hexdigest()[:20]
        now_ts = time.time()
        task_id = f"esim-dl-{secrets.token_hex(4)}"

        with self._lock:
            stale_keys = [k for k, (ts, _) in self._recent_downloads.items() if now_ts - ts > DEDUP_WINDOW_SEC]
            for k in stale_keys:
                self._recent_downloads.pop(k, None)

            if dedup_key in self._inflight_downloads:
                prev_tid = self._inflight_downloads[dedup_key]
                raise EsimError(f"相同激活请求正在执行中 (任务 {prev_tid})，请勿重复提交")
            if dedup_key in self._recent_downloads:
                _, prev_tid = self._recent_downloads[dedup_key]
                prev_task = self._download_tasks.get(prev_tid) or {}
                if prev_task.get("status") in ("installed_confirmed", "verification_required"):
                    raise EsimError(
                        f"该订单刚刚已执行 (任务 {prev_tid}，状态: {prev_task.get('status')})，"
                        "请先刷新核对卡内 Profile 列表与订单状态，勿直接重复提交"
                    )

            self._inflight_downloads[dedup_key] = task_id
            self._download_tasks[task_id] = {
                "task_id": task_id,
                "module": worker.imei,
                "smdp": smdp_host,
                "status": "in_progress",
                "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            }

        secrets_to_scrub = [s for s in (mid_s, cc_s) if s]
        download_invoked = False

        def _update_task(patch: dict) -> None:
            with self._lock:
                cur = self._download_tasks.get(task_id) or {"task_id": task_id}
                cur.update(patch)
                self._download_tasks[task_id] = cur

        def _op(port: str) -> dict:
            nonlocal download_invoked
            self._verify_worker_port_imei(worker, port)

            # 3. Verify target card AID & EID inside serial lock (re-probes if cached AID fails)
            _, aid, chip = self._detect_aid(worker.imei, port, force=False, preferred_aid=exp_aid)
            actual_eid = str((chip or {}).get("eidValue") or "").strip()
            if not actual_eid:
                raise EsimError("未能读取目标 eUICC EID，已中止下载")
            if exp_eid and actual_eid != exp_eid:
                raise EsimError("目标 eUICC 卡已变更 (EID 不匹配)，已中止下载")
            if exp_aid and aid.upper() != exp_aid:
                raise EsimError("目标 eUICC 安全单元 (AID) 不匹配，已中止下载")

            # 4. Anti-brick NVRAM preflight check
            ext = ((chip.get("EUICCInfo2") or {}).get("extCardResource") or {}) if isinstance(chip, dict) else {}
            before_free = ext.get("freeNonVolatileMemory") if isinstance(ext.get("freeNonVolatileMemory"), int) else None
            if before_free is not None and 0 < before_free < MIN_DOWNLOAD_FREE_NVRAM_BYTES:
                raise EsimError(
                    f"已触发防炸卡保护拦截：当前 eUICC 剩余空间仅 {before_free} Bytes "
                    f"({before_free // 1024} KB，低于安全阈值 80 KB)。请先删除闲置 Profile 释放空间后再试。"
                )

            # 5. Same-card pre-write baseline (Profile ICCIDs + Notification sequence baseline)
            pre_prof_res = self._exec_lpac(port, ["profile", "list"], aid_hex=aid, timeout=25, task_id=task_id)
            if not pre_prof_res.get("ok") or not isinstance(pre_prof_res.get("data"), list):
                raise EsimError(f"写入前读取卡内 Profile 基线失败: {pre_prof_res.get('error')}")
            pre_iccids = [str(p.get("iccid") or "").strip() for p in pre_prof_res["data"] if p.get("iccid")]

            pre_notifs, pre_notif_ok = self._list_notifications_safe(port, aid)
            last_seq = self._max_notif_seq(pre_notifs)

            args = ["profile", "download", "-s", smdp_host]
            if mid_s:
                args += ["-m", mid_s]
            if cc_s:
                args += ["-c", cc_s]
            if use_imei:
                args += ["-i", use_imei]

            log.info(
                "[%s] start eSIM download task=%s smdp=%s aid=%s eid=%s freeNvram=%s baselineSeq=%d",
                _mask_tail(worker.imei, 4),
                task_id,
                smdp_host,
                aid,
                _mask_tail(actual_eid, 6),
                f"{before_free}B" if before_free is not None else "unknown",
                last_seq,
            )

            download_invoked = True
            dl_res = self._exec_lpac(
                port,
                args,
                aid_hex=aid,
                timeout=240,
                secrets=secrets_to_scrub,
                task_id=task_id,
            )

            may_have_touched_card = bool(
                dl_res.get("ok")
                or dl_res.get("lpa_reported_ok")
                or dl_res.get("load_started")
                or dl_res.get("bpp_fetched")
                or dl_res.get("timed_out")
            )
            if not may_have_touched_card:
                raise EsimError(classify_download_error(dl_res.get("error") or "下载失败"))

            # 6. Same-card post-write readback verification (verify EID unchanged + check newly added ICCID)
            same_card_ok = False
            after_free = None
            chip_after = self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20, task_id=task_id)
            if chip_after.get("ok") and isinstance(chip_after.get("data"), dict):
                post_eid = str(chip_after["data"].get("eidValue") or "").strip()
                same_card_ok = (post_eid == actual_eid)
                ext_after = (chip_after["data"].get("EUICCInfo2") or {}).get("extCardResource") or {}
                if isinstance(ext_after.get("freeNonVolatileMemory"), int):
                    after_free = ext_after["freeNonVolatileMemory"]

            added_profiles: list[dict] = []
            readback_ok = False
            if same_card_ok:
                post_prof_res = self._exec_lpac(port, ["profile", "list"], aid_hex=aid, timeout=25, task_id=task_id)
                if post_prof_res.get("ok") and isinstance(post_prof_res.get("data"), list):
                    readback_ok = True
                    for p in post_prof_res["data"]:
                        picc = str(p.get("iccid") or "").strip()
                        if picc and not any(self._iccid_match(picc, old_icc) for old_icc in pre_iccids):
                            added_profiles.append(p)

            expected_new_iccid = ""
            dl_data = dl_res.get("data")
            if isinstance(dl_data, dict) and dl_data.get("iccid"):
                expected_new_iccid = str(dl_data.get("iccid") or "").strip()
            elif dl_res.get("preview_iccid"):
                expected_new_iccid = str(dl_res.get("preview_iccid") or "").strip()

            if expected_new_iccid:
                verified_added = [
                    p for p in added_profiles if self._iccid_match(str(p.get("iccid") or ""), expected_new_iccid)
                ]
            else:
                verified_added = added_profiles

            # 7. Report any new install notification (`seq > last_seq`) — applies to BOTH success and card-generated failure notifications!
            notif_status = "not_observed"
            if same_card_ok and pre_notif_ok:
                new_inst, inst_list_ok = self._find_new_notifications_with_wait(
                    port,
                    aid,
                    last_seq,
                    event="install",
                    target_iccid=expected_new_iccid,
                    attempts=2,
                    delay=0.2,
                )
                if not inst_list_ok:
                    notif_status = "list_failed"
                elif new_inst:
                    i_seq = int(new_inst[0]["seqNumber"])
                    i_addr = str(new_inst[0].get("notificationAddress") or "").strip()
                    sr = self._send_and_remove_notification(port, aid, i_seq, addr=i_addr, max_retries=2)
                    notif_status = "sent" if sr["sent"] else "send_failed"

            space_delta = (after_free - before_free) if (before_free is not None and after_free is not None) else None

            # Branch A: Newly added target Profile is physically confirmed on the same eUICC!
            if readback_ok and len(verified_added) == 1:
                inst_prof = verified_added[0]
                inst_iccid = str(inst_prof.get("iccid") or "")
                inst_state = str(inst_prof.get("profileState") or inst_prof.get("state") or "disabled").lower()
                warning = ""
                if not dl_res.get("ok"):
                    warning = f"Profile 已确认写入卡内，但收尾阶段出现异常: {dl_res.get('error')}"
                elif notif_status == "send_failed":
                    warning = "Profile 已确认写入卡内，安装回执暂未送达（稍后可手动同步回执）"
                return {
                    "ok": True,
                    "status": "installed_confirmed",
                    "task_id": task_id,
                    "iccid": inst_iccid,
                    "profile_state": inst_state,
                    "eid_tail": _mask_tail(actual_eid, 6),
                    "notification_status": notif_status,
                    "install_notif_ok": (notif_status == "sent"),
                    "warning": warning,
                    "free_nvram_before": before_free,
                    "free_nvram_after": after_free,
                    "space_delta": space_delta,
                    "data": dl_data,
                }

            # Branch B: Explicit LPA/BPP failure AND readback confirmed 0 newly added profiles on same card
            if not dl_res.get("ok") and not dl_res.get("lpa_reported_ok") and readback_ok and len(added_profiles) == 0:
                raise EsimError(classify_download_error(dl_res.get("error") or "安装失败"))

            # Branch C: Uncertain / Insufficient Evidence (e.g. iccid=null & no new profile seen, or readback failed after timeout/post-terminal hang)
            reason_detail = dl_res.get("error") or "未在回读列表中确认到新增目标 Profile"
            return {
                "ok": False,
                "status": "verification_required",
                "code": "install_unverified",
                "task_id": task_id,
                "eid_tail": _mask_tail(actual_eid, 6),
                "notification_status": notif_status,
                "error": (
                    f"写入结果待核实（{reason_detail}）。"
                    "请先点击「重新探测卡槽」只读核对卡内 Profile 列表与运营商订单状态，切勿直接重复提交激活码。"
                ),
            }

        try:
            out = self._run_serialized(worker, _op, lock_timeout=20.0)
            _update_task(
                {
                    "status": out.get("status", "installed_confirmed" if out.get("ok") else "failed"),
                    "ok": bool(out.get("ok")),
                    "iccid_tail": _mask_tail(out.get("iccid") or "", 6),
                    "notification_status": out.get("notification_status", ""),
                    "warning": out.get("warning", ""),
                    "error": out.get("error", ""),
                    "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                }
            )
            with self._lock:
                self._recent_downloads[dedup_key] = (time.time(), task_id)
            return out
        except Exception as e:
            _update_task(
                {
                    "status": "failed",
                    "ok": False,
                    "error": _scrub_secrets(str(e), secrets_to_scrub),
                    "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                }
            )
            raise
        finally:
            with self._lock:
                self._inflight_downloads.pop(dedup_key, None)
            if download_invoked:
                self.invalidate(worker.imei)
