"""SCC-plus eSIM manager backed by lpac or an isolated libeuicc worker.

Design (v1.16.4):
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
from contextlib import nullcontext

import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile

from config import VERSION
from core import esim_network
from core.esim_tasks import EsimError, Journal, fingerprint

log = logging.getLogger("scc-plus.esim")

MIN_DOWNLOAD_FREE_NVRAM_BYTES = 81920  # 80 KB anti-brick preflight threshold
DEFAULT_ES10X_MSS = "120"  # Aligned with VoHive lpa.Options{MSS: 120}
MAX_STDERR_CAPTURE_BYTES = 32768

# Pinned SHA-256 digests for bundled post-#436 lpac 2.3.0.r469.2b8cfbcd2cd1 binaries
PINNED_LPAC_SHA256: dict[str, dict[str, str]] = {
    "aarch64": {
        "lpac": "34babd659aeed1f151d2f3d442d6ad5c587742067c2d462ca54d98f54965be5e",
        "driver/driver_apdu_stdio.so": "62f0066ababfca40ea8acea8c0d53405b43b70e3615cc5c06a20432b53d2396c",
        "driver/driver_http_curl.so": "16ca3dc4456f126506c86d2cc28784727b0d8e0065b6a43bd9ac81fc8fdd3148",
        "driver/driver_http_stdio.so": "13f28101fbabf06082fb023fc95241b00b93a2f191b7b0e448449f7d8384bb28",
        "lib/libeuicc.so": "8efa9c988dfe81ea537145cf6ef3249ca3884c629280dca2929f069b7b906b9d",
        "lib/libeuicc-drivers.so.2": "93d2a1815ca017657da86923744840556f60baef45c8696c1ea137ddc3f15596",
        "lib/libeuicc-driver-loader.so.2": "b3ff9665b68bb5537409923f99dfef9e9e5ff744c7a7a4699b75dc1dc7d8bc97",
        "lib/liblpac-utils.so": "451f66f101158abbdeafdf82691c62d0a8a6b6cb9192e33768715c971a5cdd5c"
    },
    "x86_64": {
        "lpac": "72ddb30f4beaa1bad238824cea43e546cdf19db1917f6e5aa6e342d33eecd91b",
        "driver/driver_apdu_stdio.so": "f013c5a0f912ddda79bfd02d1e3d4c4095de7917fcf5a4a347cf7df003e6e226",
        "driver/driver_http_curl.so": "adfcea421e44f19122db31dc179057bd149072ac05706b19b2b6058bc5785433",
        "driver/driver_http_stdio.so": "95675d1bd4eedc0cd848d4f834a14d3046b3c8b8d331a0e8bf9dfbbaa67e7b1c",
        "lib/libeuicc.so": "eb147ba55052818556ed0b02a01b0a8d73f351ce3bab1297a79264c4752105f1",
        "lib/libeuicc-drivers.so.2": "54dbbec8a300338b199d4192bff54c61e915ed8cd0df8872d93c11bf2e536524",
        "lib/libeuicc-driver-loader.so.2": "99031272012772348717e9137289ee2c8aeba0f81ba6435d2a2be072b37b5832",
        "lib/liblpac-utils.so": "8fff3f13c3f1942c613d49ab11d490ee2eb0e75bd9c99fa24af446e814604ccc"
    }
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
_LPAC_STAGES = frozenset((
    "es10b_get_euicc_challenge_and_info", "es9p_initiate_authentication",
    "es10b_authenticate_server", "es9p_authenticate_client", "es8p_metadata_parse",
    "es10b_prepare_download", "es9p_get_bound_profile_package",
    "es10b_load_bound_profile_package", "es10b_load_bound_profile_package:result",
    "es10b_cancel_session", "es9p_cancel_session",
))


def _order_keys(host, matching_id, eid):
    """Also honor v1.16.1 locks created with zero-padded spellings of a port."""
    name, _, port = host.lower().partition(":")
    port = str(int(port or "443"))
    names = [name if port == "443" else name + ":" + port]
    names.extend(name + ":" + port.zfill(n) for n in range(len(port) + 1, 6))
    return [fingerprint("download", h, matching_id, "" if matching_id else eid) for h in names]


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
        host = host.rsplit(":", 1)[0] + ":" + str(port_n)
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
        if s and s in out:
            out = out.replace(s, "<REDACTED>")
    out = re.sub(r"(?i)(?:AT)?\+(?:CGLA|CSIM)[:=][^\r\n]*", "<REDACTED_APDU>", out)
    out = re.sub(r"(?i)\bLPA:1\$[^\s\"']+", "<REDACTED_LPA>", out)
    out = re.sub(r"(?<![0-9])\d{15,}(?![0-9])", "<REDACTED_ID>", out)
    out = re.sub(r"(?i)\b[0-9a-f]{24,}\b", "<REDACTED_HEX>", out)
    return out


def classify_download_error(err_msg: str) -> str:
    """Translate common SGP.22 / BPP download errors to actionable Chinese hints."""
    raw = (err_msg or "").strip()
    low = raw.lower()
    if "insufficient_memory" in low or "insufficient memory" in low:
        return f"eUICC 空间不足，请先核对卡内列表、剩余空间和运营商订单（{raw}）"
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


def _receipt_host(address):
    try:
        return normalize_smdp_host(address).lower()
    except (EsimError, ValueError):
        return ""


def _notification_identity(row):
    return dict(host=_receipt_host(row["notificationAddress"]),
                operation=row["profileManagementOperation"], iccid=row["iccid"])


_READ_COMMANDS = {
    ("chip", "info"): {"BF3E035C015A", "BF3C00", "BF4300", "BF2200"},
    ("profile", "list"): {"BF2D00"},
    ("notification", "list"): {"BF2800"},
}


def _allow_read_apdu(args, channel, param):
    """Exact unsegmented ES10 reads and GET RESPONSE only, on the owned channel."""
    if not (1 <= channel <= 3 and isinstance(param, str)):
        return False
    raw = param.upper()
    cla = f"{0x80 | channel:02X}"
    if re.fullmatch(cla + r"C00000[0-9A-F]{2}", raw):
        return True
    return any(raw == f"{cla}E29100{len(body)//2:02X}{body}"
               for body in _READ_COMMANDS.get(tuple(args), ()))


class EsimManager:
    """Coordinates lpac calls per module with strict target verification & audit-safe logging."""

    def __init__(self, cfg_mgr, project_root: str):
        self.cfg_mgr = cfg_mgr
        self.project_root = project_root
        # Pin the selection at service start. A config refresh cannot switch
        # engines midway through an operation or silently retry a failed order.
        self.engine = cfg_mgr.get("esim", "engine", default="lpac") if cfg_mgr else "lpac"
        self.dns_fallback = (cfg_mgr.get("esim", "dns_fallback", default=True) is True
                             if cfg_mgr else True)
        self._native_check_cache = None
        self._aid_cache: dict[str, tuple[str, str]] = {}
        self._overview_cache: dict[str, dict] = {}
        self._probing: set[str] = set()
        self._notification_cursor: dict[str, tuple[int, int]] = {}
        self._merged_ca_path: str = ""
        self.journal = Journal(cfg_mgr.get("data_dir") if cfg_mgr else None)
        self._cached_check = None
        self._check_lock = threading.Lock()
        self._lock = threading.Lock()

    @staticmethod
    def _iccid_match(a: str, b: str) -> bool:
        sa, sb = (a or "").strip(), (b or "").strip()
        return bool(re.fullmatch(r"[0-9]{18,22}", sa) and sa == sb)

    def invalidate(self, imei: str, clear_aid: bool = False) -> None:
        with self._lock:
            self._overview_cache.pop(imei, None)
            if clear_aid:
                self._aid_cache.pop(imei, None)

    def get_download_task(self, task_id: str) -> dict | None:
        return self.journal.get(task_id)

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
            events = []
            for line in (p_hs.stdout or "").splitlines():
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if obj.get("type") == "apdu":
                    events.append(obj.get("payload", {}).get("func"))
            if events[:2] != ["connect", "logic_channel_open"]:
                return {
                    "runnable": False,
                    "version": version_str,
                    "run_error": "stdio APDU 握手自检失败（connect ecode=0 被当成错误，疑似 #436 故障构建）",
                }

            return {"runnable": True, "version": version_str or "verified", "run_error": ""}
        except Exception as e:
            return {"runnable": False, "version": "", "run_error": str(e)[:220]}

    def _self_check(self, path):
        # Repeated dashboard polls should not launch three helper processes each.
        with self._check_lock:
            stamp = (path, os.stat(path).st_mtime_ns)
            if self._cached_check:
                previous, checked_at, result = self._cached_check
                if stamp == previous and time.monotonic() - checked_at < 30:
                    return result
            result = self._verify_lpac_binary(path)
            if result["runnable"]:
                self._cached_check = (stamp, time.monotonic(), result)
            return result

    def _native_cmd(self):
        return [sys.executable, "-I", os.path.abspath(os.path.join(self.project_root, "core", "euicc_native.py"))]

    def _native_check(self):
        path = os.path.abspath(os.path.join(self.project_root, "bin", _norm_arch(), "lib", "libeuicc.so"))
        result = dict(available=False, engine="libeuicc", arch=_norm_arch(), lpac_path=path,
                      version="", can_auto_download=False, hint="libeuicc 无卡自检失败，请核对安装包和平台")
        with self._check_lock:
            try:
                info = os.stat(path)
                key = (info.st_ino, info.st_mtime_ns, info.st_size)
                if self._native_check_cache:
                    stamp, until, saved = self._native_check_cache
                    if key == stamp and time.monotonic() < until:
                        return dict(saved)
                proc = subprocess.run(self._native_cmd() + ["--check"], capture_output=True,
                                      text=True, timeout=10)
                if proc.returncode == 0 and proc.stdout.strip() == "libeuicc-2b8cfbcd2cd1":
                    result.update(available=True, version=proc.stdout.strip(), hint="", run_error="")
                    self._native_check_cache = (key, time.monotonic() + 30, dict(result))
            except (OSError, subprocess.SubprocessError):
                pass
        result["run_error"] = result["hint"]
        return result

    def availability(self) -> dict:
        if self.engine == "libeuicc":
            return self._native_check()
        if self.engine != "lpac":
            return dict(available=False, version="", hint="esim.engine 只接受 lpac 或 libeuicc",
                        engine="invalid", arch=_norm_arch(), lpac_path="", can_auto_download=False)
        return self._cli_availability()

    def _cli_availability(self) -> dict:
        path = self.find_lpac()
        arch = _norm_arch()
        chk = self._self_check(path) if path else {"runnable": False, "version": "", "run_error": ""}
        runnable = chk["runnable"]
        version_str = chk["version"]
        run_err = chk["run_error"]

        return {
            "available": bool(path) and runnable,
            "engine": "lpac",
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

        cur_st = self._cli_availability()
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
        repo_raw = f"https://raw.githubusercontent.com/jason-vr3/scc-plus/8435b7d47dc2fca3cd76651fe8ee90741eb24d73/bin/{arch}"
        buf = io.BytesIO()
        try:
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for rel in rel_files:
                    url = f"{prefix.rstrip('/')}/{repo_raw}/{rel}" if prefix else f"{repo_raw}/{rel}"
                    req = urllib.request.Request(url, headers={"User-Agent": "SCC-plus/1.16"})
                    with urllib.request.urlopen(req, timeout=30) as r:
                        data = r.read()
                    expected_sha = (PINNED_LPAC_SHA256.get(arch) or {}).get(rel)
                    if not expected_sha or hashlib.sha256(data).hexdigest() != expected_sha:
                        return {"ok": False, "error": f"文件完整性校验失败 ({rel}): SHA-256 不匹配"}
                    zf.writestr(rel, data)
        except Exception as e:
            return {"ok": False, "error": f"下载失败: {e}"}

        return self.install_lpac_bytes(f"lpac-{arch}.zip", buf.getvalue())

    def install_lpac_bytes(self, filename: str, raw: bytes) -> dict:
        if not self.journal.begin_maintenance():
            return {"ok": False, "error": "eSIM 正在使用，无法替换 lpac"}
        try:
            return self._install_lpac_bytes(filename, raw)
        finally:
            self.journal.end_maintenance()

    def _install_lpac_bytes(self, filename: str, raw: bytes) -> dict:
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
            if os.path.isdir(bak_dir) and not os.path.isdir(dst_dir):
                raise EsimError("检测到中断的升级，请先恢复旧 lpac 目录 .bak")
            shutil.rmtree(bak_dir, ignore_errors=True)
            had_old = os.path.isdir(dst_dir)
            if had_old:
                os.replace(dst_dir, bak_dir)
            try:
                os.replace(stage_dir, dst_dir)
                self._cached_check = None
            except Exception:
                if had_old and os.path.isdir(bak_dir) and not os.path.isdir(dst_dir):
                    os.replace(bak_dir, dst_dir)
                raise
            shutil.rmtree(bak_dir, ignore_errors=True)
        except Exception as e:
            shutil.rmtree(stage_dir, ignore_errors=True)
            return {"ok": False, "error": f"解压/替换失败: {e}"}

        st = self._cli_availability()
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

    def _exec_lpac(
        self,
        port: str,
        args: list[str],
        aid_hex: str = "",
        timeout: int = 45,
        secrets: list[str] | None = None,
        task_id: str = "",
        _modem=None,
        _expected_notification=None,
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

        compare = getattr(self.journal.local, "compare", None)
        engine = compare or self.engine
        if engine not in ("lpac", "libeuicc"):
            raise EsimError("esim.engine 配置无效")
        if compare and tuple(args) not in _READ_COMMANDS:
            raise EsimError("只读对比禁止此命令")
        native = engine == "libeuicc"
        if native:
            status = self._native_check()
            if not status["available"]:
                raise EsimError(status["hint"])
            lpac = self._native_cmd()[-1]
        else:
            lpac = self.find_lpac()
            if not lpac:
                raise EsimError(self._cli_availability()["hint"])
        trace = getattr(self.journal.local, "trace", None) if args[:2] == ["profile", "download"] else None
        if _modem is None and args[0] in ("profile", "notification") and args[1] != "list":
            check = dict(runnable=True, version=status["version"]) if native else self._self_check(lpac)
            if not check["runnable"]:
                raise EsimError(f"lpac 自检失败: {check['run_error']}")
            if trace and re.fullmatch(r"[0-9a-zA-Z._+-]{1,60}", check.get("version", "")):
                trace["lpac"] = check["version"]

        env, bdir = self._build_lpac_env(lpac, aid_hex=aid_hex)
        if trace and re.fullmatch("[0-9]{1,5}", env.get("LPAC_CUSTOM_ES10X_MSS", "")):
            trace["mss"] = int(env["LPAC_CUSTOM_ES10X_MSS"])
        if native:
            env.pop("LD_LIBRARY_PATH", None)
            env.pop("LD_PRELOAD", None)
            env["SCC_ESIM_DNS_FALLBACK"] = "1" if self.dns_fallback else "0"
        cmd = self._native_cmd() if native else [lpac] + args
        safe_args_str = redact_lpac_args(args)
        tag = f" [task={task_id}]" if task_id else ""
        log.info("%s(stdio->AT)%s on %s (aid=%s): %s", engine, tag, port, aid_hex or "default", safe_args_str)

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
        network_stage = ""
        network_connected = False
        returncode: int | None = None
        stderr_buf: list[str] = []
        stderr_len = 0

        t0 = time.time()
        try:
            context = nullcontext(_modem) if _modem is not None else Modem(port=port, timeout=10.0, lock_timeout=8.0)
            with context as modem:
                worker = getattr(self.journal.local, "worker", None)
                if worker and _modem is None:
                    self._check_imei(worker, modem)
                    if args[0] in ("profile", "notification") and args[1] != "list":
                        # Verify the actual eUICC on the very handle used for this command.
                        identity = self._exec_lpac(port, ["chip", "info"], aid_hex=aid_hex, timeout=20, _modem=modem)
                        self._check_card(identity, self.journal.local.eid)
                        t0 = time.time()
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
                    if native:
                        # Avoid putting credentials in argv or the environment.
                        request = args if _expected_notification is None else dict(
                            args=args, expected_notification=_expected_notification)
                        proc.stdin.write(json.dumps(request, ensure_ascii=True) + "\n")
                        proc.stdin.flush()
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

                        if native and otype == "network":
                            stage = payload.get("stage")
                            if stage == "connected":
                                network_connected = True
                                metrics = payload.get("metrics") or {}
                                log.info("eSIM TLS%s source=%s family=%s DNS=%sms TCP=%sms TLS=%sms",
                                         tag, metrics.get("source"), metrics.get("family"),
                                         metrics.get("dns_ms"), metrics.get("tcp_ms"), metrics.get("tls_ms"))
                            elif stage in ("DNS", "TCP", "TLS"):
                                network_stage = stage
                            continue
                        if otype == "progress":
                            p_msg = str(payload.get("message") or "").strip()
                            if p_msg:
                                stages.append(p_msg)
                            if trace and p_msg in _LPAC_STAGES and p_msg not in trace["stages"]:
                                trace["stages"].append(p_msg)
                                if p_msg.endswith("_cancel_session"):
                                    trace["cancel"] = "attempted_unconfirmed"
                                # A diagnostic storage fault must never interrupt the card transfer.
                                try:
                                    self.journal.checkpoint(task_id, trace)
                                except Exception:
                                    log.warning("eSIM 阶段记录未保存 task=%s", task_id)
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
                                    if active_ch or (aid_hex and param.upper() != aid_hex.upper()):
                                        raise ModemError("逻辑通道重复打开或 AID 不匹配")
                                    active_ch = modem.open_logical_channel(param)
                                    if (compare or native) and not 1 <= active_ch <= 3:
                                        raise ModemError("当前逻辑通道不支持安全映射")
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
                                ch = active_ch if not param else (
                                    int(param, 16) if re.fullmatch("[0-9a-fA-F]{1,2}", str(param)) else -1
                                )
                                closed_ok = False
                                if ch == active_ch and 1 <= ch <= 19:
                                    closed_ok = modem.close_logical_channel(ch)
                                    if not closed_ok:
                                        time.sleep(0.15)
                                        closed_ok = modem.close_logical_channel(ch)
                                if closed_ok:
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
                                    if trace and not in_cleanup:
                                        trace["apdu_count"] = trace.get("apdu_count", 0) + 1
                                    if compare and not _allow_read_apdu(args, active_ch, param):
                                        raise ModemError("只读对比禁止此 APDU")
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
                                        if trace:
                                            trace["first_apdu_error_at"] = trace.get("apdu_count", 0)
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
                            if not modem.close_logical_channel(active_ch):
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

        bpp_requested = "es9p_get_bound_profile_package" in stages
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
                "bpp_requested": bpp_requested, "bpp_fetched": load_started,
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
            "%s finished with error%s on %s (%s) in %.2fs: %s",
            engine,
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
            "bpp_requested": bpp_requested, "bpp_fetched": load_started,
            "load_started": load_started,
            "first_apdu_err": first_apdu_err,
            "cleanup_err": cleanup_summary,
            "sw_list": list(last_sw_list),
            "error": err_msg,
            # Only an explicit pre-connect error from the native worker can
            # prove no request bytes were submitted. Never use error text.
            "retry_before_post": bool(native and args[:2] == ["notification", "process"]
                                      and network_stage in ("DNS", "TCP")
                                      and lpa_terminal_seen and returncode == 1 and not network_connected
                                      and not (lpa_ok or timed_out or first_apdu_err or cleanup_summary)),
        }

    def _send_and_remove_notification(
        self,
        port: str,
        aid: str,
        seq: int,
        addr: str = "",
        max_retries: int = 1,
        base_delay: float = 2.0,
        expected: dict | None = None,
    ) -> dict:
        """Deliver a single notification (`notification process <seq>`) with verified TLS,
        and remove it from card ONLY after delivery succeeds (never resend if only remove failed)."""
        key = fingerprint(getattr(self.journal.local, "eid", ""), aid, seq, addr)
        if not self.journal.delivered(key):
            for attempt in range(max_retries + 1):
                options = {}
                if self.engine == "libeuicc" and expected is not None:
                    options["_expected_notification"] = expected
                proc_res = self._exec_lpac(port, ["notification", "process", str(seq)],
                                           aid_hex=aid, timeout=35, **options)
                if proc_res.get("ok") or proc_res.get("lpa_reported_ok"):
                    self.journal.mark_delivered(key, True)
                    break
                if not proc_res.get("retry_before_post") or attempt == max_retries:
                    return dict(sent=False, removed=False, remove_pending=False, error=proc_res.get("error"))
                log.info("eSIM 回执连接未建立，延时重试 seq=%s", seq)
                time.sleep(base_delay * 2**attempt)

        try:
            rm_res = self._exec_lpac(port, ["notification", "remove", str(seq)], aid_hex=aid, timeout=20)
            if not (rm_res.get("ok") or rm_res.get("lpa_reported_ok") or rm_res.get("timed_out")):
                time.sleep(0.2)
                rm_res = self._exec_lpac(port, ["notification", "remove", str(seq)], aid_hex=aid, timeout=20)
        except Exception:
            rm_res = {"error": "回执已发送，卡内清理待确认"}
        removed = bool(rm_res.get("ok") or rm_res.get("lpa_reported_ok"))
        if removed:
            self.journal.mark_delivered(key, False)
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

    @staticmethod
    def _validated_notifications(response: dict) -> list[dict] | None:
        """A missing, malformed or ambiguous list is not proof of an empty queue."""
        if not isinstance(response, dict) or not response.get("ok") or not isinstance(response.get("data"), list):
            return None
        items = []
        seen = set()
        for entry in response["data"]:
            if not isinstance(entry, dict):
                return None
            seq = entry.get("seqNumber")
            if isinstance(seq, str) and re.fullmatch(r"[0-9]{1,10}", seq):
                seq = int(seq)
            if type(seq) is not int or not 0 <= seq <= 2147483647 or seq in seen:
                return None
            op = entry.get("profileManagementOperation")
            if not isinstance(op, str) or op.lower() not in ("install", "enable", "disable", "delete"):
                return None
            # A failed installation can have a sequence number but no ICCID.
            if any(entry.get(k) is not None and not isinstance(entry[k], str) for k in ("iccid", "notificationAddress")):
                return None
            seen.add(seq)
            items.append(dict(entry, seqNumber=seq, profileManagementOperation=op.lower(),
                              iccid=(entry.get("iccid") or "").strip(),
                              notificationAddress=(entry.get("notificationAddress") or "").strip()))
        return items

    def _list_notifications_safe(self, port: str, aid: str) -> tuple[list[dict], bool]:
        try:
            lst = self._exec_lpac(port, ["notification", "list"], aid_hex=aid, timeout=20)
            items = self._validated_notifications(lst)
            if items is not None:
                return items, True
        except Exception:
            pass
        return [], False

    def _notification_baseline(self, port: str, aid: str) -> tuple[list[dict], bool]:
        for attempt in range(3):
            items, ok = self._list_notifications_safe(port, aid)
            if ok:
                return items, True
            if attempt < 2:
                time.sleep(0.25 * 2**attempt)
        raise EsimError("无法核实写卡前的回执列表，已停止操作。请检查卡片和串口后重试。")

    @staticmethod
    def _max_notif_seq(items: list[dict]) -> int:
        return max((it["seqNumber"] for it in items), default=-1)

    def _find_new_notifications_with_wait(
        self,
        port: str,
        aid: str,
        last_seq: int,
        event: str = "",
        target_iccid: str = "",
        attempts: int = 3,
        delay: float = 0.25,
        expected_seq: int | None = None,
    ) -> tuple[list[dict], bool]:
        ev = (event or "").lower()
        last_list_ok = False
        for i in range(attempts):
            items, last_list_ok = self._list_notifications_safe(port, aid)
            if last_list_ok:
                hits: list[dict] = []
                for it in items:
                    seq, op, icc = it["seqNumber"], it["profileManagementOperation"], it["iccid"]
                    if seq <= last_seq or (ev and op != ev) or (expected_seq is not None and seq != expected_seq):
                        continue
                    if target_iccid and icc and not self._iccid_match(icc, target_iccid):
                        continue
                    if expected_seq is not None or (target_iccid and self._iccid_match(icc, target_iccid)):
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
        *,
        target_seq: int | None = None,
        switch_receipts: tuple[dict, ...] | None = None,
        expected_notification: dict | None = None,
    ) -> dict:
        """Only explicit sync may drain an arbitrary batch. Recheck switch receipts on card."""
        items, listed = self._list_notifications_safe(port, aid)
        result = dict(list_ok=listed, total=len(items) if listed else None, sent=0, removed=0,
                      remove_pending=0, cleaned=0, remaining=len(items) if listed else None,
                      target_observed=False, target_sent=False)
        if not listed:
            return dict(result, status="list_failed")

        targeted = target_seq is not None or bool(target_iccid)
        batch = not targeted and switch_receipts is None
        limit = max(1, int(max_items))

        def priority(it):
            return (0 if it["profileManagementOperation"] in ("delete", "install") else 1, it["seqNumber"])

        if batch:
            # Rotate after *attempts*, not removals. Unreachable hosts must not starve later receipts.
            key = fingerprint(getattr(self.journal.local, "eid", ""), aid)
            ordered = sorted(items, key=priority)
            with self._lock:
                cursor = self._notification_cursor.get(key, (-1, -1))
                if not ordered:
                    self._notification_cursor.pop(key, None)
            pos = next((i for i, item in enumerate(ordered) if priority(item) > cursor), 0)
            ordered = ordered[pos:] + ordered[:pos]
        elif switch_receipts is not None:
            ordered = [it for it in items if it["profileManagementOperation"] in ("enable", "disable")
                       and it in switch_receipts]
        elif target_seq is not None:
            ordered = [it for it in items if it["seqNumber"] == target_seq]
            if expected_notification is not None:
                if (not ordered or _notification_identity(ordered[0]) != expected_notification
                        or any(it["iccid"] == expected_notification["iccid"]
                               and it["profileManagementOperation"] in ("enable", "disable")
                               and it["seqNumber"] < target_seq for it in items)):
                    raise EsimError("回执内容或顺序已变化，请重新只读核对")
        else:
            ordered = [it for it in items if it["profileManagementOperation"] == "delete"
                       and self._iccid_match(it["iccid"], target_iccid)]

        if ordered:
            # The overview contains queue counts and sequence numbers. Even a later
            # timeout can leave the old list stale after a partial delivery.
            self.invalidate(imei)
        for it in ordered[:limit]:
            seq = it["seqNumber"]
            if batch:
                with self._lock:
                    self._notification_cursor[key] = priority(it)
            receipt = self._send_and_remove_notification(
                port, aid, seq, addr=it["notificationAddress"], expected=_notification_identity(it))
            if receipt["sent"]:
                result["sent"] += 1
                if it["profileManagementOperation"] == "delete" and it["iccid"]:
                    ack = fingerprint(getattr(self.journal.local, "eid", ""), aid, it["iccid"], seq,
                                      it["notificationAddress"])
                    self.journal.deletion_delivered(ack, receipt["remove_pending"])
                if receipt["removed"]:
                    result["removed"] += 1
                else:
                    result["remove_pending"] += 1
                log.info("[%s] eSIM 回执已送达: seq=%s op=%s iccid=%s (removed=%s)",
                         _mask_tail(imei, 4), seq, it["profileManagementOperation"],
                         _mask_tail(it["iccid"], 4), receipt["removed"])
            else:
                log.warning("[%s] eSIM %s 回执未确认送达，保留在卡内: seq=%s",
                            _mask_tail(imei, 4), it["profileManagementOperation"], seq)

        result["cleaned"] = result["removed"]
        result["remaining"] = len(items) - result["removed"]
        if targeted:
            result["target_observed"] = bool(ordered)
            result["target_sent"] = bool(result["sent"])
            result["status"] = "sent" if result["sent"] else ("send_failed" if ordered else "not_observed")
        else:
            result["status"] = "partial" if result["remaining"] else ("ok" if items else "empty")
        return result

    def sync_notifications(self, worker, max_items: int = 6, expected_eid="", expected_aid="",
                           target_seq: int | None = None, expected_notification: dict | None = None) -> dict:
        """Explicit admin sync of a bounded batch or one existing sequence number."""
        if target_seq is not None and (type(target_seq) is not int or not 0 <= target_seq <= 2147483647):
            raise EsimError("回执序号非法")
        if expected_notification is not None:
            if (self.engine != "libeuicc" or target_seq is None or not isinstance(expected_notification, dict)
                    or set(expected_notification) != {"operation", "iccid", "host"}
                    or not all(isinstance(v, str) and v for v in expected_notification.values())
                    or expected_notification["operation"] not in ("enable", "disable")
                    or not re.fullmatch("[0-9]{18,22}", expected_notification["iccid"])
                    or _receipt_host(expected_notification["host"]) != expected_notification["host"]):
                raise EsimError("指定回执参数或引擎错误")

        def _op(port: str):
            self._verify_worker_port_imei(worker, port)
            _, aid = self._get_or_detect_aid(worker.imei, port, expected_eid, expected_aid)
            if expected_notification is not None:
                _, profiles = self._readback(port, aid, expected_eid)
                if not any(p["iccid"] == expected_notification["iccid"] for p in profiles):
                    raise EsimError("目标 Profile 已变化，请重新只读核对")
            return self._drain_notifications_locked(worker.imei, port, aid, max_items=max_items,
                                                    target_seq=target_seq, expected_notification=expected_notification)

        res = self._run_serialized(worker, _op, lock_timeout=20.0)
        return {"ok": res["list_ok"] if target_seq is None else res["target_sent"], **res}

    def drain_notifications_async(self, worker, expected_eid, expected_aid, *,
                                  switch_receipts: tuple[dict, ...]) -> None:
        """Send only the exact notifications captured while holding this switch's I/O lock."""
        if not switch_receipts or not worker or not worker.imei or not worker.port:
            return

        def _bg():
            try:
                def _op(port: str):
                    self._verify_worker_port_imei(worker, port)
                    _, aid = self._get_or_detect_aid(worker.imei, port, expected_eid, expected_aid)
                    return self._drain_notifications_locked(worker.imei, port, aid, switch_receipts=switch_receipts)

                self._run_serialized(worker, _op, lock_timeout=15.0)
            except Exception as e:
                log.debug("[%s] background eSIM notification sync skipped: %s", _mask_tail(worker.imei, 4), e)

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
        uncertain = False

        try:
            with Modem(port=port, timeout=5.0, lock_timeout=8.0) as m:
                worker = getattr(self.journal.local, "worker", None)
                if worker:
                    self._check_imei(worker, m)
                if m.get_flight_mode():
                    raise EsimError("模块当前处于飞行模式 (CFUN=0)，SIM 卡槽已断电，请先关闭飞行模式")

                for idx, (brand, aid) in enumerate(candidates):
                    lines = m._cmd(f'AT+CCHO="{aid}"', wait_time=0.05, expect_ok=False, keep_final=True)
                    if not lines:
                        raise EsimError(f"AT+CCHO 探测超时 ({brand})")
                    final = lines[-1]
                    if final == "OK":
                        ch_num = parse_ccho_channel(lines[:-1])
                        if ch_num is None:
                            saw_malformed_ok = True
                            diag_parts.append(f"{brand}: 返回 OK 但未解析到通道号")
                            continue
                        if not m.close_logical_channel(ch_num) and not m.close_logical_channel(ch_num):
                            raise EsimError("探测后无法关闭逻辑通道，请检查模块状态")
                        openable.append((brand, aid))
                    elif final == "ERROR" or final.startswith("+CME ERROR"):
                        if final.startswith("+CME ERROR") and final.split(":")[-1].strip() not in ("4", "not supported"):
                            uncertain = True
                        if idx == 0:
                            diag_parts.append(f"{brand} -> {final}")
                    else:
                        raise EsimError(f"AT+CCHO 响应未完成或超时 ({brand}: {final})")
        except ModemError as e:
            raise EsimError(f"串口通信异常: {e}")

        if not openable:
            detail = f" [底层返回: {'; '.join(diag_parts)}]" if diag_parts else ""
            if uncertain:
                raise EsimError("卡槽暂时无法探测，请检查 SIM 是否繁忙或未就绪" + detail)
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
        try:
            if not worker.port or (getattr(worker, "_stop_evt", None) and worker._stop_evt.is_set()):
                raise EsimError("模块已离线或已停用")
            with self.journal.serial_session(worker):
                worker.pause("esim")
                try:
                    return fn(worker.port)
                finally:
                    worker.resume()
        finally:
            worker._io_lock.release()

    def _verify_worker_port_imei(self, worker, port):
        from core.modem import Modem, ModemError
        try:
            with Modem(port=port, timeout=4.0, lock_timeout=5.0) as modem:
                self._check_imei(worker, modem)
        except ModemError as exc:
            worker._imei_verified = False
            self.invalidate(worker.imei, clear_aid=True)
            raise EsimError(f"核验目标模块身份失败: {exc}") from exc

    def _check_imei(self, worker, modem):
        actual_imei = (modem.get_imei() or "").strip()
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
        if pref and not re.fullmatch(r"(?:[A-F0-9]{2}){5,16}", pref):
            raise EsimError("AID 格式非法")
        if not force:
            with self._lock:
                cached = self._aid_cache.get(imei)
            if cached and (not pref or cached[1].upper() == pref):
                brand, aid = cached
                res = self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20)
                chip_data = res.get("data") if res.get("ok") and isinstance(res.get("data"), dict) else None
                eid = str((chip_data or {}).get("eidValue") or "").strip()
                if chip_data and eid:
                    return brand, aid, chip_data
                with self._lock:
                    self._aid_cache.pop(imei, None)

        openable = self._probe_candidate_aids_via_at(port, preferred_aid=pref)
        self.journal.local.candidates = [{"brand": b, "aid": a} for b, a in openable]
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

    def compare_readonly(self, worker):
        """Hold the worker lock across both fresh snapshots. Never switch the live engine."""
        def run(port):
            if not self._cli_availability()["available"] or not self._native_check()["available"]:
                raise EsimError("双引擎自检未通过")
            candidates = self._probe_candidate_aids_via_at(port)
            if len(candidates) != 1:
                raise EsimError("只读对比需要唯一可访问的卡槽")
            aid = candidates[0][1]
            results, queues = {}, []
            for engine in ("lpac", "libeuicc"):
                self.journal.local.compare = engine

                def read(*args):
                    result = self._exec_lpac(port, list(args), aid_hex=aid, timeout=25)
                    if not result.get("ok") or result.get("first_apdu_err") or result.get("cleanup_err"):
                        raise EsimError(f"{engine} 只读核对失败")
                    return result

                chip = read("chip", "info").get("data")
                eid = chip.get("eidValue") if isinstance(chip, dict) else None
                if not isinstance(eid, str) or not re.fullmatch("[0-9]{32}", eid):
                    raise EsimError("只读核对未读取到有效 EID")
                profiles = self._profiles(read("profile", "list"))
                notifications = self._validated_notifications(read("notification", "list"))
                if notifications is None:
                    raise EsimError("无法核对回执")
                self._check_card(read("chip", "info"), eid)
                queues.append(sorted((n["seqNumber"], n["profileManagementOperation"], n["iccid"],
                                      n["notificationAddress"]) for n in notifications))
                ext = (chip.get("EUICCInfo2") or {}).get("extCardResource") or {}
                results[engine] = dict(
                    eid=eid, aid=aid, free_nvram_bytes=ext.get("freeNonVolatileMemory"),
                    profiles=[dict(iccid=p["iccid"], profileState=p.get("profileState") or p.get("state"))
                              for p in profiles],
                    notification_list_ok=True, pending_notifications=len(notifications),
                    notification_items=[dict(seq=n["seqNumber"], operation=n["profileManagementOperation"],
                                             iccid_tail=_mask_tail(n["iccid"], 4)) for n in notifications])
            results["notifications_match"] = queues[0] == queues[1]
            results.update(engine=self.engine, dns_fallback=self.dns_fallback)
            if results["notifications_match"]:
                by_seq = {n["seqNumber"]: n for n in notifications}
                for engine in ("lpac", "libeuicc"):
                    known = {p["iccid"] for p in results[engine]["profiles"]}
                    for item in results[engine]["notification_items"]:
                        notice = by_seq[item["seq"]]
                        if item["operation"] in ("enable", "disable") and notice["iccid"] in known:
                            item.update(host=_receipt_host(notice["notificationAddress"]), profile_match=True)
            return results

        return self._run_serialized(worker, run, lock_timeout=1.0)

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
            if not prof_res.get("ok"):
                raise EsimError(f"读取 Profile 列表失败: {prof_res.get('error')}")
            profiles = self._profiles(prof_res)
            eid = str((chip.get("eidValue") or "") if isinstance(chip, dict) else "").strip()
            if not eid:
                raise EsimError("未读取到有效的 eUICC EID")

            free_mem = None
            if isinstance(chip, dict):
                ext = (chip.get("EUICCInfo2") or {}).get("extCardResource") or {}
                free_mem = ext.get("freeNonVolatileMemory")

            pending = None
            try:
                n_res = self._exec_lpac(port, ["notification", "list"], aid_hex=aid, timeout=15)
                entries = self._validated_notifications(n_res)
                if entries is not None:
                    pending = [{"seq": n["seqNumber"], "operation": n["profileManagementOperation"],
                                "iccid_tail": _mask_tail(n["iccid"], 4)} for n in entries]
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
                "pending_notifications": len(pending) if pending is not None else None,
                "notification_list_ok": pending is not None,
                "notification_items": pending,
                "aid_candidates": self.journal.local.candidates,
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
                    and self._iccid_match(cur_iccid, str(active_prof.get("iccid") or ""))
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
        if not exp_eid:
            raise EsimError("请刷新卡槽并确认 EID")
        brand, aid, chip = self._detect_aid(imei, port, force=False, preferred_aid=exp_aid)
        actual_eid = str((chip or {}).get("eidValue") or "").strip()
        if actual_eid != exp_eid:
            raise EsimError("目标 eUICC 卡已变更 (EID 不匹配)，请刷新卡槽重新确认后再操作")
        if exp_aid and aid.upper() != exp_aid:
            raise EsimError("目标 eUICC 安全单元 (AID) 不匹配，请刷新卡槽重新确认后再操作")
        self.journal.local.eid = actual_eid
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
        if not self._iccid_match(iccid, iccid):
            raise EsimError("ICCID 格式非法")

        switch_receipts = ()

        def _op(port: str):
            nonlocal switch_receipts
            self._verify_worker_port_imei(worker, port)
            brand, aid = self._get_or_detect_aid(worker.imei, port, expected_eid=expected_eid, expected_aid=expected_aid)
            _, rows = self._readback(port, aid, expected_eid)
            if not any(p["iccid"] == iccid for p in rows):
                raise EsimError("未找到目标 ICCID")
            baseline, listed = self._list_notifications_safe(port, aid)
            res: dict = {"ok": False, "error": ""}
            # Retry ONLY on explicit CatBusy (never blindly retry generic `unknown` errors)
            for attempt in range(3):
                res = self._exec_lpac(port, ["profile", action, iccid], aid_hex=aid, timeout=30)
                if res["ok"] or res.get("lpa_reported_ok"):
                    break
                err_l = (res.get("error") or "").lower()
                if "cat" in err_l and "busy" in err_l and attempt < 2:
                    log.warning("[%s] eUICC CatBusy on %s, retrying (%d/3)...", _mask_tail(worker.imei, 4), action, attempt + 1)
                    time.sleep(0.8)
                    continue
                break
            if not res["ok"] and not res.get("lpa_reported_ok"):
                raise EsimError(f"{action} 结果未确认，请刷新卡槽核对: {res.get('error')}")

            if hasattr(worker, "_state_lock"):
                with worker._state_lock:
                    worker.state.update(imsi="", iccid="", carrier="", operator={})
                if getattr(worker, "store", None):
                    worker.store.set_module_sim(worker.imei, "", "")
            _, profiles = self._readback(port, aid, expected_eid)
            selected = next((p for p in profiles if p["iccid"] == iccid), {})
            if str(selected.get("profileState") or selected.get("state") or "").lower() != action + "d":
                raise EsimError("切换后无法确认同卡 Profile 状态，请刷新卡槽核实")

            # Pin new sequence numbers while this switch still owns the port. Enabling a
            # profile may also disable a previously active one on the same card.
            if listed:
                def states(items):
                    return {p["iccid"]: str(p.get("profileState") or p.get("state") or "").lower() for p in items}

                before, after = states(rows), states(profiles)
                changes = set()
                if before[iccid] == ("disabled" if action == "enable" else "enabled"):
                    changes.add((action, iccid))
                    if action == "enable":
                        changes.update(("disable", other) for other, state in before.items()
                                       if state == "enabled" and after.get(other) == "disabled")
                if changes:
                    pending, listed = self._list_notifications_safe(port, aid)
                    last = self._max_notif_seq(baseline)
                    switch_receipts = tuple(it for it in pending if it["seqNumber"] > last
                                            and (it["profileManagementOperation"], it["iccid"]) in changes)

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
                                self._check_imei(worker, m)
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
                            self._check_imei(worker, m)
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
            if action == "enable" and not modem_iccid_verified:
                warning = "尚未核实模组已使用目标 ICCID，请刷新卡槽检查"
            if soft_reset and not reloaded:
                warning = f"卡内 Profile 状态已切换，但模组软重载未成功 ({reload_error or '未确认到新卡生效'})，请点击刷新或开关一次飞行模式"
            if not listed:
                warning = (warning + "。" if warning else "") + "无法核实切换回执，未自动上报，请检查待同步回执"

            return {
                "ok": True,
                "action": action,
                "iccid": iccid,
                "card_brand": brand,
                "aid": aid,
                "card_switched": True,
                "reloaded": reloaded,
                "modem_iccid_verified": modem_iccid_verified,
                "warning": warning,
            }

        try:
            result = self._run_serialized(worker, _op)
        finally:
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
                if switch_receipts:
                    self.drain_notifications_async(worker, expected_eid, result["aid"], switch_receipts=switch_receipts)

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
        if not self._iccid_match(iccid, iccid):
            raise EsimError("ICCID 格式非法")

        def _op(port: str):
            self._verify_worker_port_imei(worker, port)
            _, aid = self._get_or_detect_aid(worker.imei, port, expected_eid=expected_eid, expected_aid=expected_aid)
            _, rows = self._readback(port, aid, expected_eid)
            if not any(p["iccid"] == iccid for p in rows):
                raise EsimError("未找到目标 ICCID")
            res = self._exec_lpac(port, ["profile", "nickname", iccid, nickname], aid_hex=aid, timeout=20)
            if not res["ok"]:
                raise EsimError(f"修改昵称失败: {res['error']}")
            return {"ok": True}

        try:
            return self._run_serialized(worker, _op)
        finally:
            self.invalidate(worker.imei)

    @staticmethod
    def _check_card(response, expected_eid):
        chip = response.get("data")
        if (not expected_eid or not response.get("ok") or not isinstance(chip, dict)
                or str(chip.get("eidValue") or "").strip() != expected_eid):
            raise EsimError("无法确认原卡或 EID 不匹配，已停止后续操作")
        return chip

    @staticmethod
    def _profiles(response):
        rows = response.get("data")
        if not response.get("ok") or not isinstance(rows, list):
            raise EsimError("读取 Profile 列表失败")
        seen = set()
        for item in rows:
            iccid = item.get("iccid") if isinstance(item, dict) else None
            if not isinstance(iccid, str) or not re.fullmatch("[0-9]{18,22}", iccid) or iccid in seen:
                raise EsimError("Profile 列表存在无效或重复 ICCID")
            seen.add(iccid)
        return rows

    def _readback(self, port, aid, eid):
        chip = self._check_card(self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20), eid)
        rows = self._profiles(self._exec_lpac(port, ["profile", "list"], aid_hex=aid, timeout=25))
        self._check_card(self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20), eid)
        return chip, rows

    def _notify_result(self, port, aid, baseline, event, target, seq=None):
        result = dict(list_ok=False, status="list_failed", target_observed=False,
                      target_sent=False, sent=0, removed=0, remove_pending=False)
        items, ok = baseline
        if not ok:
            return result
        try:
            hits, listed = self._find_new_notifications_with_wait(
                port, aid, self._max_notif_seq(items), event, target, expected_seq=seq)
            if not listed:
                return result
            result.update(list_ok=True, status="not_observed")
            if len(hits) != 1:
                return result
            result.update(target_observed=True, status="send_failed")
            hit = hits[0]
            result["seq"] = hit["seqNumber"]
            if event == "delete":
                result["_ack"] = fingerprint(getattr(self.journal.local, "eid", ""), aid, target,
                                             hit["seqNumber"], hit["notificationAddress"])
            receipt = self._send_and_remove_notification(
                port, aid, int(hit["seqNumber"]), str(hit.get("notificationAddress") or "").strip(),
                expected=_notification_identity(hit))
            result.update(target_sent=receipt["sent"], sent=int(receipt["sent"]),
                          removed=int(receipt["removed"]), remove_pending=receipt["remove_pending"],
                          status="sent" if receipt["sent"] else "send_failed")
        except Exception:
            log.warning("回执处理异常，保留已核验的卡内操作结果")
        return result

    def _task(self, worker, kind, task_id, key, target, execute, scrub=(), legacy_keys=()):
        with self.journal.operation():
            task_id = self.journal.start(task_id, kind, key, target, worker.imei, legacy_keys=legacy_keys)
            trace = {"version": VERSION, "engine": self.engine if self.engine in ("lpac", "libeuicc") else "invalid",
                     "stages": [], "phase": "preflight"}
            progress = {"attempted": False, "trace": trace}

            def run_locked(port):
                try:
                    result = execute(port, task_id, progress)
                except Exception as exc:
                    if not progress["attempted"]:
                        raise
                    message = _scrub_secrets(str(exc), scrub)
                    if progress.get("disabled"):
                        message = "目标已停用，删除结果未确认。" + message
                    result = dict(status="verification_required", ok=False,
                                  error=message + "。请核对卡内状态和订单，勿重复提交。")
                result.update(task_id=task_id, diagnostics=trace)
                for field in ("error", "warning"):
                    if field in result:
                        result[field] = _scrub_secrets(result[field], scrub)
                # Commit before releasing the port. A following delete or manual
                # notification sync must see the corresponding card operation.
                try:
                    self.journal.finish(task_id, result)
                except Exception:
                    log.error("eSIM 最终任务记录未保存 task=%s", task_id)
                    return dict(task_id=task_id, status="verification_required", ok=False,
                                error="任务记录未保存，操作可能已完成。请核对卡内状态和订单，勿重复提交。")
                result.pop("_pending_ack", None)
                return result

            try:
                return self._run_serialized(worker, run_locked, lock_timeout=25)
            except Exception as exc:
                message = _scrub_secrets(str(exc), scrub)
                if not progress["attempted"]:
                    self.journal.finish(task_id, dict(status="failed", ok=False, error=message, diagnostics=trace))
                    raise EsimError(message) from exc
                return dict(status="verification_required", task_id=task_id, ok=False,
                            error="串口会话收尾异常，请按任务号核对结果，勿重复提交。")
            finally:
                if progress["attempted"]:
                    self.invalidate(worker.imei)

    def delete_profile(self, worker, iccid, expected_eid="", expected_aid="", task_id=""):
        iccid = (iccid or "").strip()
        if not self._iccid_match(iccid, iccid) or not expected_eid:
            raise EsimError("请确认完整的 ICCID 和 EID")

        def _op(port, task_id, progress):
            self._verify_worker_port_imei(worker, port)
            _, aid = self._get_or_detect_aid(worker.imei, port, expected_eid, expected_aid)
            chip, profiles = self._readback(port, aid, expected_eid)

            def state(rows):
                p = next((item for item in rows if item["iccid"] == iccid), {})
                return str(p.get("profileState") or p.get("state") or "").lower()

            initial = state(profiles)
            if initial not in ("enabled", "disabled"):
                raise EsimError("未找到完整匹配的 ICCID 或无法确认其状态，已取消删除")
            before_free = ((chip.get("EUICCInfo2") or {}).get("extCardResource") or {}).get("freeNonVolatileMemory")
            trace = progress["trace"]
            trace.update(phase="notification_baseline", profiles_before=len(profiles))
            baseline = self._notification_baseline(port, aid)
            was_enabled = initial == "enabled"
            trace.update(phase="disable" if was_enabled else "delete", pending_before=len(baseline[0]))
            self.journal.checkpoint(task_id, trace)
            progress["attempted"] = True
            if was_enabled:
                disabled = self._exec_lpac(port, ["profile", "disable", iccid], aid_hex=aid, timeout=30)
                time.sleep(1)
                _, current = self._readback(port, aid, expected_eid)
                if state(current) != "disabled":
                    raise EsimError("无法确认目标已停用，未执行删除")
                progress["disabled"] = True
                if getattr(worker, "store", None):
                    worker.store.set_module_sim(worker.imei, "", "")
                if hasattr(worker, "_state_lock"):
                    with worker._state_lock:
                        worker.state.update(imsi="", iccid="", carrier="", operator={})
                if not (disabled.get("ok") or disabled.get("lpa_reported_ok")):
                    raise EsimError("停用过程中断，未发出删除命令")
                trace["phase"] = "delete"
                self.journal.checkpoint(task_id, trace)

            try:
                res = self._exec_lpac(port, ["profile", "delete", iccid], aid_hex=aid, timeout=35)
            except EsimError:
                res = {"ok": False}
            trace["phase"] = "readback"
            after, current = self._readback(port, aid, expected_eid)
            trace["profiles_after"] = len(current)
            if any(item["iccid"] == iccid for item in current):
                raise EsimError("原卡内仍有目标 Profile，未确认删除")
            if {p["iccid"] for p in profiles} - {iccid} != {p["iccid"] for p in current}:
                raise EsimError("其它 Profile 列表意外变化，暂不清除本地记录")

            warnings = [] if res.get("ok") else ["删除命令收尾异常，同卡回读已确认删除"]
            cleanup = {"deleted_sims": 0, "imsis": []}
            try:
                if getattr(worker, "store", None):
                    unique = sum(p["iccid"].startswith(iccid[:19]) for p in profiles) == 1
                    cleanup = worker.store.delete_sim_by_iccid(
                        iccid, eid=expected_eid, module_imei=worker.imei if unique else "")
            except Exception:
                warnings.append("卡内已删除，本地记录清理失败，请核对号码簿")
            notif = self._notify_result(port, aid, baseline, "delete", iccid)
            trace.update(phase="complete", notification_seq=notif.get("seq"))
            if notif["status"] != "sent" or notif["remove_pending"]:
                warnings.append("删除回执尚未完成，请核对待同步回执")
            after_free = ((after.get("EUICCInfo2") or {}).get("extCardResource") or {}).get("freeNonVolatileMemory")
            delta = after_free - before_free if all(isinstance(v, int) for v in (after_free, before_free)) else None
            if was_enabled:
                try:
                    from core.modem import Modem
                    with Modem(port=port, timeout=15.0, lock_timeout=8.0) as m:
                        self._check_imei(worker, m)
                        m.refresh_sim()
                except Exception:
                    warnings.append("模组重载未确认，请刷新卡槽")
            ack = notif.pop("_ack", None)
            return dict(ok=True, status="deleted_confirmed", was_enabled=was_enabled, iccid=iccid,
                        _pending_ack=None if notif["target_sent"] else ack,
                        notification=notif, notification_status=notif["status"], warning="。".join(warnings),
                        remove_pending=notif["remove_pending"],
                        free_nvram_before=before_free, free_nvram_after=after_free, space_delta=delta, **cleanup)

        return self._task(worker, "delete", task_id, fingerprint("delete", expected_eid, iccid),
                          fingerprint(expected_eid, expected_aid.upper()), _op)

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
        task_id: str = "",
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

        if not exp_eid:
            raise EsimError("请先确认目标 EID")
        key, *legacy_keys = _order_keys(smdp_host, mid_s, exp_eid)
        secrets_to_scrub = [s for s in (mid_s, cc_s) if s]

        def _op(port, task_id, progress):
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
            self.journal.local.eid = actual_eid

            # 4. Anti-brick NVRAM preflight check
            trace = progress["trace"]
            trace["phase"] = "free_space"
            ext = ((chip.get("EUICCInfo2") or {}).get("extCardResource") or {}) if isinstance(chip, dict) else {}
            before_free = ext.get("freeNonVolatileMemory") if isinstance(ext.get("freeNonVolatileMemory"), int) else None
            if not before_free:
                before_free = self._read_free_nvram_with_retry(port, aid, attempts=2)
            if not before_free:
                raise EsimError("多次读取仍无法核实 eUICC 剩余空间，已阻止下载，请检查卡片状态")
            if before_free < MIN_DOWNLOAD_FREE_NVRAM_BYTES:
                raise EsimError(
                    f"已触发防炸卡保护拦截：当前 eUICC 剩余空间仅 {before_free} Bytes "
                    f"({before_free // 1024} KB，低于安全阈值 80 KB)。请先删除闲置 Profile 释放空间后再试。"
                )

            # 5. Same-card pre-write baseline (Profile ICCIDs + Notification sequence baseline)
            trace.update(phase="profile_baseline", free_bytes_before=before_free)
            pre_prof_res = self._exec_lpac(port, ["profile", "list"], aid_hex=aid, timeout=25, task_id=task_id)
            if not pre_prof_res.get("ok") or not isinstance(pre_prof_res.get("data"), list):
                raise EsimError(f"写入前读取卡内 Profile 基线失败: {pre_prof_res.get('error')}")
            pre_iccids = {p["iccid"] for p in self._profiles(pre_prof_res)}
            if mid_s:
                self.journal.check_reinstall(task_id, pre_iccids)

            trace.update(phase="notification_baseline", profiles_before=len(pre_iccids))
            pre_notifs, pre_notif_ok = self._notification_baseline(port, aid)
            last_seq = self._max_notif_seq(pre_notifs)

            if self.engine == "libeuicc":
                # No activation data leaves the host before this check passes.
                # Fail before 'attempted' so a DNS outage cannot consume a local order.
                trace.update(phase="network_preflight")
                ca = os.getenv("LPAC_HTTP_TRUST_STORE") or self._get_esim_trust_store()
                try:
                    metrics = esim_network.preflight(smdp_host, ca, fallback=self.dns_fallback)
                except esim_network.NetworkError as exc:
                    trace.update(network_stage=exc.stage, network_reason=exc.reason)
                    raise EsimError(f"下载前网络检查失败（{exc}），未向运营商提交订单") from None
                trace.update(network=metrics)
                log.info("eSIM 下载前检查通过 task=%s source=%s DNS=%sms TCP=%sms TLS=%sms",
                         task_id, metrics["source"], metrics["dns_ms"], metrics["tcp_ms"], metrics["tls_ms"])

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

            trace.update(phase="download", pending_before=len(pre_notifs))
            self.journal.checkpoint(task_id, trace)
            self.journal.local.trace = trace
            progress["attempted"] = True
            dl_res = self._exec_lpac(
                port,
                args,
                aid_hex=aid,
                timeout=240,
                secrets=secrets_to_scrub,
                task_id=task_id,
            )

            trace.update(timed_out=bool(dl_res.get("timed_out")), apdu_failed=bool(dl_res.get("first_apdu_err")),
                         cleanup_failed=bool(dl_res.get("cleanup_err")), load_started=bool(dl_res.get("load_started")),
                         bpp_requested=bool(dl_res.get("bpp_requested")))
            if not any(dl_res.get(k) for k in ("ok", "lpa_reported_ok", "load_started",
                                                "bpp_fetched", "bpp_requested", "timed_out")):
                error = dl_res.get("error") or "下载失败"
                # An ES9+ stage name alone does not tell us whether its response arrived.
                if re.match(r"^es9p_authenticate_client:\s*MatchingID(?: \(AC_Token or EventID\))? is refused\b",
                            error, re.I) and not trace["apdu_failed"]:
                    return dict(ok=False, status="failed", code="matching_id_refused",
                                error=classify_download_error(error) + "。请先核对订单，勿连续提交。")
                raise EsimError(classify_download_error(error))

            data = dl_res.get("data") if isinstance(dl_res.get("data"), dict) else {}
            bpp = dl_res.get("bpp_result") if isinstance(dl_res.get("bpp_result"), dict) else {}
            # Keep only symbolic lpac enum names. Never persist a raw HTTP or APDU payload.
            for field in ("bppCommandId", "errorReason"):
                value = bpp.get(field)
                if isinstance(value, str) and re.fullmatch("[a-z][a-z0-9_]{1,79}", value) and value not in secrets_to_scrub:
                    trace[field] = value
            ids = {str(v).strip() for v in (data.get("iccid"), bpp.get("iccid"), dl_res.get("preview_iccid")) if v}
            seqs = set()
            for value in (data.get("seqNumber"), bpp.get("seqNumber")):
                if value is None:
                    continue
                if isinstance(value, str) and re.fullmatch("[0-9]{1,10}", value):
                    value = int(value)
                if type(value) is not int or not 0 <= value <= 2147483647:
                    raise EsimError("无法确认安装回执序号")
                seqs.add(value)
            if len(ids) > 1 or len(seqs) > 1:
                raise EsimError("安装预览与终态的 ICCID 或回执序号冲突")
            target = next(iter(ids), "")
            seq = next(iter(seqs), None)
            # The CLI also emits an all-zero result on a transport failure.
            # A placeholder with no ICCID must not authorize sending an unrelated receipt.
            if seq == 0 and not (data.get("iccid") or bpp.get("iccid")):
                seq = None
            trace.update(phase="readback", reported_seq=seq)
            for attempt in range(2):
                after, rows = self._readback(port, aid, actual_eid)
                added = [p for p in rows if p["iccid"] not in pre_iccids]
                if added or attempt:
                    break
                time.sleep(0.5)

            trace.update(profiles_after=len(rows), added_count=len(added), phase="notification")
            notif = self._notify_result(port, aid, (pre_notifs, pre_notif_ok), "install", target, seq)
            trace.update(phase="complete", notification_seq=notif.get("seq"))
            status = notif["status"]
            if (not target or len(added) != 1 or target != added[0]["iccid"]
                    or not pre_iccids.issubset({p["iccid"] for p in rows})):
                reason = classify_download_error(dl_res["error"]) if dl_res.get("error") else "未确认唯一的新增目标 ICCID"
                return dict(ok=False, status="verification_required", notification_status=status,
                            remove_pending=notif["remove_pending"],
                            code="install_unverified", error=f"{reason}。请先核对卡内列表和订单，勿重复提交。")

            after_free = ((after.get("EUICCInfo2") or {}).get("extCardResource") or {}).get("freeNonVolatileMemory")
            warnings = []
            if not dl_res.get("ok"):
                warnings.append("Profile 已确认写入卡内，但收尾阶段出现异常")
            if status != "sent" or notif["remove_pending"]:
                warnings.append("请核对待同步的安装回执")
            return dict(ok=True, status="installed_confirmed", iccid=target,
                        profile_state=added[0].get("profileState") or added[0].get("state") or "unknown",
                        eid_tail=_mask_tail(actual_eid), notification_status=status,
                        install_notif_ok=status == "sent", remove_pending=notif["remove_pending"],
                        warning="。".join(warnings), free_nvram_before=before_free, free_nvram_after=after_free,
                        space_delta=after_free-before_free if isinstance(after_free, int) else None)

        return self._task(worker, "download", task_id, key, fingerprint(exp_eid, exp_aid), _op,
                          secrets_to_scrub, legacy_keys)
