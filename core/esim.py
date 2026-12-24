"""SCC-plus eSIM manager backed by lpac (APDU over AT: AT+CCHO/AT+CGLA/AT+CCHC).

Design:
  - Bundled multi-arch lpac binaries in bin/aarch64/lpac and bin/x86_64/lpac (zero-setup out of the box!).
  - Also supports 1-click download/update from GitHub Releases or manual upload via Web UI.
  - Auto-probes known ISD-R AIDs (GSMA, eSTK.me SE0/SE1, 9eSIM, 5ber, XeSIM, eSIM.me, LinksField, GlocalMe).
  - Serializes cleanly with ModuleWorker (pauses SMS polling & acquires worker._io_lock during eSIM ops).
"""

from __future__ import annotations

import io
import json
import logging
import os
import platform
import shutil
import subprocess
import threading
import time
import urllib.request
import zipfile

log = logging.getLogger("scc-plus.esim")

LPAC_DEFAULT_VERSION = "v2.3.0"
MIN_DOWNLOAD_FREE_NVRAM_BYTES = 81920  # 80 KB anti-brick guard (aligned with VoHive)
DEFAULT_ES10X_MSS = "120"  # Aligned with VoHive lpa.Options{MSS: 120}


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
    """Validate 15-digit IMEI with Luhn check digit (aligned with VoHive validateDownloadIMEI)."""
    s = (imei or "").strip()
    if len(s) != 15 or not s.isdigit():
        raise EsimError("无效的 IMEI：必须为 15 位数字")
    if s[14] != imei_luhn_check_digit(s[:14]):
        raise EsimError("无效的 IMEI：Luhn 校验位不正确")
    return s


def classify_download_error(err_msg: str) -> str:
    """Translate common SGP.22 / BPP download errors to actionable Chinese hints (ported from VoHive)."""
    raw = (err_msg or "").strip()
    low = raw.lower()
    if "insufficient_memory" in low or "insufficient memory" in low:
        return f"eUICC 空间不足，请先删除未使用的 Profile 后重试（{raw}）"
    if "iccid_already_exists" in low or "already exists" in low:
        return f"eUICC 中已存在相同 ICCID 的 Profile（{raw}）"
    if "interruption" in low:
        return f"eUICC 安装 Profile 时被中断，请检查串口连接与供电后重试（{raw}）"
    if "data_mismatch" in low:
        return f"eUICC 安装 Profile 时数据校验不匹配（{raw}）"
    if "ppr_not_allowed" in low:
        return f"eUICC 策略规则不允许安装该 Profile（{raw}）"
    if "matchingid" in low and ("refused" in low or "invalid" in low):
        return f"运营商拒绝了该激活码（可能已使用、过期、输错或地址不匹配）: {raw}"
    if "confirmation code" in low or "confirmationcode" in low:
        return f"需要正确的确认码 (Confirmation Code): {raw}"
    return f"下载写入失败: {raw}"


def _is_recoverable_finalize_error(err_msg: str) -> bool:
    """Mirror VoHive isRecoverableDownloadInstallFinalizeError:
    never treat explicit BPP/SM-DP+ auth rejections as recoverable, only finalize/APDU glitches."""
    low = (err_msg or "").lower()
    hard_rejects = (
        "insufficient_memory",
        "iccid_already_exists",
        "data_mismatch",
        "ppr_not_allowed",
        "matchingid",
        "es9p_initiate_authentication",
        "es9p_authenticate_client",
        "es9p_get_bound_profile_package",
    )
    if any(k in low for k in hard_rejects):
        return False
    soft_signals = (
        "apdu",
        "execution error",
        "unexpected response",
        "cancel session",
        "unknown,unknown",
        "es10b_load_bound_profile_package",
    )
    return any(k in low for k in soft_signals)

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


def _norm_arch() -> str:
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return "aarch64"
    if m in ("x86_64", "amd64"):
        return "x86_64"
    return m


def parse_lpa_string(raw: str) -> dict:
    """Parse LPA:1$<smdp>$<matching_id>[$<oid>[$<confirm_required>]] activation string."""
    s = (raw or "").strip()
    if s.upper().startswith("LPA:"):
        parts = s.split("$")
        if len(parts) >= 3:
            return {
                "ok": True,
                "smdp": parts[1].strip(),
                "matching_id": parts[2].strip(),
                "oid": parts[3].strip() if len(parts) > 3 else "",
                "confirm_required": (len(parts) > 4 and parts[4].strip() == "1"),
            }
    return {"ok": False, "error": "激活码格式应为 LPA:1$<SM-DP+地址>$<MatchingID>"}


class EsimError(Exception):
    """Raised when an eSIM operation fails."""


class EsimManager:
    """Coordinates lpac calls per module with automatic arch & AID detection."""

    def __init__(self, cfg_mgr, project_root: str):
        self.cfg_mgr = cfg_mgr
        self.project_root = project_root
        self._aid_cache: dict[str, tuple[str, str]] = {}
        self._overview_cache: dict[str, dict] = {}
        self._probing: set[str] = set()
        self._draining: set[str] = set()
        self._smdp_tls_cache: dict[str, str] = {}
        self._merged_ca_path: str = ""
        self._lock = threading.Lock()

    @staticmethod
    def _iccid_match(a: str, b: str) -> bool:
        sa, sb = (a or "").strip(), (b or "").strip()
        return bool(sa and sb and len(sa) >= 18 and len(sb) >= 18 and (sa == sb or sa.startswith(sb) or sb.startswith(sa)))

    def invalidate(self, imei: str) -> None:
        with self._lock:
            self._overview_cache.pop(imei, None)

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
                log.debug("[%s] background eSIM probe error: %s", worker.imei, e)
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
        custom = (self.cfg_mgr.get("esim", "lpac_path", default="") or "").strip()
        if custom and self._ensure_exec(custom):
            return custom

        arch = _norm_arch()
        # 1. Bundled per-arch binary (bin/aarch64/lpac or bin/x86_64/lpac)
        arch_bin = os.path.join(self.project_root, "bin", arch, "lpac")
        if self._ensure_exec(arch_bin):
            return arch_bin

        # 2. User-placed bin/lpac
        local_bin = os.path.join(self.project_root, "bin", "lpac")
        if self._ensure_exec(local_bin):
            return local_bin

        # 3. System PATH
        found = shutil.which("lpac")
        return found or ""

    def availability(self) -> dict:
        path = self.find_lpac()
        arch = _norm_arch()
        version_str = ""
        runnable = False
        run_err = ""
        if path and os.name != "nt":
            try:
                env = os.environ.copy()
                bdir = os.path.dirname(path)
                lib_dirs = [bdir, os.path.join(bdir, "lib"), os.path.join(bdir, "driver")]
                ld_path = ":".join(d for d in lib_dirs if os.path.isdir(d))
                env["LD_LIBRARY_PATH"] = ld_path + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
                # Use stdio backend during binary self-check so lpac does NOT try to talk to pcscd
                env["LPAC_APDU"] = "stdio"
                p = subprocess.run([path], env=env, cwd=bdir, capture_output=True, text=True, timeout=6)
                out = (p.stdout or p.stderr or "").strip()
                if "error while loading shared libraries" in out or "cannot open shared object" in out or "Exec format error" in out:
                    run_err = out[:220]
                else:
                    runnable = True
                    version_str = "v2.3.x-2b8cfbc"
            except Exception as e:
                run_err = str(e)
        elif path:
            runnable = True
            version_str = "bundled"

        return {
            "available": bool(path) and (runnable or os.name == "nt"),
            "lpac_path": path,
            "arch": arch,
            "version": version_str,
            "run_error": run_err,
            "can_auto_download": arch in ("aarch64", "x86_64"),
            "hint": ""
            if (path and runnable)
            else (
                f"lpac 运行检查失败 ({run_err})，请检查是否缺少 libcurl4 / libpcsclite1 等系统库"
                if path
                else f"未检测到适用于 {arch} 的 lpac，可点击「一键下载安装」或上传 lpac.zip。"
            ),
        }

    def download_lpac(self, mirror_prefix: str = "") -> dict:
        """Download official estkme-group/lpac zip for current arch and extract to bin/<arch>/."""
        arch = _norm_arch()
        if arch not in ("aarch64", "x86_64"):
            return {"ok": False, "error": f"官方预编译包暂不支持架构 {arch}，请手动编译或上传"}

        asset = f"lpac-linux-{arch}.zip"
        base_url = f"https://github.com/estkme-group/lpac/releases/download/{LPAC_DEFAULT_VERSION}/{asset}"
        prefix = (mirror_prefix or "").strip()
        if prefix:
            parsed_p = urllib.parse.urlparse(prefix)
            if parsed_p.scheme not in ("http", "https") or not parsed_p.netloc:
                return {"ok": False, "error": "镜像前缀必须以 https:// 或 http:// 开头"}
            url = prefix.rstrip("/") + "/" + base_url
        else:
            url = base_url

        try:
            req = urllib.request.Request(url, headers={"User-Agent": "SCC-plus/1.0"})
            with urllib.request.urlopen(req, timeout=45) as r:
                raw = r.read()
        except Exception as e:
            return {"ok": False, "error": f"下载失败 ({url}): {e}"}

        return self.install_lpac_bytes(asset, raw)

    def install_lpac_bytes(self, filename: str, raw: bytes) -> dict:
        """Install lpac from an uploaded/downloaded .zip or raw binary into bin/<arch>/."""
        arch = _norm_arch()
        dst_dir = os.path.join(self.project_root, "bin", arch)
        os.makedirs(dst_dir, exist_ok=True)
        try:
            if filename.lower().endswith(".zip") or raw[:2] == b"PK":
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    extracted = 0
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        bname = os.path.basename(info.filename)
                        if not bname:
                            continue
                        target = os.path.join(dst_dir, bname)
                        with zf.open(info) as src, open(target, "wb") as out:
                            shutil.copyfileobj(src, out)
                        if bname == "lpac" or bname.endswith(".so"):
                            try:
                                os.chmod(target, 0o755)
                            except OSError:
                                pass
                        extracted += 1
                    if extracted == 0:
                        return {"ok": False, "error": "压缩包为空"}
            else:
                target = os.path.join(dst_dir, "lpac")
                with open(target, "wb") as out:
                    out.write(raw)
                try:
                    os.chmod(target, 0o755)
                except OSError:
                    pass
        except Exception as e:
            return {"ok": False, "error": f"解压/写入失败: {e}"}

        st = self.availability()
        return {"ok": st["available"], "error": st["hint"] if not st["available"] else "", **st}

    def _get_esim_trust_store(self) -> str:
        """Build a combined PEM bundle (System WebPKI CAs + Official GSMA RSP Root CIs)
        inside data_dir so SM-DP+ servers using either WebPKI or GSMA Root CI1 verify cleanly."""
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
        ssl_verify: bool = True,
    ) -> dict:
        """Execute lpac using LPAC_APDU=stdio bridged to our Python Modem (AT+CCHO/CGLA/CCHC).

        Just like VoHive's ModemChannel, all serial I/O goes through our proven pyserial Modem
        driver instead of lpac's built-in C AT driver (which hangs on EC20/QDC507).
        """
        from core.modem import Modem, ModemError

        lpac = self.find_lpac()
        if not lpac:
            raise EsimError(self.availability()["hint"])

        env = os.environ.copy()
        bdir = os.path.dirname(lpac)
        lib_dirs = [bdir, os.path.join(bdir, "lib"), os.path.join(bdir, "driver")]
        ld_path = ":".join(d for d in lib_dirs if os.path.isdir(d))
        env["LD_LIBRARY_PATH"] = ld_path + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
        env["LPAC_APDU"] = "stdio"
        env["LPAC_HTTP"] = "curl"
        # Aligned with VoHive lpa.Options{MSS: 120} (2x faster than 60, safe for Quectel AT+CGLA)
        env.setdefault("LPAC_CUSTOM_ES10X_MSS", DEFAULT_ES10X_MSS)
        if ssl_verify:
            env["LPAC_HTTP_SSL_VERIFY"] = "true"
            if not env.get("LPAC_HTTP_TRUST_STORE"):
                trust_store = self._get_esim_trust_store()
                if trust_store:
                    env["LPAC_HTTP_TRUST_STORE"] = trust_store
        else:
            env.pop("LPAC_HTTP_TRUST_STORE", None)
            env["LPAC_HTTP_SSL_VERIFY"] = "false"
        if aid_hex:
            env["LPAC_CUSTOM_ISD_R_AID"] = aid_hex

        cmd = [lpac] + args
        log.info("lpac(stdio->AT) on %s (aid=%s): %s", port, aid_hex or "default", " ".join(args))

        last_payload = None
        lpa_ok = False
        last_err = ""
        apdu_err = ""
        last_sw_list: list[str] = []
        active_ch = 0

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
                deadline = time.time() + timeout
                timed_out = False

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
                            proc.kill()
                            raise EsimError(f"lpac 执行超时 ({timeout}s)")
                        line = raw_line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue

                        otype = obj.get("type")
                        payload = obj.get("payload") or {}

                        if otype == "apdu":
                            func = payload.get("func")
                            param = payload.get("param") or ""
                            resp: dict
                            if func in ("connect", "disconnect"):
                                resp = {"type": "apdu", "payload": {"ecode": 0}}
                            elif func == "logic_channel_open":
                                try:
                                    active_ch = modem.open_logical_channel(param)
                                    resp = {"type": "apdu", "payload": {"ecode": active_ch}}
                                except ModemError as e:
                                    apdu_err = f"AT+CCHO 失败: {e}"
                                    log.warning("lpac APDU error on %s: %s", port, apdu_err)
                                    resp = {"type": "apdu", "payload": {"ecode": -1}}
                            elif func == "logic_channel_close":
                                try:
                                    ch = int(param, 16) if param else active_ch
                                    modem.close_logical_channel(ch)
                                    if ch == active_ch:
                                        active_ch = 0
                                except Exception:
                                    pass
                                resp = {"type": "apdu", "payload": {"ecode": 0}}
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
                                    apdu_err = f"AT+CGLA 失败(len={len(param)}): {e}"
                                    log.warning("lpac APDU error on %s: %s", port, apdu_err)
                                    resp = {"type": "apdu", "payload": {"ecode": -1}}
                            else:
                                resp = {"type": "apdu", "payload": {"ecode": -1}}

                            proc.stdin.write(json.dumps(resp) + "\n")
                            proc.stdin.flush()

                        elif otype == "lpa":
                            if payload.get("code") == 0:
                                lpa_ok = True
                                last_payload = payload.get("data")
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
                                last_err = payload.get("message") or str(payload)

                    if timed_out:
                        raise EsimError(f"lpac 执行超时 ({timeout}s)")
                    proc.wait(timeout=max(1.0, deadline - time.time()))
                    stderr_out = (proc.stderr.read() if proc.stderr else "").strip()
                finally:
                    wd.cancel()
                    if active_ch:
                        try:
                            modem.close_logical_channel(active_ch)
                        except Exception:
                            pass
                    if proc.poll() is None:
                        proc.kill()
        except ModemError as e:
            raise EsimError(f"串口通信失败: {e}")
        except EsimError:
            raise
        except Exception as e:
            raise EsimError(f"lpac 执行异常: {e}")

        if lpa_ok and proc.returncode == 0:
            return {"ok": True, "data": last_payload}

        detail_stderr = " | ".join(
            ln.strip()
            for ln in (stderr_out or "").splitlines()
            if ln.strip() and not ln.strip().startswith("WARNING:")
        )
        if last_err and detail_stderr and detail_stderr not in last_err:
            err_msg = f"{last_err} ({detail_stderr[:240]})"
        else:
            err_msg = last_err or detail_stderr[:300] or f"lpac exit {proc.returncode}"
        if apdu_err:
            err_msg += f" | 底层串口原因: {apdu_err}"
        if last_sw_list:
            err_msg += f" [APDU SW: {','.join(last_sw_list)}]"
        log.warning("lpac failed on %s (%s): %s", port, " ".join(args), err_msg)
        return {"ok": False, "error": err_msg}

    def _send_single_notification(self, port: str, aid: str, seq: int, addr: str, timeout: int = 25) -> tuple[dict, str]:
        """Process & remove (-r) a single notification by seqNumber.
        Tries standard WebPKI TLS verification first, then automatically falls back to
        LPAC_HTTP_SSL_VERIFY=false for SM-DP+ servers using GSMA Root CI certificates."""
        cached_mode = self._smdp_tls_cache.get(addr) if addr else None
        if cached_mode != "gsma":
            r = self._exec_lpac(
                port,
                ["notification", "process", "-r", str(seq)],
                aid_hex=aid,
                timeout=timeout,
                ssl_verify=True,
            )
            if r.get("ok"):
                if addr:
                    self._smdp_tls_cache[addr] = "std"
                return r, "std"
        r2 = self._exec_lpac(
            port,
            ["notification", "process", "-r", str(seq)],
            aid_hex=aid,
            timeout=timeout,
            ssl_verify=False,
        )
        if r2.get("ok") and addr:
            self._smdp_tls_cache[addr] = "gsma"
        return r2, "gsma"

    def _send_single_notification_with_retry(
        self,
        port: str,
        aid: str,
        seq: int,
        addr: str,
        max_retries: int = 3,
        base_delay: float = 0.3,
    ) -> tuple[dict, str]:
        """Exponential backoff retry matching VoHive retryWithBackoff (3 retries, 0.3s base)."""
        delay = base_delay
        last_res: tuple[dict, str] = ({"ok": False, "error": "not attempted"}, "std")
        for attempt in range(max_retries + 1):
            res, mode = self._send_single_notification(port, aid, seq, addr, timeout=25)
            last_res = (res, mode)
            if res.get("ok"):
                return last_res
            if attempt < max_retries:
                time.sleep(delay)
                delay *= 2
        return last_res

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

    def _find_new_notification_with_wait(
        self,
        port: str,
        aid: str,
        last_seq: int,
        event: str,
        target_iccid: str = "",
        attempts: int = 3,
        delay: float = 0.3,
    ) -> dict | None:
        ev = (event or "").lower()
        for i in range(attempts):
            items, ok = self._list_notifications_safe(port, aid)
            if ok:
                for it in items:
                    try:
                        seq = int(it.get("seqNumber") or 0)
                    except (TypeError, ValueError):
                        continue
                    op = str(it.get("profileManagementOperation") or "").lower()
                    icc = str(it.get("iccid") or "").strip()
                    if seq > last_seq and (not ev or op == ev):
                        if not target_iccid or self._iccid_match(icc, target_iccid):
                            return it
            if i < attempts - 1:
                time.sleep(delay)
        return None

    def _drain_notifications_locked(self, imei: str, port: str, aid: str, target_iccid: str = "") -> dict:
        """Process eUICC notifications individually (never `-a`, avoiding head-of-line blocking).
        - Prioritizes `delete` / `install` notifications (target_iccid first).
        - Removes stale rejected `enable` / `disable` notifications locally so NVRAM never clogs.
        - Preserves unsent `delete` / `install` notifications if offline so they retry next time."""
        lst = self._exec_lpac(port, ["notification", "list"], aid_hex=aid, timeout=25)
        items = lst.get("data") if (lst.get("ok") and isinstance(lst.get("data"), list)) else []
        if not items:
            return {"total": 0, "sent": 0, "cleaned": 0, "remaining": 0, "target_sent": True}

        def _prio(it: dict) -> tuple[int, int]:
            op = str(it.get("profileManagementOperation") or "").lower()
            icc = str(it.get("iccid") or "")
            seq = int(it.get("seqNumber") or 0)
            is_target = self._iccid_match(icc, target_iccid)
            if is_target and op == "delete":
                return (0, seq)
            if op in ("delete", "install"):
                return (1, seq)
            if is_target:
                return (2, seq)
            return (3, seq)

        sent = 0
        cleaned = 0
        remaining = 0
        target_has_delete = False
        target_delete_sent = False
        dead_stale_hosts: set[str] = set()

        for it in sorted(items, key=_prio):
            seq = it.get("seqNumber")
            if seq is None:
                continue
            op = str(it.get("profileManagementOperation") or "").lower()
            addr = str(it.get("notificationAddress") or "").strip()
            icc = str(it.get("iccid") or "").strip()
            is_target_del = bool(target_iccid and self._iccid_match(icc, target_iccid) and op == "delete")
            if is_target_del:
                target_has_delete = True

            if op in ("enable", "disable") and addr and addr in dead_stale_hosts:
                rm = self._exec_lpac(port, ["notification", "remove", str(seq)], aid_hex=aid, timeout=20)
                if rm.get("ok"):
                    cleaned += 1
                else:
                    remaining += 1
                continue

            res, mode = self._send_single_notification(port, aid, seq, addr, timeout=25)
            if res.get("ok"):
                sent += 1
                if is_target_del:
                    target_delete_sent = True
                log.info(
                    "[%s] eSIM 回执上报成功: seq=%s op=%s iccid=%s -> %s (%s)",
                    imei,
                    seq,
                    op,
                    icc,
                    addr,
                    mode,
                )
            elif op in ("enable", "disable"):
                if addr:
                    dead_stale_hosts.add(addr)
                rm = self._exec_lpac(port, ["notification", "remove", str(seq)], aid_hex=aid, timeout=20)
                if rm.get("ok"):
                    cleaned += 1
                    log.info("[%s] eSIM 清理陈旧 %s 通知: seq=%s -> %s", imei, op, seq, addr)
                else:
                    remaining += 1
            else:
                remaining += 1
                log.warning(
                    "[%s] eSIM %s 回执暂未送达(保留待下次重试): seq=%s iccid=%s -> %s: %s",
                    imei,
                    op,
                    seq,
                    icc,
                    addr,
                    res.get("error"),
                )

        log.info(
            "[%s] eSIM 通知队列处理完成: 共 %d 条, 成功上报 %d 条, 清理陈旧启停 %d 条, 剩余待发 %d 条",
            imei,
            len(items),
            sent,
            cleaned,
            remaining,
        )
        return {
            "total": len(items),
            "sent": sent,
            "cleaned": cleaned,
            "remaining": remaining,
            "target_sent": (target_delete_sent if target_has_delete else True),
        }

    def drain_notifications_async(self, worker) -> None:
        """Asynchronously send & clean pending eUICC notifications without blocking UI responses."""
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
                    return self._drain_notifications_locked(worker.imei, port, aid)

                self._run_serialized(worker, _op, lock_timeout=25.0)
            except Exception as e:
                log.debug("[%s] background eSIM notification drain skipped: %s", worker.imei, e)
            finally:
                with self._lock:
                    self._draining.discard(worker.imei)

        threading.Thread(target=_bg, daemon=True, name=f"esim-notif-{worker.imei[-4:]}").start()

    def _fast_probe_aid_via_at(self, port: str) -> tuple[tuple[str, str] | None, str]:
        """Fast pre-probe (~2s total) using AT+CCHO / AT+CCHC directly.
        Does NOT spam AT+CCHC before trying AT+CCHO (some eUICC cards enter protection mode
        if closed channels are spammed). Only clears stale channels if GSMA AT+CCHO fails."""
        import re
        from core.modem import Modem, ModemError

        diag_parts: list[str] = []
        try:
            with Modem(port=port, timeout=5.0, lock_timeout=8.0) as m:
                # Check if modem is in flight mode (CFUN=0 powers off SIM slot)
                try:
                    if m.get_flight_mode():
                        raise EsimError("模块当前处于飞行模式 (CFUN=0)，SIM 卡槽已断电，请先关闭飞行模式")
                except ModemError:
                    pass

                def _try_open(aid: str):
                    lines, ok = m.raw(f'AT+CCHO="{aid}"')
                    if ok:
                        ch_num = None
                        for ln in lines:
                            mm = re.search(r"\+CCHO:\s*(\d+)", ln)
                            if mm:
                                ch_num = int(mm.group(1))
                                break
                        if ch_num is not None:
                            m.raw(f"AT+CCHC={ch_num}")
                        return True, lines
                    return False, lines

                # 1. Direct probe of GSMA standard AID first (zero extra commands!)
                gsma_brand, gsma_aid = KNOWN_ISDR_AIDS[0]
                ok, lines = _try_open(gsma_aid)
                if ok:
                    return (gsma_brand, gsma_aid), ""
                diag_parts.append(f"GSMA首探 -> {' / '.join(lines)}")

                # 2. If GSMA failed (maybe stale logical channel left open), clear 1..3 and retry GSMA once
                for ch in (1, 2, 3):
                    m.raw(f"AT+CCHC={ch}")
                time.sleep(0.3)
                ok, lines = _try_open(gsma_aid)
                if ok:
                    return (gsma_brand, gsma_aid), ""

                # 3. Probe other brand AIDs (eSTK / 5ber / XeSIM / eSIM.me / etc.)
                for brand, aid in KNOWN_ISDR_AIDS[1:]:
                    ok, _ = _try_open(aid)
                    if ok:
                        return (brand, aid), ""
        except ModemError as e:
            diag_parts.append(f"串口异常: {e}")
        return None, "; ".join(diag_parts)

    def _run_serialized(self, worker, fn, lock_timeout: float = 25.0):
        if not worker or not worker.port:
            raise EsimError("模块未绑定可用串口")
        worker.pause("esim")
        acquired = False
        try:
            acquired = worker._io_lock.acquire(timeout=lock_timeout)
            if not acquired:
                raise EsimError(f"模块串口正忙（等待超过 {int(lock_timeout)}s），请稍后重试")
            return fn(worker.port)
        finally:
            if acquired:
                worker._io_lock.release()
            worker.resume()

    def _detect_aid(self, imei: str, port: str, force: bool = False) -> tuple[str, str, dict]:
        if not force and imei in self._aid_cache:
            brand, aid = self._aid_cache[imei]
            res = self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20)
            if res["ok"]:
                return brand, aid, res["data"]

        # Step 1: Fast AT+CCHO pre-probe (< 2s) to find the exact working AID
        hit, diag = self._fast_probe_aid_via_at(port)
        if not hit:
            detail = f" [底层返回: {diag}]" if diag else ""
            raise EsimError(
                "未检测到支持 eSIM 的实体 eUICC 卡（已通过 AT+CCHO 探测 GSMA / eSTK.me / 9eSIM / 5ber / XeSIM / eSIM.me）。"
                + detail
            )

        brand, aid = hit
        time.sleep(0.3)
        res = self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20)
        if res["ok"]:
            with self._lock:
                self._aid_cache[imei] = (brand, aid)
            log.info("[%s] detected eUICC card: %s (%s)", imei, brand, aid)
            return brand, aid, res["data"]

        raise EsimError(f"已通过 AT+CCHO 识别到 {brand} ({aid})，但 lpac 读取失败: {res['error']}")

    def get_overview(self, worker, force_probe: bool = False) -> dict:
        if not force_probe:
            with self._lock:
                cached = self._overview_cache.get(worker.imei)
            if cached is not None:
                return {**cached, "cached": True}

        avail = self.availability()
        if not avail["available"]:
            return {"ok": False, "available": False, "has_esim": False, "error": avail["hint"], **avail}

        def _op(port: str):
            try:
                brand, aid, chip = self._detect_aid(worker.imei, port, force=force_probe)
            except EsimError as e:
                # Cache negative result (normal physical SIM) so clicking eSIM tab is instant!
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
                try:
                    snap = worker.get_snapshot()
                    if snap.get("imsi") and getattr(worker, "store", None):
                        worker.store.ensure_sim_number(snap["imsi"], is_esim=False)
                except Exception:
                    pass
                return neg

            prof_res = self._exec_lpac(port, ["profile", "list"], aid_hex=aid, timeout=25)
            if not prof_res["ok"]:
                raise EsimError(f"读取 Profile 列表失败: {prof_res['error']}")
            profiles = prof_res["data"] if isinstance(prof_res["data"], list) else []
            eid = (chip.get("eidValue") or "") if isinstance(chip, dict) else ""
            free_mem = None
            if isinstance(chip, dict):
                ext = (chip.get("EUICCInfo2") or {}).get("extCardResource") or {}
                free_mem = ext.get("freeNonVolatileMemory")
            # Check if chip has pending notifications so we only spawn background drain when needed
            has_pending_notif = False
            try:
                n_res = self._exec_lpac(port, ["notification", "list"], aid_hex=aid, timeout=15)
                has_pending_notif = bool(n_res.get("ok") and n_res.get("data"))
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
                "pending_notifications": len(n_res.get("data") or []) if has_pending_notif else 0,
                "cached": False,
                "cached_at": time.strftime("%H:%M:%S"),
            }
            with self._lock:
                self._overview_cache[worker.imei] = res
            # Sync active eSIM profile metadata into sim_numbers only when an enabled profile exists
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
            return res, has_pending_notif

        out, has_pending = self._run_serialized(worker, _op)
        if has_pending:
            self.drain_notifications_async(worker)
        return out

    def _get_or_detect_aid(self, imei: str, port: str) -> tuple[str, str]:
        """Fast path: reuse cached (brand, aid) without running a redundant `lpac chip info`."""
        with self._lock:
            cached = self._aid_cache.get(imei)
        if cached:
            return cached
        brand, aid, _ = self._detect_aid(imei, port)
        return brand, aid

    def switch_profile(self, worker, iccid: str, action: str = "enable", soft_reset: bool = True) -> dict:
        if action not in ("enable", "disable"):
            raise EsimError("不支持的操作")
        if not iccid or not iccid.isdigit():
            raise EsimError("ICCID 格式非法")

        def _op(port: str):
            brand, aid = self._get_or_detect_aid(worker.imei, port)
            res = {"ok": False, "error": ""}
            # Retry transient CatBusy (SGP.22 result=5) up to 3 times like VoHive
            for attempt in range(3):
                res = self._exec_lpac(port, ["profile", action, iccid], aid_hex=aid, timeout=30)
                if res["ok"]:
                    break
                err_l = (res.get("error") or "").lower()
                if "cat" in err_l and "busy" in err_l and attempt < 2:
                    log.warning("[%s] eUICC CatBusy on %s, retrying (%d/3)...", worker.imei, action, attempt + 1)
                    time.sleep(0.8)
                    continue
                break
            if not res["ok"]:
                raise EsimError(f"{action} 失败: {res['error']}")

            reloaded = False
            if soft_reset:
                from core.modem import Modem, ModemError
                # Poll every 0.5s up to ~4.5s for eUICC proactive SIM REFRESH (fast path)
                need_cfun = True
                if action == "enable":
                    for _ in range(9):
                        time.sleep(0.5)
                        try:
                            with Modem(port=port, timeout=4.0, lock_timeout=6.0) as m:
                                cur_iccid = m.get_iccid()
                            if cur_iccid and (cur_iccid.startswith(iccid) or iccid.startswith(cur_iccid)):
                                log.info(
                                    "[%s] eSIM %s active via proactive REFRESH, skipping CFUN cycle",
                                    worker.imei,
                                    iccid,
                                )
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
                    except ModemError as e:
                        log.warning("[%s] post-switch refresh_sim warning: %s", worker.imei, e)
            return {"ok": True, "action": action, "iccid": iccid, "card_brand": brand, "reloaded": reloaded}

        result = self._run_serialized(worker, _op)

        # Optimistically update in-memory overview cache so UI renders the new state in 0ms
        with self._lock:
            cached = self._overview_cache.get(worker.imei)
            if cached and cached.get("has_esim") and isinstance(cached.get("profiles"), list):
                for p in cached["profiles"]:
                    picc = str(p.get("iccid") or "")
                    if action == "enable":
                        p["profileState"] = "enabled" if picc == iccid else "disabled"
                    elif picc == iccid:
                        p["profileState"] = "disabled"
                cached["cached_at"] = time.strftime("%H:%M:%S")
            else:
                self._overview_cache.pop(worker.imei, None)

        # Refresh SIM IMSI / carrier / sim_numbers in background without blocking UI
        def _post():
            time.sleep(1.0)
            worker.poll_once(force_full=True)
            with self._lock:
                ov = self._overview_cache.get(worker.imei)
            if ov and ov.get("has_esim"):
                snap = worker.get_snapshot()
                cur_imsi = snap.get("imsi") or ""
                if cur_imsi and getattr(worker, "store", None):
                    active_name = ""
                    for p in ov.get("profiles") or []:
                        if str(p.get("profileState") or "").lower() == "enabled":
                            active_name = p.get("profileNickname") or p.get("profileName") or p.get("serviceProviderName") or ""
                            break
                    worker.store.ensure_sim_number(
                        cur_imsi,
                        iccid=snap.get("iccid") or "",
                        eid=ov.get("eid") or "",
                        profile_name=active_name,
                        is_esim=True,
                    )
            self.drain_notifications_async(worker)

        threading.Thread(target=_post, daemon=True).start()
        return result

    def set_nickname(self, worker, iccid: str, nickname: str) -> dict:
        def _op(port: str):
            _, aid = self._get_or_detect_aid(worker.imei, port)
            res = self._exec_lpac(port, ["profile", "nickname", iccid, nickname], aid_hex=aid, timeout=20)
            if not res["ok"]:
                raise EsimError(f"修改昵称失败: {res['error']}")
            return {"ok": True}

        res = self._run_serialized(worker, _op)
        with self._lock:
            cached = self._overview_cache.get(worker.imei)
            if cached and isinstance(cached.get("profiles"), list):
                for p in cached["profiles"]:
                    if str(p.get("iccid") or "") == iccid:
                        p["profileNickname"] = nickname
                cached["cached_at"] = time.strftime("%H:%M:%S")
            else:
                self._overview_cache.pop(worker.imei, None)
        return res

    def delete_profile(self, worker, iccid: str) -> dict:
        iccid = (iccid or "").strip()
        if not iccid or not iccid.isdigit():
            raise EsimError("ICCID 格式非法")

        def _op(port: str):
            _, aid = self._get_or_detect_aid(worker.imei, port)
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

            before_free = self._read_free_nvram_bytes(port, aid)
            pre_notifs, _ = self._list_notifications_safe(port, aid)
            last_seq = self._max_notif_seq(pre_notifs)

            # 1. Auto-disable first if currently enabled so user can delete in one step
            if was_enabled:
                dis_res = {"ok": False, "error": ""}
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

            # 2. Delete profile from eUICC chip (with CatBusy retry)
            del_res = {"ok": False, "error": ""}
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

            # 3. Baseline seqNumber > last_seq targeted delete notification + 3x backoff retry (aligned with VoHive)
            target_sent = False
            del_notif = self._find_new_notification_with_wait(
                port, aid, last_seq, event="delete", target_iccid=real_iccid, attempts=3, delay=0.3
            )
            if del_notif:
                d_seq = int(del_notif["seqNumber"])
                d_addr = str(del_notif.get("notificationAddress") or "").strip()
                d_res, d_mode = self._send_single_notification_with_retry(port, aid, d_seq, d_addr)
                target_sent = bool(d_res.get("ok"))
                if target_sent:
                    log.info("[%s] eSIM 删除回执上报成功: seq=%s iccid=%s -> %s (%s)", worker.imei, d_seq, real_iccid, d_addr, d_mode)
                else:
                    log.warning("[%s] eSIM 删除回执重试后仍失败: seq=%s -> %s: %s", worker.imei, d_seq, d_addr, d_res.get("error"))

            # Drain any remaining queued notifications (never uses -a batch)
            notif = self._drain_notifications_locked(worker.imei, port, aid, target_iccid=real_iccid)
            if del_notif:
                notif["target_sent"] = target_sent or notif.get("target_sent", False)

            after_free = self._read_free_nvram_with_retry(port, aid, attempts=3, delay=0.3)
            space_delta = (after_free - before_free) if (before_free is not None and after_free is not None) else None

            # 4. If the deleted profile was active, reload SIM state on modem
            if was_enabled:
                try:
                    from core.modem import Modem
                    with Modem(port=port, timeout=15.0, lock_timeout=8.0) as m:
                        m.refresh_sim()
                except Exception as e:
                    log.warning("[%s] post-delete refresh_sim warning: %s", worker.imei, e)

            return {
                "ok": True,
                "iccid": real_iccid,
                "was_enabled": was_enabled,
                "notification": notif,
                "free_nvram_before": before_free,
                "free_nvram_after": after_free,
                "space_delta": space_delta,
            }

        res = self._run_serialized(worker, _op, lock_timeout=35.0)
        self.invalidate(worker.imei)

        # 5. Option B: Remove SIM/number mapping & clear active module SIM cache, keep historical SMS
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

        if res.get("was_enabled"):
            threading.Thread(target=lambda: (time.sleep(1.0), worker.poll_once(force_full=True)), daemon=True).start()

        return {**res, **sim_cleanup}

    def download_profile(
        self,
        worker,
        smdp: str,
        matching_id: str,
        confirm_code: str = "",
        download_imei: str = "",
    ) -> dict:
        if not smdp or not matching_id:
            raise EsimError("SM-DP+ 地址和 Matching ID 必填")

        # Validate explicit IMEI or fall back to worker's Luhn-valid hardware IMEI (aligned with VoHive)
        use_imei = ""
        if (download_imei or "").strip():
            use_imei = validate_imei_luhn(download_imei)
        elif getattr(worker, "imei", ""):
            try:
                use_imei = validate_imei_luhn(worker.imei)
            except EsimError:
                use_imei = ""

        def _op(port: str):
            _, aid = self._get_or_detect_aid(worker.imei, port)

            # 1. Anti-brick NVRAM preflight check (< 80 KB blocks download, aligned with VoHive)
            before_free = self._read_free_nvram_bytes(port, aid)
            if before_free is not None and 0 < before_free < MIN_DOWNLOAD_FREE_NVRAM_BYTES:
                raise EsimError(
                    f"已触发防炸卡保护拦截：当前 eUICC 剩余空间仅 {before_free} Bytes "
                    f"({before_free // 1024} KB，低于安全阈值 80 KB)。请先删除闲置 Profile 释放空间后再试。"
                )

            # 2. Record notification seq baseline before download
            pre_notifs, pre_ok = self._list_notifications_safe(port, aid)
            last_seq = self._max_notif_seq(pre_notifs)

            args = ["profile", "download", "-s", smdp.strip(), "-m", matching_id.strip()]
            if confirm_code.strip():
                args += ["-c", confirm_code.strip()]
            if use_imei:
                args += ["-i", use_imei]

            log.info(
                "[%s] 开始下载 eSIM: smdp=%s mid=%s imei=%s freeNvram=%s baselineSeq=%d",
                worker.imei,
                smdp.strip(),
                matching_id.strip(),
                use_imei or "(none)",
                f"{before_free}B" if before_free is not None else "unknown",
                last_seq,
            )

            res = self._exec_lpac(port, args, aid_hex=aid, timeout=300, ssl_verify=True)
            if not res["ok"]:
                err_txt = (res.get("error") or "").lower()
                # If a private/test SM-DP+ uses a custom CI cert outside both WebPKI & official GSMA CIs
                if "tls handshake failed" in err_txt or "ssl certificate" in err_txt:
                    log.warning("[%s] SM-DP+ %s TLS cert outside standard+GSMA bundle, retrying with compat TLS", worker.imei, smdp)
                    res = self._exec_lpac(port, args, aid_hex=aid, timeout=300, ssl_verify=False)

            recovered = False
            if not res["ok"]:
                raw_err = res.get("error") or ""
                # 3. VoHive-style download install finalize recovery:
                # If finalize threw an APDU/unexpected error, check if chip actually produced a new install notification.
                if pre_ok and _is_recoverable_finalize_error(raw_err):
                    inst_notif = self._find_new_notification_with_wait(
                        port, aid, last_seq, event="install", attempts=3, delay=0.3
                    )
                    if inst_notif:
                        i_seq = int(inst_notif["seqNumber"])
                        i_addr = str(inst_notif.get("notificationAddress") or "").strip()
                        n_res, n_mode = self._send_single_notification_with_retry(port, aid, i_seq, i_addr)
                        if n_res.get("ok"):
                            log.warning(
                                "[%s] 下载收尾异常但已检测到新 install 通知并上报成功 (seq=%s -> %s, %s)，按成功恢复",
                                worker.imei,
                                i_seq,
                                i_addr,
                                n_mode,
                            )
                            recovered = True
                            res = {"ok": True, "data": {"recovered_seq": i_seq}}
                if not res["ok"]:
                    raise EsimError(classify_download_error(raw_err))

            # 4. Report new install notification with 3x backoff retry (if not already sent during recovery)
            install_notif_ok = recovered
            if not recovered and pre_ok:
                inst_notif = self._find_new_notification_with_wait(
                    port, aid, last_seq, event="install", attempts=3, delay=0.3
                )
                if inst_notif:
                    i_seq = int(inst_notif["seqNumber"])
                    i_addr = str(inst_notif.get("notificationAddress") or "").strip()
                    n_res, n_mode = self._send_single_notification_with_retry(port, aid, i_seq, i_addr)
                    install_notif_ok = bool(n_res.get("ok"))
                    if install_notif_ok:
                        log.info("[%s] eSIM 安装回执上报成功: seq=%s -> %s (%s)", worker.imei, i_seq, i_addr, n_mode)
                    else:
                        log.warning("[%s] eSIM 安装回执重试后仍失败: seq=%s -> %s: %s", worker.imei, i_seq, i_addr, n_res.get("error"))

            after_free = self._read_free_nvram_with_retry(port, aid, attempts=3, delay=0.3)
            space_delta = (after_free - before_free) if (before_free is not None and after_free is not None) else None
            return {
                "ok": True,
                "data": res.get("data"),
                "recovered": recovered,
                "install_notif_ok": install_notif_ok,
                "free_nvram_before": before_free,
                "free_nvram_after": after_free,
                "space_delta": space_delta,
            }

        res = self._run_serialized(worker, _op, lock_timeout=35.0)
        self.invalidate(worker.imei)
        self.drain_notifications_async(worker)
        return res
