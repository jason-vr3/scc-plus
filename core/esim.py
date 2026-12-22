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
        self._lock = threading.Lock()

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

    def _exec_lpac(self, port: str, args: list[str], aid_hex: str = "", timeout: int = 45) -> dict:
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
        if aid_hex:
            env["LPAC_CUSTOM_ISD_R_AID"] = aid_hex

        cmd = [lpac] + args
        log.info("lpac(stdio->AT) on %s (aid=%s): %s", port, aid_hex or "default", " ".join(args))

        last_payload = None
        lpa_ok = False
        last_err = ""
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
                                    last_err = f"AT+CCHO 失败: {e}"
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
                                    resp = {"type": "apdu", "payload": {"ecode": 0, "data": rx_hex}}
                                except ModemError as e:
                                    last_err = f"AT+CGLA 失败: {e}"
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
                                last_err = payload.get("message") or str(payload)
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

        err_msg = last_err or stderr_out[:300] or f"lpac exit {proc.returncode}"
        return {"ok": False, "error": err_msg}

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
                "cached": False,
                "cached_at": time.strftime("%H:%M:%S"),
            }
            with self._lock:
                self._overview_cache[worker.imei] = res
            # Sync active eSIM profile metadata into sim_numbers for easy identification
            try:
                snap = worker.get_snapshot()
                cur_imsi = snap.get("imsi") or ""
                if cur_imsi and getattr(worker, "store", None):
                    active_name = ""
                    for p in profiles:
                        if str(p.get("profileState") or p.get("state") or "").lower() == "enabled":
                            active_name = (
                                p.get("profileNickname")
                                or p.get("profileName")
                                or p.get("serviceProviderName")
                                or ""
                            )
                            break
                    worker.store.ensure_sim_number(
                        cur_imsi,
                        iccid=snap.get("iccid") or "",
                        eid=eid,
                        profile_name=active_name,
                        is_esim=True,
                    )
            except Exception:
                pass
            return res

        return self._run_serialized(worker, _op)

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
        def _op(port: str):
            _, aid = self._get_or_detect_aid(worker.imei, port)
            res = self._exec_lpac(port, ["profile", "delete", iccid], aid_hex=aid, timeout=30)
            if not res["ok"]:
                raise EsimError(f"删除失败（请先禁用该 Profile）: {res['error']}")
            return {"ok": True}

        res = self._run_serialized(worker, _op)
        self.invalidate(worker.imei)
        return res

    def download_profile(self, worker, smdp: str, matching_id: str, confirm_code: str = "") -> dict:
        if not smdp or not matching_id:
            raise EsimError("SM-DP+ 地址和 Matching ID 必填")

        def _op(port: str):
            _, aid = self._get_or_detect_aid(worker.imei, port)
            args = ["profile", "download", "-s", smdp.strip(), "-m", matching_id.strip()]
            if confirm_code.strip():
                args += ["-c", confirm_code.strip()]
            res = self._exec_lpac(port, args, aid_hex=aid, timeout=120)
            if not res["ok"]:
                raise EsimError(f"下载写入失败: {res['error']}")
            return {"ok": True, "data": res.get("data")}

        res = self._run_serialized(worker, _op)
        self.invalidate(worker.imei)
        return res
