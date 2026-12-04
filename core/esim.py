"""SCC-plus eSIM manager backed by lpac (APDU over AT: AT+CCHO/AT+CGLA/AT+CCHC).

Design:
  - Supports physical eUICC cards (eSTK.me, 9eSIM, 5ber, XeSIM, eSIM.me, LinksField, GlocalMe, standard GSMA).
  - Auto-probes known ISD-R AIDs and caches the working AID per module.
  - Serializes cleanly with ModuleWorker (pauses SMS polling & acquires worker._io_lock during eSIM ops)
    so it NEVER collides with SMS polling or other modules.
  - Gracefully degrades when lpac is not installed (returns helpful install hint, never crashes app).
"""

from __future__ import annotations

import json
import logging
import os
import platform
import shutil
import subprocess
import threading
import time

log = logging.getLogger("scc-plus.esim")

# Multi-brand ISD-R AID table (aligned with OpenEUICC / VoHive / lpac practice)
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
    """Coordinates lpac calls per module with automatic AID detection."""

    def __init__(self, cfg_mgr, project_root: str):
        self.cfg_mgr = cfg_mgr
        self.project_root = project_root
        self._aid_cache: dict[str, tuple[str, str]] = {}  # imei -> (brand, aid_hex)
        self._lock = threading.Lock()

    def find_lpac(self) -> str:
        custom = (self.cfg_mgr.get("esim", "lpac_path", default="") or "").strip()
        if custom and os.path.isfile(custom) and os.access(custom, os.X_OK):
            return custom
        local_bin = os.path.join(self.project_root, "bin", "lpac")
        if os.path.isfile(local_bin) and os.access(local_bin, os.X_OK):
            return local_bin
        found = shutil.which("lpac")
        return found or ""

    def availability(self) -> dict:
        path = self.find_lpac()
        arch = platform.machine().lower()
        return {
            "available": bool(path),
            "lpac_path": path,
            "arch": arch,
            "hint": ""
            if path
            else f"未检测到 lpac 工具（当前架构: {arch}）。请运行 sudo bash scripts/install.sh 或将对应架构的 lpac 放到 bin/lpac。",
        }

    def _exec_lpac(self, port: str, args: list[str], aid_hex: str = "", timeout: int = 45) -> dict:
        lpac = self.find_lpac()
        if not lpac:
            raise EsimError(self.availability()["hint"])

        env = os.environ.copy()
        env["APDU_INTERFACE"] = "at"
        env["AT_DEVICE"] = port
        if aid_hex:
            env["CUSTOM_ISD_R_AID"] = aid_hex

        cmd = [lpac] + args
        log.debug("lpac exec on %s (aid=%s): %s", port, aid_hex or "default", " ".join(args))
        try:
            p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise EsimError(f"lpac 执行超时 ({timeout}s)")
        except OSError as e:
            raise EsimError(f"启动 lpac 失败: {e}")

        # lpac emits line-delimited JSON objects; find the final lpa/result message
        last_payload = None
        last_err = ""
        for line in (p.stdout or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("type") == "lpa":
                payload = obj.get("payload") or {}
                if payload.get("code") == 0:
                    last_payload = payload.get("data")
                else:
                    last_err = payload.get("message") or str(payload)
            elif obj.get("type") == "driver":
                payload = obj.get("payload") or {}
                if payload.get("code", 0) != 0:
                    last_err = payload.get("message") or str(payload)

        if last_payload is not None and p.returncode == 0:
            return {"ok": True, "data": last_payload}

        err_msg = last_err or (p.stderr or p.stdout or "").strip()[:300] or f"lpac exit {p.returncode}"
        return {"ok": False, "error": err_msg}

    def _run_serialized(self, worker, fn):
        """Pause worker SMS polling and hold its exclusive serial I/O lock."""
        if not worker or not worker.port:
            raise EsimError("模块未绑定可用串口")
        worker.pause("esim")
        try:
            with worker._io_lock:
                return fn(worker.port)
        finally:
            worker.resume()

    def _detect_aid(self, imei: str, port: str, force: bool = False) -> tuple[str, str, dict]:
        """Try cached AID first, then probe all known eUICC AIDs."""
        if not force and imei in self._aid_cache:
            brand, aid = self._aid_cache[imei]
            res = self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=20)
            if res["ok"]:
                return brand, aid, res["data"]

        errors = []
        for brand, aid in KNOWN_ISDR_AIDS:
            res = self._exec_lpac(port, ["chip", "info"], aid_hex=aid, timeout=15)
            if res["ok"]:
                with self._lock:
                    self._aid_cache[imei] = (brand, aid)
                log.info("[%s] detected eUICC card: %s (%s)", imei, brand, aid)
                return brand, aid, res["data"]
            errors.append(f"{brand}: {res['error']}")

        raise EsimError("未检测到支持 eSIM 的实体 eUICC 卡（已自动探测 GSMA/eSTK/9eSIM/5ber/XeSIM/eSIM.me）")

    def get_overview(self, worker, force_probe: bool = False) -> dict:
        """Read eUICC chip info + profile list in one serialized lock acquisition."""
        avail = self.availability()
        if not avail["available"]:
            return {"ok": False, "available": False, "error": avail["hint"]}

        def _op(port: str):
            brand, aid, chip = self._detect_aid(worker.imei, port, force=force_probe)
            prof_res = self._exec_lpac(port, ["profile", "list"], aid_hex=aid, timeout=25)
            if not prof_res["ok"]:
                raise EsimError(f"读取 Profile 列表失败: {prof_res['error']}")
            profiles = prof_res["data"] if isinstance(prof_res["data"], list) else []
            eid = (chip.get("eidValue") or "") if isinstance(chip, dict) else ""
            free_mem = None
            if isinstance(chip, dict):
                ext = (chip.get("EUICCInfo2") or {}).get("extCardResource") or {}
                free_mem = ext.get("freeNonVolatileMemory")
            return {
                "ok": True,
                "available": True,
                "card_brand": brand,
                "aid": aid,
                "eid": eid,
                "free_nvram_bytes": free_mem,
                "chip": chip,
                "profiles": profiles,
            }

        return self._run_serialized(worker, _op)

    def switch_profile(self, worker, iccid: str, action: str = "enable", soft_reset: bool = True) -> dict:
        """Enable or disable a profile, then optionally cycle radio (AT+CFUN=0/1) to reload SIM."""
        if action not in ("enable", "disable"):
            raise EsimError("不支持的操作")
        if not iccid or not iccid.isdigit():
            raise EsimError("ICCID 格式非法")

        def _op(port: str):
            brand, aid, _ = self._detect_aid(worker.imei, port)
            res = self._exec_lpac(port, ["profile", action, iccid], aid_hex=aid, timeout=30)
            if not res["ok"]:
                raise EsimError(f"{action} 失败: {res['error']}")
            if soft_reset:
                # Cycle RF to make modem re-read the new active SIM profile
                from core.modem import Modem
                time.sleep(0.8)
                with Modem(port=port, timeout=10.0, lock_timeout=8.0) as m:
                    m.refresh_sim()
            return {"ok": True, "action": action, "iccid": iccid, "card_brand": brand}

        result = self._run_serialized(worker, _op)
        # Trigger an immediate background poll to pick up the new IMSI
        threading.Thread(target=worker.poll_once, daemon=True).start()
        return result

    def set_nickname(self, worker, iccid: str, nickname: str) -> dict:
        def _op(port: str):
            _, aid, _ = self._detect_aid(worker.imei, port)
            res = self._exec_lpac(port, ["profile", "nickname", iccid, nickname], aid_hex=aid, timeout=20)
            if not res["ok"]:
                raise EsimError(f"修改昵称失败: {res['error']}")
            return {"ok": True}

        return self._run_serialized(worker, _op)

    def delete_profile(self, worker, iccid: str) -> dict:
        def _op(port: str):
            _, aid, _ = self._detect_aid(worker.imei, port)
            res = self._exec_lpac(port, ["profile", "delete", iccid], aid_hex=aid, timeout=30)
            if not res["ok"]:
                raise EsimError(f"删除失败（请先禁用该 Profile）: {res['error']}")
            return {"ok": True}

        return self._run_serialized(worker, _op)

    def download_profile(self, worker, smdp: str, matching_id: str, confirm_code: str = "") -> dict:
        if not smdp or not matching_id:
            raise EsimError("SM-DP+ 地址和 Matching ID 必填")

        def _op(port: str):
            _, aid, _ = self._detect_aid(worker.imei, port)
            args = ["profile", "download", "-s", smdp.strip(), "-m", matching_id.strip()]
            if confirm_code.strip():
                args += ["-c", confirm_code.strip()]
            res = self._exec_lpac(port, args, aid_hex=aid, timeout=120)
            if not res["ok"]:
                raise EsimError(f"下载写入失败: {res['error']}")
            return {"ok": True, "data": res.get("data")}

        return self._run_serialized(worker, _op)
