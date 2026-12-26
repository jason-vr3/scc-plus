"""SCC-plus per-module worker: owns serial I/O arbitration, SMS polling, status cache, and alerts."""

from __future__ import annotations

import logging
import threading
import time
from collections import deque

from core.apn_db import detect_carrier
from core.modem import Modem, ModemError

log = logging.getLogger("scc-plus.worker")

CARRIER_ZH = {
    "cmnet": "中国移动",
    "uninet": "中国联通",
    "3gnet": "中国联通",
    "ctnet": "中国电信",
    "cbnet": "中国广电",
}


class ModuleWorker:
    """Manages one 4G module in a dedicated thread with in-process serial arbitration.

    All operations on this module (SMS polling, SMS sending, AT terminal, USSD,
    diagnostics, and eSIM switching) acquire `self._io_lock`, eliminating lock races.
    """

    def __init__(self, mod_row: dict, store, notifier, alert_engine, cfg_mgr, on_port_missing=None, on_sim_online=None):
        self.imei: str = mod_row["imei"]
        self.alias: str = mod_row.get("alias") or self.imei[-4:]
        self.port: str = mod_row.get("port") or ""
        self.by_path: str = mod_row.get("by_path") or ""
        self.usb_path: str = mod_row.get("usb_path") or ""
        self.qmi_dev: str = mod_row.get("qmi_dev") or ""
        self.wwan_iface: str = mod_row.get("wwan_iface") or ""
        self.model: str = mod_row.get("model") or ""

        self.store = store
        self.notifier = notifier
        self.alert_engine = alert_engine
        self.cfg_mgr = cfg_mgr
        self._on_port_missing = on_port_missing
        self._on_sim_online = on_sim_online
        self._esim_primed = False

        self._io_lock = threading.RLock()
        self._stop_evt = threading.Event()
        self._paused = threading.Event()  # set = paused (e.g. during eSIM switch)
        self._thread: threading.Thread | None = None

        self._imsi_window: deque[bool] = deque(maxlen=3)
        self._msisdn_checked_imsi: str = ""
        self._offline_streak = 0
        self._no_signal_streak = 0
        self._was_offline = False
        self._primed = False

        # Live in-memory snapshot (instant reads for Dashboard & Device UI)
        has_port = bool(self.port)
        self.state: dict = {
            "online": False,
            "conn_state": "connecting" if has_port else "offline",  # connecting | online | offline
            "sim_state": "",
            "imsi": (mod_row.get("current_imsi") or "") if has_port else "",
            "iccid": (mod_row.get("current_iccid") or "") if has_port else "",
            "signal": {"rssi": None, "ber": None, "dbm": None},
            "reg": {"n": 0, "stat": 0},
            "ps_reg": {"cereg": None, "cgreg": None},
            "operator": {},
            "carrier": "",
            "flight_mode": False,
            "compat_warn": None,
            "last_poll_at": 0.0,
            "last_error": "" if has_port else "模块未插入",
            "busy_op": "",
        }
        self._unreg_streak = 0
        self._imei_verified = False
        self._pause_count = 0
        self._pause_reasons: list[str] = []
        self._state_lock = threading.Lock()

    def label(self) -> str:
        return f"{self.alias}({self.port or 'unbound'})"

    def clear_binding(self, reason: str = "模块已拔出") -> None:
        """Clear stale serial/QMI/SIM binding when module is unplugged or port reassigned."""
        with self._io_lock:
            self.port = ""
            self.by_path = ""
            self.usb_path = ""
            self.qmi_dev = ""
            self.wwan_iface = ""
            self._primed = False
            self._imei_verified = False
            self._esim_primed = False
        with self._state_lock:
            self.state["online"] = False
            self.state["conn_state"] = "offline"
            self.state["imsi"] = ""
            self.state["iccid"] = ""
            self.state["signal"] = {"rssi": None, "ber": None, "dbm": None}
            self.state["operator"] = {}
            self.state["carrier"] = ""
            self.state["last_error"] = reason

    def update_binding(
        self,
        port: str = "",
        by_path: str = "",
        usb_path: str = "",
        qmi_dev: str = "",
        wwan_iface: str = "",
        alias: str = "",
    ) -> None:
        with self._io_lock:
            if port and port != self.port:
                self.port = port
                self._primed = False
                self._imei_verified = False
                self._esim_primed = False
            if by_path:
                self.by_path = by_path
            if usb_path:
                self.usb_path = usb_path
            if qmi_dev:
                self.qmi_dev = qmi_dev
            if wwan_iface:
                self.wwan_iface = wwan_iface
            if alias:
                self.alias = alias

    def get_snapshot(self) -> dict:
        with self._state_lock:
            snap = dict(self.state)
        snap.update(
            {
                "imei": self.imei,
                "alias": self.alias,
                "port": self.port,
                "by_path": self.by_path,
                "usb_path": self.usb_path,
                "qmi_dev": self.qmi_dev,
                "wwan_iface": self.wwan_iface,
                "model": self.model,
            }
        )
        return snap

    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and not self._stop_evt.is_set())

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_evt.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name=f"mod-{self.imei[-4:]}")
        self._thread.start()

    def stop(self) -> None:
        self._stop_evt.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def pause(self, reason: str = "maintenance") -> None:
        with self._state_lock:
            self._pause_count += 1
            self._pause_reasons.append(reason)
            self.state["busy_op"] = reason
            self._paused.set()

    def resume(self) -> None:
        with self._state_lock:
            if self._pause_count > 0:
                self._pause_count -= 1
            if self._pause_reasons:
                self._pause_reasons.pop()
            if self._pause_count == 0:
                self.state["busy_op"] = ""
                self._paused.clear()
            else:
                self.state["busy_op"] = self._pause_reasons[-1] if self._pause_reasons else "maintenance"

    def run_with_modem(self, fn, op_name: str = "at"):
        """Acquire exclusive I/O lock for this module, open serial port, run fn(modem)."""
        if not self.port:
            raise ModemError("模块尚未绑定可用串口")
        with self._io_lock:
            with self._state_lock:
                self.state["busy_op"] = op_name
            try:
                with Modem(port=self.port, timeout=10.0, lock_timeout=10.0) as m:
                    return fn(m)
            finally:
                with self._state_lock:
                    if self.state["busy_op"] == op_name:
                        self.state["busy_op"] = ""

    def _resolve_carrier_name(self, imsi: str, oper_dict: dict) -> str:
        oper_name = oper_dict.get("oper", "") if isinstance(oper_dict, dict) else ""
        hit = detect_carrier(imsi=imsi, cops_name=oper_name)
        raw = (hit.get("carrier") or "") if hit else ""
        apn = (hit.get("apn") or "").lower() if hit else ""
        zh = CARRIER_ZH.get(apn) or CARRIER_ZH.get(raw.lower(), "")
        en = oper_name if oper_name and not oper_name.isdigit() else ""
        if zh and en and zh != en:
            return f"{zh} ({en})"
        return zh or en or oper_name or raw or ""

    def _run_loop(self) -> None:
        log.info("[%s] worker started", self.label())
        while not self._stop_evt.is_set():
            if not self._paused.is_set() and self.port:
                try:
                    self.poll_once()
                except Exception as e:
                    log.warning("[%s] poll loop error: %s", self.label(), e)
            interval = max(int(self.cfg_mgr.get("sms", "poll_interval", default=12) or 12), 4)
            self._stop_evt.wait(interval)
        log.info("[%s] worker stopped", self.label())

    def poll_once(self, force_full: bool = False) -> int:
        """One serialized poll cycle: radio status + IMSI + PDU SMS + alert checks."""
        if not self.port:
            return 0
        delete_after = bool(self.cfg_mgr.get("sms", "delete_after_forward", default=True))

        with self._io_lock:
            try:
                with Modem(port=self.port, timeout=10.0, lock_timeout=6.0) as m:
                    # Strictly verify hardware IMEI on first connect / port change to prevent serial port drift
                    if not self._imei_verified:
                        try:
                            actual_imei = (m.get_imei() or "").strip()
                        except ModemError:
                            actual_imei = ""
                        if actual_imei and actual_imei.isdigit() and len(actual_imei) >= 14:
                            if actual_imei != self.imei:
                                log.warning(
                                    "[%s] Hardware IMEI mismatch on %s: got %s, expected %s! Releasing port and triggering rescan.",
                                    self.label(), self.port, actual_imei, self.imei,
                                )
                                self.port = ""
                                self._primed = False
                                self._imei_verified = False
                                with self._state_lock:
                                    self.state["online"] = False
                                    self.state["conn_state"] = "offline"
                                    self.state["last_error"] = "串口已变更，正在重新识别"
                                if self._on_port_missing:
                                    self._on_port_missing()
                                return 0
                            self._imei_verified = True

                    if not self._primed:
                        try:
                            m.set_cnmi(2, 1, 0, 0, 0)
                        except ModemError:
                            pass

                    # 1. Radio & SIM snapshot
                    sim_state = m.get_sim_state()
                    imsi = ""
                    iccid = ""
                    try:
                        imsi = m.get_imsi()
                    except ModemError:
                        pass
                    try:
                        iccid = m.get_iccid()
                    except ModemError:
                        pass
                    try:
                        sig = m.get_signal()
                    except ModemError:
                        sig = {"rssi": None, "ber": None, "dbm": None}
                    try:
                        reg = m.get_registration()
                    except ModemError:
                        reg = {"n": 0, "stat": 0}
                    ps_reg = {"cereg": None, "cgreg": None}
                    # Pure-LTE networks (e.g. China Telecom / China Broadnet after 2G/3G sunset)
                    # return CREG=0,3 (CS denied) while CEREG=0,1 (4G EPS registered). Check CEREG!
                    if reg.get("stat") not in (1, 5):
                        try:
                            ps_reg = m.get_ps_registration()
                            if ps_reg.get("cereg") in (1, 5):
                                reg = {"n": reg.get("n", 0), "stat": ps_reg["cereg"], "via_lte": True}
                        except Exception:
                            pass
                    try:
                        oper = m.get_operator()
                    except ModemError:
                        oper = {}
                    try:
                        flight = m.get_flight_mode()
                    except ModemError:
                        flight = False

                    # Track SIM presence with 3-round sliding window
                    self._imsi_window.append(bool(imsi))
                    prev_imsi = self.state.get("imsi", "")
                    prev_iccid = self.state.get("iccid", "")
                    active_imsi = imsi or prev_imsi
                    carrier = self._resolve_carrier_name(active_imsi, oper)
                    if imsi:
                        auto_num = ""
                        if imsi != self._msisdn_checked_imsi:
                            self._msisdn_checked_imsi = imsi
                            try:
                                auto_num = m.get_msisdn()
                                if auto_num:
                                    log.info("[%s] AT+CNUM auto-detected phone number: %s", self.label(), auto_num)
                            except Exception:
                                auto_num = ""
                        self.store.ensure_sim_number(imsi, iccid=iccid, auto_number=auto_num, carrier=carrier, module_imei=self.imei)
                    elif sum(1 for ok in self._imsi_window if not ok) >= 2:
                        if prev_imsi:
                            self.alert_engine.emit(
                                self.imei,
                                "sim_drop",
                                f"⚠️ 模块掉卡 [{self.alias}]",
                                f"模块 {self.alias} ({self.port}) 连续多次无法读取 SIM IMSI（原 IMSI: {prev_imsi}，状态: {sim_state}）",
                            )
                        active_imsi = ""

                    self.store.set_module_sim(self.imei, active_imsi, iccid)

                    # Read-only carrier / hardware registration compatibility check
                    reg_stat = reg.get("stat")
                    if active_imsi and not flight and reg_stat not in (1, 5):
                        self._unreg_streak += 1
                    else:
                        self._unreg_streak = 0

                    compat_warn = None
                    if active_imsi and not flight:
                        if reg_stat == 3:
                            compat_warn = {
                                "level": "bad",
                                "badge": "运营商拒绝",
                                "hint": "运营商拒绝注册 (CREG=3)：可能欠费停机、物联卡机卡绑定、或模组频段/制式不被该卡支持。",
                            }
                        elif self._unreg_streak >= 3:
                            if active_imsi.startswith("46015"):
                                compat_warn = {
                                    "level": "warn",
                                    "badge": "广电未入网",
                                    "hint": "广电主打 700MHz(B28) 与 VoLTE，老款 EC20/EC25 若无 B28 硬件频段或未开 IMS 会无法驻网/收短信（可点「拨号/诊断」核对频段）。",
                                }
                            elif active_imsi.startswith(("46003", "46005", "46011")):
                                compat_warn = {
                                    "level": "warn",
                                    "badge": "电信未入网",
                                    "hint": "电信已退网 2G/3G，短信强依赖 VoLTE/IMS 及 B1/B3/B5 频段，请点「拨号/诊断」查看硬件频段与 IMS 状态。",
                                }
                            elif not active_imsi.startswith("460"):
                                compat_warn = {
                                    "level": "warn",
                                    "badge": "海外卡未入网",
                                    "hint": "海外卡持续未注册：请确认已开通漫游，或模组支持本地漫游频段。",
                                }
                            else:
                                compat_warn = {
                                    "level": "warn",
                                    "badge": "持续未入网",
                                    "hint": "已识别 SIM 卡但持续未注册网络：请检查天线、卡状态，或点「拨号/诊断」排查模组频段兼容性。",
                                }

                    with self._state_lock:
                        self.state.update(
                            {
                                "online": True,
                                "conn_state": "online",
                                "sim_state": sim_state,
                                "imsi": active_imsi,
                                "iccid": iccid,
                                "signal": sig,
                                "reg": reg,
                                "operator": oper,
                                "carrier": carrier,
                                "flight_mode": flight,
                                "compat_warn": compat_warn,
                                "last_poll_at": time.time(),
                                "last_error": "",
                            }
                        )

                    # Recovery alert if previously offline
                    if self._was_offline:
                        self._was_offline = False
                        self.alert_engine.emit(
                            self.imei,
                            "module_online",
                            f"✅ 模块恢复在线 [{self.alias}]",
                            f"模块 {self.alias} 已恢复在线 ({self.port})，运营商: {carrier or '未知'}",
                        )
                    self._offline_streak = 0

                    # Reset registration streak immediately if SIM card was swapped to a different IMSI
                    if imsi and prev_imsi and imsi != prev_imsi:
                        log.info("[%s] SIM card swapped: %s -> %s", self.label(), prev_imsi, imsi)
                        self._unreg_streak = 0

                    # Trigger background eSIM cache probe on startup / new module / SIM swap (including blank eUICC!)
                    sim_changed = bool(
                        (imsi and imsi != prev_imsi)
                        or (active_imsi != prev_imsi)
                        or (iccid != prev_iccid and (iccid or prev_iccid))
                    )
                    if self._on_sim_online and (not self._esim_primed or sim_changed):
                        self._esim_primed = True
                        try:
                            self._on_sim_online(self, force=sim_changed)
                        except Exception:
                            pass

                    # Optional sustained no-signal alert
                    rssi = sig.get("rssi")
                    if not flight and (rssi is None or rssi == 99 or rssi == 0):
                        self._no_signal_streak += 1
                        if self._no_signal_streak >= 5:
                            self.alert_engine.emit(
                                self.imei,
                                "no_signal",
                                f"📶 模块无信号 [{self.alias}]",
                                f"模块 {self.alias} ({self.port}) 连续多次检测无信号 (RSSI={rssi})",
                            )
                    else:
                        self._no_signal_streak = 0

                    # 2. SMS polling (PDU mode)
                    new_count = 0
                    if not active_imsi and sim_state != "READY":
                        self._primed = True
                        return 0

                    try:
                        msgs = m.sms_list_pdu(4)
                    except ModemError as e:
                        log.warning("[%s] sms_list_pdu failed: %s", self.label(), e)
                        return 0

                    enabled_channels = self.notifier.enabled_channels(imsi=active_imsi, module_id=self.imei)
                    for item in msgs:
                        idx = item["index"]
                        if str(item["stat"]) not in ("0", "1"):
                            continue
                        dec = item.get("decoded")
                        if not dec:
                            continue

                        if dec.get("is_concat"):
                            self.store.concat_add_part(
                                self.imei,
                                active_imsi,
                                dec["sender"],
                                dec["ref"],
                                dec["total"],
                                dec["seq"],
                                dec["body"],
                                dec["time"],
                            )
                            if delete_after:
                                try:
                                    m.sms_delete(idx)
                                except ModemError:
                                    pass
                        else:
                            row_id, is_new = self.store.save_incoming(
                                idx,
                                dec["sender"],
                                dec["body"],
                                dec["time"],
                                module_id=self.imei,
                                imsi=active_imsi,
                            )
                            if is_new:
                                new_count += 1
                                if not self._primed:
                                    self.store.mark_forwarded(row_id)
                                elif enabled_channels:
                                    self.store.queue_forward(row_id, enabled_channels)
                            if delete_after:
                                try:
                                    m.sms_delete(idx)
                                except ModemError:
                                    pass

                    # Flush completed or expired multipart SMS from persistent DB buffer
                    for ready in self.store.concat_pop_ready(self.imei):
                        row_id, is_new = self.store.save_incoming(
                            -1,
                            ready["sender"],
                            ready["body"],
                            ready["sms_time"],
                            module_id=self.imei,
                            imsi=ready["imsi"] or active_imsi,
                        )
                        if is_new:
                            new_count += 1
                            if not self._primed:
                                self.store.mark_forwarded(row_id)
                            elif enabled_channels:
                                self.store.queue_forward(row_id, enabled_channels)

                    self._primed = True
                    return new_count

            except ModemError as e:
                import os
                self._offline_streak += 1
                port_gone = bool(self.port and not os.path.exists(self.port))
                # Always re-verify hardware IMEI after any port error/disappearance
                if port_gone or self._offline_streak >= 1:
                    self._imei_verified = False
                # Debounce: only mark offline after 2 consecutive failures (or immediately if port vanished)
                is_offline = port_gone or self._offline_streak >= 2
                with self._state_lock:
                    if is_offline:
                        self.state["online"] = False
                        self.state["conn_state"] = "offline"
                    self.state["last_error"] = str(e)
                    self.state["last_poll_at"] = time.time()
                if port_gone and self._on_port_missing:
                    try:
                        self._on_port_missing()
                    except Exception:
                        pass
                if self._offline_streak >= 3 and not self._was_offline:
                    self._was_offline = True
                    self.alert_engine.emit(
                        self.imei,
                        "module_offline",
                        f"🔴 模块离线告警 [{self.alias}]",
                        f"模块 {self.alias} ({self.port}) 连续 {self._offline_streak} 次通信失败: {e}",
                    )
                return 0
