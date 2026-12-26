"""SCC-plus unified multi-module pool, forwarder, and multi-bot listener coordinator."""

from __future__ import annotations

import json
from contextlib import nullcontext
import logging
import os
import threading
import time

from core.bot_commands import BotCommandRouter, TelegramPoller
from core.data_qmi import QmiDataController
from core.discovery import DiscoveredModem, discover_usb_modems
from core.modem import Modem, ModemError
from core.notify import AlertEngine, Notifier, QQBot, TelegramBot
from core.qq_receiver import HAS_WS, QQOpenIDStore, QQReceiver
from core.worker import ModuleWorker

log = logging.getLogger("scc-plus.pool")


class ModemPool:
    """Single-process supervisor managing all modules, auto-discovery, forwarding, and multi-bots."""

    def __init__(self, cfg_mgr, store, esim_mgr=None, project_root: str = "", auto_start_workers: bool = True):
        self.cfg_mgr = cfg_mgr
        self.store = store
        self.esim_mgr = esim_mgr
        self.auto_start_workers = auto_start_workers
        self.project_root = project_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.notifier = Notifier(cfg_mgr.get("notifications", default={}))
        self.alert_engine = AlertEngine(store, self.notifier, cfg_mgr)
        self.qq_store = QQOpenIDStore(os.path.join(cfg_mgr.get("data_dir"), "qq_openids.json"))
        self.cmd_router: BotCommandRouter | None = None

        self._lock = threading.RLock()
        self._sync_lock = threading.RLock()
        self._listeners_lock = threading.RLock()
        self.qmi_action_lock = threading.RLock()
        self.workers: dict[str, ModuleWorker] = {}
        self.qmi_controllers: dict[str, QmiDataController] = {}
        self._qmi_retry_state: dict[str, tuple[float, int]] = {}  # imei -> (next_try_ts, attempts)
        self.last_topology: list[DiscoveredModem] = []
        self._qq_receivers: dict[str, QQReceiver] = {}
        self._tg_pollers: dict[str, TelegramPoller] = {}
        self._stop_evt = threading.Event()
        self._rescan_evt = threading.Event()
        self._supervisor_thread: threading.Thread | None = None
        self._forward_thread: threading.Thread | None = None

    def module_apn(self, imei):
        return self.cfg_mgr.get("data", "apn_by_module", imei,
                                default=self.cfg_mgr.get("data", "apn", default="")) or ""

    def get_qmi_ctrl(self, w: ModuleWorker) -> QmiDataController | None:
        if not w:
            return None
        snap = w.get_snapshot()
        dev, iface, usb = snap["qmi_dev"], snap["wwan_iface"], snap["usb_path"]
        # The worker must have verified its own serial identity since binding.
        # Incomplete discovery results cannot be combined with cached endpoints.
        identity = QmiDataController.usb_identity(dev, iface, usb) if usb and dev and iface else None
        with self._lock:
            if self.workers.get(w.imei) is not w:
                return None
            ctrl = self.qmi_controllers.get(w.imei)
            if ctrl and (not identity or ctrl.identity != identity
                         or ctrl.qmi_dev != dev or ctrl.iface != iface):
                self.qmi_controllers.pop(w.imei).invalidate()
                ctrl = None
            if not identity or not w._imei_verified or (dev, iface, usb) != (w.qmi_dev, w.wwan_iface, w.usb_path):
                return None
            if ctrl is None:
                ctrl = QmiDataController(
                    qmi_dev=dev, iface=iface, identity=identity,
                    state_dir=self.cfg_mgr.get("data_dir"),
                    script_dir=os.path.join(self.project_root, "scripts"),
                    apn=self.module_apn(w.imei), store=self.store, imei=w.imei,
                )
                self.qmi_controllers[w.imei] = ctrl
            return ctrl

    def set_esim_manager(self, esim_mgr) -> None:
        self.esim_mgr = esim_mgr
        self.cmd_router = BotCommandRouter(self, self.store, esim_mgr)

    def start(self) -> None:
        self._stop_evt.clear()
        if self.cmd_router is None and self.esim_mgr is not None:
            self.cmd_router = BotCommandRouter(self, self.store, self.esim_mgr)
        # Discover & verify real hardware IMEI -> ttyUSB bindings BEFORE starting workers
        # so an unplugged module's stale port (e.g. /dev/ttyUSB3) can never steal another module's port!
        if self.cfg_mgr.get("discovery", "auto_discover", default=True):
            try:
                self.scan_and_bind()
            except Exception as e:
                log.warning("initial discovery failed: %s", e)
        if self._stop_evt.is_set():
            return
        self._sync_workers_from_db()
        if self._stop_evt.is_set():
            return
        self.sync_bot_listeners()
        self._supervisor_thread = threading.Thread(target=self._supervisor_loop, daemon=True, name="pool-supervisor")
        self._supervisor_thread.start()
        self._forward_thread = threading.Thread(target=self._forward_loop, daemon=True, name="forward-worker")
        self._forward_thread.start()
        threading.Thread(target=self._boot_auto_connect_qmi, daemon=True, name="qmi-boot-autoconnect").start()
        threading.Thread(target=self._notify_restart_complete_async, daemon=True, name="restart-notify").start()
        log.info("ModemPool started (%d active workers)", len(self.workers))

    def stop(self) -> None:
        self._stop_evt.set()
        self._rescan_evt.set()
        with self._listeners_lock:
            for listener in [*self._qq_receivers.values(), *self._tg_pollers.values()]:
                listener.stop()
            self._qq_receivers.clear()
            self._tg_pollers.clear()
        with self._lock:
            workers = list(self.workers.values())
            self.workers.clear()
            controllers = list(self.qmi_controllers.values())
            self.qmi_controllers.clear()
        for ctrl in controllers:
            ctrl.invalidate()
        for worker in workers:
            worker.stop()
        for thread in (self._supervisor_thread, self._forward_thread):
            if thread and thread is not threading.current_thread() and thread.is_alive():
                thread.join(timeout=5)

    def trigger_rescan(self) -> None:
        """Wake supervisor immediately (e.g. when a worker's ttyUSB disappeared)."""
        self._rescan_evt.set()

    def _sync_workers_from_db(self) -> None:
        # Serialize topology writers without holding the reader lock during device I/O.
        with self._sync_lock:
            mods = {m["imei"]: m for m in self.store.get_modules(only_enabled=True)}
            with self._lock:
                removed = [self.workers.pop(i) for i in set(self.workers) - mods.keys()]
                for w in removed:
                    ctrl = self.qmi_controllers.pop(w.imei, None)
                    if ctrl:
                        ctrl.invalidate()
            for w in removed:
                w.stop()
            for imei, m in mods.items():
                with self._lock:
                    if self._stop_evt.is_set():
                        return
                    w = self.workers.get(imei)
                    if w is None:
                        w = ModuleWorker(
                            m, self.store, self.notifier, self.alert_engine, self.cfg_mgr,
                            on_port_missing=self.trigger_rescan,
                            on_sim_online=lambda wk, force=False: self.esim_mgr.probe_async(wk, force=force) if self.esim_mgr else None,
                        )
                        self.workers[imei] = w
                        if self.auto_start_workers:
                            w.start()
                        continue
                    if any(getattr(w, k) != (m.get(k) or "") for k in ("port", "usb_path", "qmi_dev", "wwan_iface")):
                        ctrl = self.qmi_controllers.pop(imei, None)
                        if ctrl:
                            ctrl.invalidate()
                w.update_binding(**{k: m.get(k) or "" for k in (
                    "port", "by_path", "usb_path", "qmi_dev", "wwan_iface", "alias")})

    def scan_and_bind(self, register_new: bool = True) -> list[dict]:
        with self._sync_lock:
            return self._scan_and_bind(register_new)

    def _scan_and_bind(self, register_new: bool) -> list[dict]:
        disc_cfg = self.cfg_mgr.get("discovery", default={}) or {}
        found = discover_usb_modems(
            skip_interfaces=disc_cfg.get("skip_interfaces", ["00", "01", "02"]),
            prefer_interface=disc_cfg.get("prefer_interface", "03"),
            blacklist_ports=disc_cfg.get("blacklist_ports", []),
        )
        self.last_topology = found
        found_ports = {dm.sms_port for dm in found if dm.sms_port}
        bound_imeis: set[str] = set()
        out: list[dict] = []

        for dm in found:
            d = dm.to_dict()
            d["imei"] = ""
            d["model"] = ""
            d["registered"] = False

            if not dm.sms_port:
                out.append(d)
                continue

            # A recycled USB path and tty number may belong to a different IMEI.
            existing = next((w for w in list(self.workers.values()) if w.port == dm.sms_port), None)
            try:
                with existing._io_lock if existing else nullcontext():
                    with Modem(port=dm.sms_port, timeout=4.0, lock_timeout=3.0) as m:
                        imei = m.get_imei()
                        minfo = m.get_model_info()
                imei = (imei or "").strip()
                model = (minfo.get("model") if isinstance(minfo, dict) else "") or dm.product or "EC20"
                d["imei"] = imei
                d["model"] = model
                if imei.isdigit() and len(imei) >= 14:
                    bound_imeis.add(imei)
                    # Release this port from any OTHER worker that previously held it
                    for ow in list(self.workers.values()):
                        if ow.imei != imei and ow.port == dm.sms_port:
                            log.info("Releasing reassigned port %s from %s (now belongs to %s)", dm.sms_port, ow.alias, imei)
                            with self._lock:
                                ctrl = self.qmi_controllers.pop(ow.imei, None)
                            if ctrl:
                                ctrl.invalidate()
                            ow.clear_binding("串口已重新分配给其他模块")
                            if ow.imei not in bound_imeis:
                                self.store.clear_module_binding(ow.imei)
                            if self.esim_mgr:
                                self.esim_mgr.invalidate(ow.imei, clear_aid=True)
                    mod_row = self.store.get_module(imei)
                    if mod_row or register_new:
                        self.store.upsert_module(
                            imei,
                            port=dm.sms_port,
                            by_path=dm.sms_by_path,
                            usb_path=dm.usb_path,
                            qmi_dev=dm.qmi_dev,
                            wwan_iface=dm.wwan_iface,
                            model=model,
                        )
                        d["registered"] = True
                        log.info("Auto-bound modem %s (%s) -> %s (QMI=%s/%s)", imei, model, dm.sms_port, dm.qmi_dev, dm.wwan_iface)
            except Exception as e:
                d["probe_error"] = str(e)
            out.append(d)

        # Clear stale port bindings in DB & workers for any module that is currently unplugged
        for m in self.store.get_modules(only_enabled=False):
            imei = m["imei"]
            if imei not in bound_imeis and m.get("port"):
                if m["port"] not in found_ports or any(x.get("imei") != imei and x.get("sms_port") == m["port"] for x in out):
                    self.store.clear_module_binding(imei)
                    w = self.workers.get(imei)
                    if w:
                        with self._lock:
                            ctrl = self.qmi_controllers.pop(imei, None)
                        if ctrl:
                            ctrl.invalidate()
                        w.clear_binding("模块未插入")
                    if self.esim_mgr:
                        self.esim_mgr.invalidate(imei, clear_aid=True)

        self._sync_workers_from_db()
        return out

    def get_worker(self, imei: str | None = None) -> ModuleWorker | None:
        with self._lock:
            if imei:
                return self.workers.get(imei)
            if self.workers:
                return next(iter(self.workers.values()))
            return None

    def get_worker_for_sim(self, number: str = "", imsi: str = "") -> tuple[ModuleWorker | None, str]:
        target_imsis: set[str] = set()
        if number:
            target_imsis.update(self.store.imsis_for_number(number))
        elif imsi:
            target_imsis.add(imsi)
        if not target_imsis:
            return None, ""
        with self._lock:
            workers = list(self.workers.values())
        matches = []
        for w in workers:
            snap = w.get_snapshot()
            if snap["online"] and snap["imsi"] in target_imsis:
                matches.append((w, snap["imsi"]))
        return matches[0] if len(matches) == 1 else (None, "")

    def sync_bot_listeners(self) -> None:
        """Hot start/stop all QQ WebSocket receivers & Telegram long-pollers per configured channel."""
        channels = self.notifier.list_channels()
        want_qq: dict[str, dict] = {}
        want_tg: dict[str, dict] = {}
        for ch in channels:
            if not ch.get("enabled"):
                continue
            cid = ch["id"]
            c = ch.get("config") or {}
            if ch.get("type") == "qq" and HAS_WS and c.get("app_id") and c.get("app_secret"):
                want_qq[cid] = ch
            elif ch.get("type") == "telegram" and ch.get("allow_commands") and c.get("bot_token") and c.get("chat_id"):
                want_tg[cid] = ch

        with self._listeners_lock:
            # 1. Sync QQ receivers
            for cid in list(self._qq_receivers.keys()):
                if cid not in want_qq:
                    self._qq_receivers[cid].stop()
                    del self._qq_receivers[cid]
            for cid, ch in want_qq.items():
                c = ch.get("config") or {}
                bot = QQBot(c.get("app_id", ""), c.get("app_secret", ""), c.get("openid", ""))
                sig = (bot.app_id, bot.app_secret, bot.openid, bool(ch.get("allow_commands")))
                cur = self._qq_receivers.get(cid)
                if cur and cur.is_alive() and cur.signature() == sig:
                    continue
                if cur:
                    cur.stop()
                recv = QQReceiver(
                    cid,
                    bot,
                    self.qq_store,
                    allow_commands=bool(ch.get("allow_commands")),
                    command_router=self.cmd_router,
                )
                recv.start()
                self._qq_receivers[cid] = recv

            # 2. Sync Telegram pollers
            for cid in list(self._tg_pollers.keys()):
                if cid not in want_tg:
                    self._tg_pollers[cid].stop()
                    del self._tg_pollers[cid]
            for cid, ch in want_tg.items():
                c = ch.get("config") or {}
                bot = TelegramBot(c.get("bot_token", ""), c.get("chat_id", ""))
                sig = (bot.bot_token, bot.chat_id)
                cur = self._tg_pollers.get(cid)
                if cur and cur.is_alive() and cur.signature() == sig:
                    continue
                if cur:
                    cur.stop()
                if self.cmd_router is not None:
                    poller = TelegramPoller(cid, bot, self.cmd_router)
                    poller.start()
                    self._tg_pollers[cid] = poller

    def reload_notifications(self) -> None:
        self.notifier.reload(self.cfg_mgr.get("notifications", default={}))
        self.sync_bot_listeners()

    def restart_bot_listeners(self) -> None:
        """Force-restart QQ/TG bot listeners so they immediately bind the new 4G egress or default route."""
        with self._listeners_lock:
            for r in list(self._qq_receivers.values()):
                r.stop()
            self._qq_receivers.clear()
            for p in list(self._tg_pollers.values()):
                p.stop()
            self._tg_pollers.clear()
        self.sync_bot_listeners()

    def _boot_auto_connect_qmi(self) -> None:
        """Auto-dial QMI on boot for any module whose QMI switch was left ON."""
        self._stop_evt.wait(3.0)
        if not self._stop_evt.is_set():
            self._check_qmi_auto_connect(initial=True)

    def _check_qmi_auto_connect(self, initial: bool = False) -> None:
        auto_map = self.cfg_mgr.get("data", "auto_connect", default={}) or {}
        if not isinstance(auto_map, dict) or not auto_map:
            return
        now = time.time()
        notify_mod = self.cfg_mgr.get("data", "notify_module", default="") or ""
        notify_via = bool(self.cfg_mgr.get("data", "notify_via_cellular", default=False))

        for imei, want_on in list(auto_map.items()):
            if not want_on:
                self._qmi_retry_state.pop(imei, None)
                continue
            w = self.workers.get(imei)
            if not w or not w.qmi_dev:
                continue
            ctrl = self.get_qmi_ctrl(w)
            if ctrl is None:
                continue
            st = ctrl.get_status()
            if st.get("connected"):
                self._qmi_retry_state.pop(imei, None)
                continue
            if st.get("dialing"):
                continue
            next_ts, attempts = self._qmi_retry_state.get(imei, (0.0, 0))
            if not initial and now < next_ts:
                continue
            backoff = min(30 * (2 ** min(attempts, 2)), 120)
            self._qmi_retry_state[imei] = (now + backoff, attempts + 1)
            log.info("QMI auto-connect/heal triggering for %s (%s, attempt=%d)", w.alias, w.qmi_dev, attempts + 1)
            with self.qmi_action_lock:
                if not self.cfg_mgr.get("data", "auto_connect", imei, default=False):
                    continue
                ok, msg = ctrl.start_async()
            if ok and notify_via and imei == notify_mod:
                # After dial settles, refresh bot listeners onto the 4G IP
                def _rebind(_c=ctrl):
                    for _ in range(12):
                        if self._stop_evt.wait(2.0):
                            return
                        if _c.get_status().get("connected"):
                            self.restart_bot_listeners()
                            return
                threading.Thread(target=_rebind, daemon=True).start()

    def _notify_restart_complete_async(self) -> None:
        marker = os.path.join(self.cfg_mgr.get("data_dir"), "restart_pending.json")
        if not os.path.exists(marker):
            return
        try:
            with open(marker, "r", encoding="utf-8") as f:
                info = json.load(f)
        except Exception:
            info = {"mode": "service"}
        try:
            os.remove(marker)
        except OSError:
            pass

        # Wait up to 25s for modems and (if configured) cellular egress to come online
        want_cell = bool(self.cfg_mgr.get("data", "notify_via_cellular", default=False))
        notify_mod = self.cfg_mgr.get("data", "notify_module", default="") or ""
        for _ in range(12):
            if self._stop_evt.wait(2.0):
                return
            mods_ready = bool(self.workers) and any(w.get_snapshot().get("online") for w in self.workers.values())
            cell_ready = True
            if want_cell and notify_mod and notify_mod in self.workers:
                ctrl = self.qmi_controllers.get(notify_mod)
                cell_ready = bool(ctrl and ctrl.get_status().get("connected"))
            if mods_ready and cell_ready:
                break

        total = len(self.workers)
        online = sum(1 for w in self.workers.values() if w.get_snapshot().get("online"))
        label = "设备" if info.get("mode") == "host" else "服务"
        title = f"✅ [SCC-plus] {label}重启完毕"
        body = f"{label}已恢复运行（在线模块 {online}/{total}）。"
        try:
            self.notifier.send_alert_all(title, body)
        except Exception as e:
            log.warning("Post-restart bot notification failed: %s", e)

    @staticmethod
    def _dev_node_snapshot() -> tuple[str, ...]:
        """Lightweight /dev snapshot (zero AT I/O) to detect USB modem hot-plug/swap within ~3s."""
        try:
            if not os.path.isdir("/dev"):
                return ()
            return tuple(sorted(n for n in os.listdir("/dev") if n.startswith(("ttyUSB", "ttyACM", "cdc-wdm"))))
        except OSError:
            return ()

    def _supervisor_loop(self) -> None:
        last_dev_snap = self._dev_node_snapshot()
        last_full_scan = time.monotonic()
        while not self._stop_evt.is_set():
            # Wake every 3s for ultra-lightweight /dev hot-plug detection, or immediately on _rescan_evt
            woken = self._rescan_evt.wait(timeout=3.0)
            self._rescan_evt.clear()
            if self._stop_evt.is_set():
                break
            now = time.monotonic()
            cur_dev_snap = self._dev_node_snapshot()
            dev_changed = cur_dev_snap != last_dev_snap
            if dev_changed:
                log.info("USB device topology change detected (%d -> %d nodes), rescanning…", len(last_dev_snap), len(cur_dev_snap))
                last_dev_snap = cur_dev_snap
                # Brief settle delay for all ttyUSB/cdc-wdm interfaces of a newly plugged modem to appear
                self._stop_evt.wait(1.5)
                if self._stop_evt.is_set():
                    break
                last_dev_snap = self._dev_node_snapshot()

            interval = max(int(self.cfg_mgr.get("discovery", "scan_interval", default=30) or 30), 10)
            due_full = (now - last_full_scan) >= interval
            if woken or dev_changed or due_full:
                last_full_scan = now
                if self.cfg_mgr.get("discovery", "auto_discover", default=True):
                    try:
                        self.scan_and_bind(register_new=True)
                    except Exception as e:
                        log.debug("supervisor scan error: %s", e)
                try:
                    self._check_qmi_auto_connect(initial=False)
                except Exception as e:
                    log.debug("qmi auto-connect check error: %s", e)

    def _forward_loop(self) -> None:
        while not self._stop_evt.is_set():
            try:
                rows = self.store.get_due_forwards(limit=30)
                for r in rows:
                    if self._stop_evt.is_set():
                        return
                    sim_label = self.store.get_sim_label(r.get("imsi") or "")
                    ok, err = self.notifier.send_sms_to_channel(
                        r["channel"],
                        r["sender"],
                        r["body"],
                        r.get("sms_time") or "",
                        sim_label=sim_label,
                        imsi=r.get("imsi") or "",
                        module_id=r.get("module_id") or "",
                        expected_target=r.get("target") or "",
                    )
                    if ok:
                        self.store.mark_forward_sent(r["id"])
                        self.store.mark_forwarded(r["sms_id"])
                    else:
                        attempts = (r.get("attempts") or 0) + 1
                        dead = self.store.mark_forward_retry_or_fail(r["id"], attempts, err)
                        log.warning(
                            "Forward sms=%s via %s failed (attempt %d%s): %s",
                            r["sms_id"],
                            r["channel"],
                            attempts,
                            ", dead-letter" if dead else "",
                            err,
                        )
            except Exception as e:
                log.warning("forward loop error: %s", e)
            self._stop_evt.wait(3.0)
