"""SCC-plus unified multi-module pool, forwarder, and multi-bot listener coordinator."""

from __future__ import annotations

import logging
import os
import threading
import time

from core.bot_commands import BotCommandRouter, TelegramPoller
from core.discovery import DiscoveredModem, discover_usb_modems
from core.modem import Modem, ModemError
from core.notify import AlertEngine, Notifier, QQBot, TelegramBot
from core.qq_receiver import HAS_WS, QQOpenIDStore, QQReceiver
from core.worker import ModuleWorker

log = logging.getLogger("scc-plus.pool")


class ModemPool:
    """Single-process supervisor managing all modules, auto-discovery, forwarding, and multi-bots."""

    def __init__(self, cfg_mgr, store, esim_mgr=None):
        self.cfg_mgr = cfg_mgr
        self.store = store
        self.esim_mgr = esim_mgr
        self.notifier = Notifier(cfg_mgr.get("notifications", default={}))
        self.alert_engine = AlertEngine(store, self.notifier, cfg_mgr)
        self.qq_store = QQOpenIDStore(os.path.join(cfg_mgr.get("data_dir"), "qq_openids.json"))
        self.cmd_router: BotCommandRouter | None = None

        self._lock = threading.RLock()
        self.workers: dict[str, ModuleWorker] = {}
        self.last_topology: list[DiscoveredModem] = []
        self._qq_receivers: dict[str, QQReceiver] = {}
        self._tg_pollers: dict[str, TelegramPoller] = {}
        self._stop_evt = threading.Event()
        self._rescan_evt = threading.Event()
        self._supervisor_thread: threading.Thread | None = None
        self._forward_thread: threading.Thread | None = None

    def set_esim_manager(self, esim_mgr) -> None:
        self.esim_mgr = esim_mgr
        self.cmd_router = BotCommandRouter(self, self.store, esim_mgr)

    def start(self) -> None:
        self._stop_evt.clear()
        if self.cmd_router is None and self.esim_mgr is not None:
            self.cmd_router = BotCommandRouter(self, self.store, self.esim_mgr)
        self._sync_workers_from_db()
        if self.cfg_mgr.get("discovery", "auto_discover", default=True):
            try:
                self.scan_and_bind()
            except Exception as e:
                log.warning("initial discovery failed: %s", e)
        self.sync_bot_listeners()
        self._supervisor_thread = threading.Thread(target=self._supervisor_loop, daemon=True, name="pool-supervisor")
        self._supervisor_thread.start()
        self._forward_thread = threading.Thread(target=self._forward_loop, daemon=True, name="forward-worker")
        self._forward_thread.start()
        log.info("ModemPool started (%d active workers)", len(self.workers))

    def stop(self) -> None:
        self._stop_evt.set()
        self._rescan_evt.set()
        with self._lock:
            for r in list(self._qq_receivers.values()):
                r.stop()
            self._qq_receivers.clear()
            for p in list(self._tg_pollers.values()):
                p.stop()
            self._tg_pollers.clear()
            for w in list(self.workers.values()):
                w.stop()
            self.workers.clear()

    def trigger_rescan(self) -> None:
        """Wake supervisor immediately (e.g. when a worker's ttyUSB disappeared)."""
        self._rescan_evt.set()

    def _sync_workers_from_db(self) -> None:
        mods = self.store.get_modules(only_enabled=True)
        enabled_imeis = {m["imei"] for m in mods}
        with self._lock:
            for imei in list(self.workers.keys()):
                if imei not in enabled_imeis:
                    self.workers[imei].stop()
                    del self.workers[imei]
            for m in mods:
                imei = m["imei"]
                if imei in self.workers:
                    self.workers[imei].update_binding(
                        port=m.get("port", ""),
                        by_path=m.get("by_path", ""),
                        usb_path=m.get("usb_path", ""),
                        qmi_dev=m.get("qmi_dev", ""),
                        wwan_iface=m.get("wwan_iface", ""),
                        alias=m.get("alias", ""),
                    )
                else:
                    w = ModuleWorker(
                        m,
                        self.store,
                        self.notifier,
                        self.alert_engine,
                        self.cfg_mgr,
                        on_port_missing=self.trigger_rescan,
                        on_sim_online=lambda wk, force=False: self.esim_mgr.probe_async(wk, force=force) if self.esim_mgr else None,
                    )
                    self.workers[imei] = w
                    w.start()

    def scan_and_bind(self, register_new: bool = True) -> list[dict]:
        disc_cfg = self.cfg_mgr.get("discovery", default={}) or {}
        found = discover_usb_modems(
            skip_interfaces=disc_cfg.get("skip_interfaces", ["00", "01", "02"]),
            prefer_interface=disc_cfg.get("prefer_interface", "03"),
            blacklist_ports=disc_cfg.get("blacklist_ports", []),
        )
        self.last_topology = found
        known_ports = {w.port for w in self.workers.values() if w.port}
        out: list[dict] = []

        for dm in found:
            d = dm.to_dict()
            d["imei"] = ""
            d["model"] = ""
            d["registered"] = False

            if not dm.sms_port:
                out.append(d)
                continue

            existing = next((w for w in self.workers.values() if w.port == dm.sms_port), None)
            if existing:
                d["imei"] = existing.imei
                d["model"] = existing.model
                d["registered"] = True
                existing.update_binding(
                    by_path=dm.sms_by_path,
                    usb_path=dm.usb_path,
                    qmi_dev=dm.qmi_dev,
                    wwan_iface=dm.wwan_iface,
                )
                self.store.upsert_module(
                    existing.imei,
                    port=dm.sms_port,
                    by_path=dm.sms_by_path,
                    usb_path=dm.usb_path,
                    qmi_dev=dm.qmi_dev,
                    wwan_iface=dm.wwan_iface,
                )
                out.append(d)
                continue

            if dm.sms_port not in known_ports:
                try:
                    with Modem(port=dm.sms_port, timeout=4.0, lock_timeout=3.0) as m:
                        imei = m.get_imei()
                        minfo = m.get_model_info()
                        model = minfo.get("model") or dm.product or "EC20"
                    d["imei"] = imei
                    d["model"] = model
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
                except ModemError as e:
                    d["probe_error"] = str(e)
            out.append(d)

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
            for w in self.workers.values():
                cur = w.get_snapshot().get("imsi", "")
                if cur and cur in target_imsis:
                    return w, cur
        return None, ""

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

        with self._lock:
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

    def _supervisor_loop(self) -> None:
        while not self._stop_evt.is_set():
            interval = max(int(self.cfg_mgr.get("discovery", "scan_interval", default=30) or 30), 10)
            self._rescan_evt.wait(timeout=interval)
            self._rescan_evt.clear()
            if self._stop_evt.is_set():
                break
            if self.cfg_mgr.get("discovery", "auto_discover", default=True):
                try:
                    self.scan_and_bind(register_new=True)
                except Exception as e:
                    log.debug("supervisor scan error: %s", e)

    def _forward_loop(self) -> None:
        while not self._stop_evt.is_set():
            try:
                rows = self.store.get_due_forwards(limit=30)
                for r in rows:
                    sim_label = self.store.get_sim_label(r.get("imsi") or "")
                    ok, err = self.notifier.send_sms_to_channel(
                        r["channel"],
                        r["sender"],
                        r["body"],
                        r.get("sms_time") or "",
                        sim_label=sim_label,
                        imsi=r.get("imsi") or "",
                        module_id=r.get("module_id") or "",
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
