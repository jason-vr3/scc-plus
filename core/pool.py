"""SCC-plus unified multi-module pool, forwarder, and QQ receiver coordinator."""

from __future__ import annotations

import logging
import os
import threading
import time

from core.discovery import DiscoveredModem, discover_usb_modems
from core.modem import Modem, ModemError
from core.notify import AlertEngine, Notifier, QQBot
from core.qq_receiver import HAS_WS, QQOpenIDStore, QQReceiver
from core.worker import ModuleWorker

log = logging.getLogger("scc-plus.pool")


class ModemPool:
    """Single-process supervisor managing all modules, auto-discovery, forwarding, and QQ WS."""

    def __init__(self, cfg_mgr, store):
        self.cfg_mgr = cfg_mgr
        self.store = store
        self.notifier = Notifier(cfg_mgr.get("notifications", default={}))
        self.alert_engine = AlertEngine(store, self.notifier, cfg_mgr)
        self.qq_store = QQOpenIDStore(os.path.join(cfg_mgr.get("data_dir"), "qq_openids.json"))

        self._lock = threading.RLock()
        self.workers: dict[str, ModuleWorker] = {}
        self.last_topology: list[DiscoveredModem] = []
        self._qq_receiver: QQReceiver | None = None
        self._stop_evt = threading.Event()
        self._supervisor_thread: threading.Thread | None = None
        self._forward_thread: threading.Thread | None = None

    def start(self) -> None:
        self._stop_evt.clear()
        # 1. Load existing enabled modules from DB
        self._sync_workers_from_db()
        # 2. Initial static USB discovery (safe for Asterisk!)
        if self.cfg_mgr.get("discovery", "auto_discover", default=True):
            try:
                self.scan_and_bind()
            except Exception as e:
                log.warning("initial discovery failed: %s", e)
        # 3. Start QQ WebSocket receiver if configured
        self.sync_qq_receiver()
        # 4. Background supervisor (topology drift + hot-plug) & forwarder threads
        self._supervisor_thread = threading.Thread(target=self._supervisor_loop, daemon=True, name="pool-supervisor")
        self._supervisor_thread.start()
        self._forward_thread = threading.Thread(target=self._forward_loop, daemon=True, name="forward-worker")
        self._forward_thread.start()
        log.info("ModemPool started (%d active workers)", len(self.workers))

    def stop(self) -> None:
        self._stop_evt.set()
        if self._qq_receiver:
            self._qq_receiver.stop()
        with self._lock:
            for w in list(self.workers.values()):
                w.stop()
            self.workers.clear()

    def _sync_workers_from_db(self) -> None:
        mods = self.store.get_modules(only_enabled=True)
        enabled_imeis = {m["imei"] for m in mods}
        with self._lock:
            # Stop removed or disabled workers
            for imei in list(self.workers.keys()):
                if imei not in enabled_imeis:
                    self.workers[imei].stop()
                    del self.workers[imei]
            # Start or update enabled workers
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
                    w = ModuleWorker(m, self.store, self.notifier, self.alert_engine, self.cfg_mgr)
                    self.workers[imei] = w
                    w.start()

    def scan_and_bind(self, register_new: bool = True) -> list[dict]:
        """Static sysfs discovery -> rebind drifted ports -> optionally auto-register new modems."""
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

            # If already bound to an active worker on this exact port, reuse its IMEI (no extra AT!)
            existing = next((w for w in self.workers.values() if w.port == dm.sms_port), None)
            if existing:
                d["imei"] = existing.imei
                d["model"] = existing.model
                d["registered"] = True
                # Keep QMI/by_path fresh in case interfaces shifted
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

            # Probe unbound safe SMS port for IMEI & model (never touches Asterisk ports!)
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
        """Resolve which active ModuleWorker currently holds the SIM for a given number or IMSI."""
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

    def sync_qq_receiver(self) -> None:
        """Hot start/stop QQ WebSocket receiver based on live config."""
        qq_cfg = self.cfg_mgr.get("notifications", "qq", default={}) or {}
        want = bool(HAS_WS and qq_cfg.get("enabled") and qq_cfg.get("app_id") and qq_cfg.get("app_secret"))
        with self._lock:
            if not want:
                if self._qq_receiver:
                    self._qq_receiver.stop()
                    self._qq_receiver = None
                return
            if (
                self._qq_receiver
                and self._qq_receiver.is_alive()
                and self._qq_receiver.app_id == qq_cfg.get("app_id")
                and self._qq_receiver.app_secret == qq_cfg.get("app_secret")
            ):
                return
            if self._qq_receiver:
                self._qq_receiver.stop()
            bot = QQBot(qq_cfg.get("app_id", ""), qq_cfg.get("app_secret", ""), "")
            self._qq_receiver = QQReceiver(
                qq_cfg.get("app_id", ""),
                qq_cfg.get("app_secret", ""),
                bot.get_token,
                self.qq_store,
            )
            self._qq_receiver.start()
            log.info("QQ WebSocket receiver started/reloaded")

    def reload_notifications(self) -> None:
        self.notifier.reload(self.cfg_mgr.get("notifications", default={}))
        self.sync_qq_receiver()

    def _supervisor_loop(self) -> None:
        while not self._stop_evt.is_set():
            interval = max(int(self.cfg_mgr.get("discovery", "scan_interval", default=30) or 30), 10)
            self._stop_evt.wait(interval)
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
