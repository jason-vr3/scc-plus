"""Offline v1.16.1 modem isolation, routing and recovery regression tests."""

import io
import threading
import unittest
from unittest.mock import MagicMock, Mock, patch

from core import apn_db, discovery, failover
from core.data_qmi import QmiDataController
from core.modem import ModemError
from core.pool import ModemPool
from core.worker import ModuleWorker


IMEI = "123456789012345"
IMSI = "460001234567890"


def worker():
    row = {"imei": IMEI, "port": "/dev/fake", "current_imsi": "old",
           "qmi_dev": "/dev/cdc-wdm1", "wwan_iface": "wwan1", "usb_path": "1-1"}
    w = ModuleWorker(row, Mock(), Mock(), Mock(), Mock())
    w.store.concat_flush.return_value = 0
    w.store.save_incoming.return_value = (42, True)
    w._resolve_carrier_name = Mock(return_value="")
    return w


def qmi(iface="wwan1"):
    with patch.object(QmiDataController, "_load_handle", return_value=(None, None)):
        q = QmiDataController("/dev/cdc-wdm1", iface, ".", ".", identity=("1-1",))
    q._current = Mock(return_value=True)
    return q


class ModemTests(unittest.TestCase):
    @patch("core.worker.Modem")
    def test_swap_then_recovery_and_delete(self, modem):
        w = worker()
        self.assertFalse(w.get_snapshot()["imsi"])
        w._primed = True
        w.state["imsi"] = "old"
        m = modem.return_value.__enter__.return_value
        m.get_imei.return_value = IMEI
        m.get_imsi.side_effect = ModemError("timeout")
        m.get_iccid.return_value = "new"
        m.get_sim_state.return_value = "READY"
        m.get_registration.return_value = {"stat": 1}
        m.get_signal.return_value = {"rssi": 20}
        m.sms_list_pdu.return_value = [{"index": 5, "stat": 0, "decoded": {
            "sender": "123", "body": "hello", "time": "now"}}]
        self.assertEqual(w.poll_once(), 0)
        self.assertFalse(w.get_snapshot()["imsi"])
        m.sms_list_pdu.assert_not_called()
        w.store.ensure_sim_number.assert_not_called()
        m.get_imsi.side_effect = None
        m.get_imsi.return_value = IMSI
        self.assertEqual(w.poll_once(), 1)
        self.assertEqual(w.store.save_incoming.call_args.kwargs["imsi"], IMSI)
        m.sms_delete.assert_called_once_with(5)
        m.get_imsi.return_value = "other"
        with self.assertRaises(ModemError):
            w.run_with_modem(lambda device: device.sms_send(), expected_imsi=IMSI)
        m.sms_send.assert_not_called()
        m.get_imei.return_value = "000000000000001"
        self.assertEqual(w.poll_once(), 0)
        self.assertEqual(m.sms_list_pdu.call_count, 1)

    @patch("core.worker.Modem")
    def test_incomplete_concat_not_deleted_and_alert_unlocked(self, modem):
        w = worker()
        w._was_offline = True
        w.store.concat_add_part.return_value = False
        m = modem.return_value.__enter__.return_value
        m.get_imei.return_value = IMEI
        m.get_imsi.return_value = IMSI
        m.get_iccid.return_value = "iccid"
        m.get_sim_state.return_value = "READY"
        m.get_registration.return_value = {"stat": 1}
        m.sms_list_pdu.return_value = [{"index": 5, "stat": 1, "decoded": {
            "is_concat": True, "ref": 1, "total": 2, "seq": 1,
            "sender": "123", "body": "piece", "time": "now"}}]
        w.alert_engine.emit.side_effect = lambda *args: self.assertFalse(w._io_lock._is_owned())
        w.poll_once()
        w.alert_engine.emit.assert_called_once()
        m.sms_delete.assert_not_called()

    def test_pool_reads_during_binding_sync(self):
        w = worker()
        p = ModemPool.__new__(ModemPool)
        p._lock = threading.RLock()
        p._sync_lock = threading.RLock()
        p._stop_evt = threading.Event()
        p.workers = {IMEI: w, "B": Mock()}
        p.qmi_controllers = {}
        p.store = Mock()
        p.store.get_modules.return_value = [{"imei": IMEI}, {"imei": "B"}]
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()
        w.update_binding = lambda **kw: (entered.set(), release.wait(3))
        t = threading.Thread(target=p._sync_workers_from_db)
        t.start()
        try:
            self.assertTrue(entered.wait(1))
            reader = threading.Thread(target=lambda: (p.get_worker("B"), finished.set()))
            reader.start()
            self.assertTrue(finished.wait(1))
        finally:
            release.set()
            t.join(2)
        self.assertFalse(t.is_alive())

    def test_per_module_apn_reports_at_rejection(self):
        from flask import Flask
        from web.routes.api_device import api_data_apn
        cfg = Mock()
        pool = Mock()
        pool.qmi_action_lock = threading.RLock()
        pool.get_worker.return_value.imei = IMEI
        pool.get_worker.return_value.run_with_modem.return_value = (["ERROR"], False)
        app = Flask("mock")
        app.config.update(SCC_CFG=cfg, SCC_POOL=pool)
        with app.test_request_context("/api/data/apn", json={"module": IMEI, "apn": "cmnet"}):
            body = api_data_apn.__wrapped__().get_json()
        self.assertTrue(body["saved"])
        self.assertFalse(body["ok"] or body["applied"])
        cfg.set.assert_called_once_with("data", "apn_by_module", IMEI, value="cmnet")

    def test_skip_wins_over_preferred_port(self):
        def glob(pattern):
            if pattern.endswith(":*"):
                return ["1-1:1.3"]
            if pattern.endswith("ttyUSB*"):
                return ["ttyUSB3"]
            return []

        with patch.object(discovery.os.path, "isdir", return_value=True), \
                patch.object(discovery.os, "listdir", return_value=["1-1"]), \
                patch.object(discovery.glob, "glob", side_effect=glob), \
                patch.object(discovery, "map_by_path_links", return_value={}), \
                patch.object(discovery, "scan_port_owners", return_value={}), \
                patch.object(discovery, "_read_sysfs",
                             side_effect=lambda p: "2c7c" if p.endswith("idVendor") else "03"):
            self.assertFalse(discovery.discover_usb_modems(["03"], "03")[0].sms_port)

    def test_apn_cache_not_published_until_complete(self):
        start, release = threading.Event(), threading.Event()
        result = []
        def build():
            start.set()
            release.wait(3)
            return {"ready": True}
        with patch.object(apn_db, "_cache", None), patch.object(apn_db, "_build_index", build):
            threads = [threading.Thread(target=lambda: result.append(apn_db._parse_db())) for _ in range(2)]
            threads[0].start()
            self.assertTrue(start.wait(1))
            threads[1].start()
            release.set()
            for thread in threads:
                thread.join(2)
            self.assertEqual(result, [{"ready": True}] * 2)


class QmiTests(unittest.TestCase):
    def test_partial_or_mismatched_endpoints(self):
        for dev, iface in [("", "wwan1"), ("/dev/cdc-wdm1", "")]:
            with self.assertRaises(ValueError):
                QmiDataController(dev, iface, ".", ".")
        w = worker()
        w.update_binding(qmi_dev="", wwan_iface="")
        self.assertFalse(w.qmi_dev or w.wwan_iface)
        with patch("core.data_qmi.os.path.samefile", return_value=False):
            self.assertIsNone(QmiDataController.usb_identity("/dev/cdc-wdm1", "wwan4"))

    @patch("core.data_qmi._which_sys", side_effect=lambda name: name)
    @patch("core.data_qmi._run", return_value=(1, "", "endpoint hangup"))
    def test_isolated_cleanup_and_occupied_routes(self, run, which):
        ctrls = [qmi(f"wwan{i}") for i in list(range(16)) + [51]] + [qmi("cell"), qmi("cellb")]
        self.assertEqual(len({q._policy_table_id() for q in ctrls}), len(ctrls))
        q = ctrls[1]
        q.find_qmi_holder = Mock(return_value="")
        q._qmi_run([], retries=0)
        with patch("core.data_qmi.os.kill") as kill:
            q._kill_udhcpc()
            kill.assert_not_called()
        self.assertEqual([c.args[0][0] for c in run.call_args_list], ["qmicli"])
        run.return_value = (0, "default dev eth0", "")
        self.assertFalse(q._setup_policy_route("192.0.2.3"))
        q._clear_policy_route()
        self.assertEqual(run.call_count, 2)

    @patch("core.data_qmi._which_sys", return_value="ip")
    @patch("core.data_qmi._run")
    def test_stop_cancels_blocked_start(self, run, which):
        q = qmi()
        q.find_qmi_holder = Mock(return_value="")
        q._dial_once = Mock()
        entered, release, stopped = threading.Event(), threading.Event(), threading.Event()
        q._step_driver_raw_ip = lambda: (entered.set(), release.wait(2))[1]
        q._kill_udhcpc = stopped.set
        self.assertTrue(q.start_async()[0])
        self.assertTrue(entered.wait(1))
        self.assertTrue(q.stop_async()[0])
        self.assertFalse(q.start_async()[0])
        release.set()
        self.assertTrue(stopped.wait(2))
        q._dial_once.assert_not_called()
        run.assert_not_called()

    @patch("core.data_qmi._which_sys", return_value="ip")
    @patch("core.data_qmi._run", return_value=(0, "", ""))
    def test_policy_removal_only_for_own_rule_and_device(self, run, which):
        q = qmi()
        self.assertTrue(q._setup_policy_route("192.0.2.3"))
        q._clear_policy_route()
        rule, route = [c.args[0] for c in run.call_args_list[-2:]]
        self.assertIn("192.0.2.3/32", rule)
        self.assertIn("wwan1", route)
        self.assertNotIn("flush", route)

    def test_empty_euicc_still_probed(self):
        w = worker()
        w._on_sim_online = Mock()
        with patch("core.worker.Modem") as modem:
            m = modem.return_value.__enter__.return_value
            m.get_imei.return_value = IMEI
            m.get_imsi.side_effect = ModemError("empty")
            m.get_iccid.side_effect = ModemError("empty")
            m.get_sim_state.return_value = "NOT INSERTED"
            m.get_registration.return_value = {"stat": 0}
            w.poll_once()
            w._on_sim_online.assert_called_once()
            m.sms_list_pdu.assert_not_called()

    def test_traffic_counter_resets(self):
        q = qmi()
        q.store, q.imei = Mock(), IMEI
        q.store.traffic_start_session.return_value = 10
        q.read_iface_bytes = Mock(side_effect=[(0, 0), (100, 100), (125, 130), (3, 7)])
        for _ in range(4):
            q.sync_traffic(True)
        q.store.traffic_update_session.assert_called_with(10, 128, 137)

    def test_failover_route_and_dns_rollback(self):
        fo = failover.CellularFailoverManager(Mock(), Mock())
        ctrl = Mock()
        ctrl.get_status.return_value = {"connected": True, "iface": "wwan1", "ipv4": "192.0.2.3"}
        fo._select_backup_worker_and_ctrl = Mock(return_value=(worker(), ctrl))
        cfg = dict(failover.DEFAULT_FAILOVER_CFG, enabled=True)
        with patch("core.failover._run_cmd", return_value=(1, "", "denied")), \
                patch("builtins.open") as op:
            self.assertFalse(fo._enter_failover(cfg, "test"))
            op.assert_not_called()
        class File(io.StringIO):
            def close(self):
                pass
        resolver = File("nameserver 192.0.2.1\n")
        def file(path, mode, **kw):
            if path == failover.RESOLV_CONF:
                resolver.seek(0)
                return resolver
            return File()
        with patch("core.failover._run_cmd", return_value=(0, "", "")) as run, \
                patch("core.failover.os.remove"), patch("builtins.open", side_effect=file), \
                patch.object(fo, "_verify_egress", return_value=True), \
                patch("core.notify._resolve_ipv4_via_source", return_value=None):
            self.assertFalse(fo._enter_failover(cfg, "test"))
            self.assertEqual(resolver.getvalue(), "nameserver 192.0.2.1\n")
            self.assertEqual(run.call_args.args[0][3], "del")
            self.assertFalse(fo.active)
            self.assertIsNone(fo._owned_route)
