"""Offline USB turnover simulations without serial, sysfs or network access."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, mock_open, patch

from core.data_qmi import QmiDataController
from core.modem import ModemError
from core.pool import ModemPool
from core.worker import ModuleWorker


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.pool = ModemPool.__new__(ModemPool)
        self.pool._lock = threading.RLock()
        self.pool.workers = {}
        self.pool.qmi_controllers = {}
        self.pool.project_root = "."
        self.pool.store = Mock()
        self.pool.cfg_mgr = Mock()
        self.pool.cfg_mgr.get.return_value = ""
        self.devices = {}

        def usb(dev, iface, path=""):
            identity = self.devices.get((dev, iface))
            return identity if identity and (not path or identity[0] == path) else None

        for method, value in (("usb_identity", staticmethod(usb)),
                              ("serial_matches_usb", staticmethod(lambda *a: True)),
                              ("_load_handle", lambda _self: (None, None))):
            p = patch.object(QmiDataController, method, value)
            p.start()
            self.addCleanup(p.stop)

    def module(self, index=0):
        row = dict(imei=str(100000000000000 + index), usb_path=f"1-{index + 1}",
                   port=f"/dev/ttyUSB{4 * index + 3}", qmi_dev=f"/dev/cdc-wdm{index}",
                   wwan_iface=f"wwan{index}")
        w = ModuleWorker(row, self.pool.store, Mock(), Mock(), self.pool.cfg_mgr)
        self.pool.workers[w.imei] = w
        self.enumerate_usb(w, 1)
        return w

    def enumerate_usb(self, w, generation):
        self.devices[w.qmi_dev, w.wwan_iface] = (w.usb_path, generation, 123, 456)

    @staticmethod
    def verify(w, imei=None):
        serial = Mock()
        serial.get_imei.return_value = imei or w.imei
        with w._io_lock:
            w._verify_modem(serial)

    def test_same_names_reused_before_next_poll(self):
        w = self.module()
        w._imei_verified = True  # a serial-only check cannot grant QMI access
        self.assertIsNone(self.pool.get_qmi_ctrl(w))
        self.verify(w)
        old = self.pool.get_qmi_ctrl(w)
        self.assertTrue(old._current())
        self.enumerate_usb(w, 2)
        self.assertFalse(old._current())
        self.assertIsNone(self.pool.get_qmi_ctrl(w))
        self.assertTrue(old._invalidated.is_set())
        with self.assertRaises(ModemError):
            self.verify(w, "222222222222222")
        self.assertIsNone(self.pool.get_qmi_ctrl(w))
        # A fresh IMEI check after the original module reconnects re-enables QMI.
        self.enumerate_usb(w, 3)
        self.verify(w)
        new = self.pool.get_qmi_ctrl(w)
        self.assertTrue(new._current())
        self.assertIsNot(old, new)
        self.assertFalse(old._current())

    def test_disappears_or_changes_during_verification(self):
        w = self.module()
        self.verify(w)
        ctrl = self.pool.get_qmi_ctrl(w)
        def unplug_during_at():
            self.enumerate_usb(w, 2)
            return w.imei

        m = Mock()
        m.get_imei.side_effect = unplug_during_at
        w._verify_modem(m)
        self.assertIsNone(self.pool.get_qmi_ctrl(w))
        self.assertFalse(ctrl._current())
        with patch.object(QmiDataController, "serial_matches_usb", return_value=False):
            self.verify(w)
        self.assertIsNone(self.pool.get_qmi_ctrl(w))
        self.verify(w)
        self.assertTrue(self.pool.get_qmi_ctrl(w)._current())
        self.devices.clear()
        self.assertIsNone(self.pool.get_qmi_ctrl(w))

    def test_operator_rename_preserves_binding_but_endpoint_changes_revoke_it(self):
        w = self.module()
        self.verify(w)
        old = self.pool.get_qmi_ctrl(w)
        w.update_binding(alias="test", port=w.port, qmi_dev=w.qmi_dev, wwan_iface=w.wwan_iface)
        self.verify(w)
        self.assertIs(self.pool.get_qmi_ctrl(w), old)
        w.update_binding(qmi_dev="/dev/cdc-wdm1", wwan_iface="wwan1")
        self.enumerate_usb(w, 1)
        self.assertFalse(old._current())
        self.assertIsNone(self.pool.get_qmi_ctrl(w))
        self.verify(w)
        self.assertTrue(self.pool.get_qmi_ctrl(w)._current())

    @patch("core.data_qmi._which_sys", side_effect=lambda name: name)
    @patch("core.data_qmi._run")
    def test_background_work_cannot_continue_on_replaced_device(self, run, which):
        w = self.module()
        self.verify(w)
        ctrl = self.pool.get_qmi_ctrl(w)
        ctrl._policy_ip = "192.0.2.1"
        def unplug_during_command(*args, **kwargs):
            self.enumerate_usb(w, 2)
            return 0, "old response", ""

        run.side_effect = unplug_during_command
        self.assertNotEqual(ctrl._qmi_run(["--wds-get-current-settings"])[0], 0)
        self.assertFalse(ctrl.start_async()[0])
        self.assertFalse(ctrl.stop_async()[0])
        self.assertFalse(ctrl.ping_test("192.0.2.1")["ok"])
        self.assertFalse(ctrl.get_status()["connected"])
        ctrl._clear_policy_route()
        self.assertEqual(run.call_count, 1)
        self.pool.store.traffic_start_session.assert_not_called()

    @patch("core.data_qmi._which_sys", side_effect=lambda name: name)
    @patch("core.data_qmi._run")
    def test_start_bearer_preserves_handle_on_transient_at_error_only(self, run, which):
        w = self.module()
        self.verify(w)
        ctrl = self.pool.get_qmi_ctrl(w)
        ctrl._save_handle = Mock()
        ctrl._step_dhcp = Mock()

        def lose_verification(*args, **kwargs):
            w._imei_verified = False
            return 0, "Packet data handle: '456'\nCID: '8'", ""

        run.side_effect = lose_verification
        self.assertFalse(ctrl._dial_once(4, None))
        ctrl._save_handle.assert_called_once_with("456", "8")
        ctrl._step_dhcp.assert_not_called()
        self.assertIsNone(self.pool.get_qmi_ctrl(w))
        self.verify(w)
        self.assertIs(self.pool.get_qmi_ctrl(w), ctrl)
        self.assertEqual((ctrl._handle, ctrl._cid), ("456", "8"))
        ctrl._clear_handle = Mock()
        ctrl._stop_bearer()
        ctrl._clear_handle.assert_called_once()
        self.assertIn("--wds-stop-network=456", run.call_args.args[0])
        self.assertIn("--client-cid=8", run.call_args.args[0])

        self.verify(w)
        run.side_effect = lambda *a, **kw: (self.enumerate_usb(w, 2), lose_verification())[1]
        self.assertFalse(ctrl._dial_once(4, None))
        self.assertEqual(ctrl._save_handle.call_count, 1)

    @patch("core.data_qmi._which_sys", return_value="ip")
    @patch("core.data_qmi._run")
    def test_no_rule_or_dhcp_file_reuse_across_enumerations(self, run, which):
        w = self.module()
        self.verify(w)
        old = self.pool.get_qmi_ctrl(w)
        self.enumerate_usb(w, 2)
        self.verify(w)
        new = self.pool.get_qmi_ctrl(w)
        self.assertNotEqual(old._policy_table_id(), new._policy_table_id())
        self.assertNotEqual(old._pidfile, new._pidfile)
        self.assertNotEqual(old._dnsfile, new._dnsfile)
        run.side_effect = [(0, "", ""), (0, "123: from 192.0.2.123 lookup 123", "")]
        self.assertFalse(new._setup_policy_route("192.0.2.1"))
        self.assertEqual(run.call_count, 2)
        self.assertIn("show", run.call_args.args[0])

    @patch("core.data_qmi._which_sys", side_effect=lambda name: name)
    @patch("core.data_qmi._run", return_value=(0, "", ""))
    def test_dhcp_hook_receives_index_and_generation(self, run, which):
        w = self.module()
        self.verify(w)
        ctrl = self.pool.get_qmi_ctrl(w)
        ctrl.get_ipv4 = Mock(return_value="192.0.2.3")
        ctrl._traffic_begin = Mock()
        with patch("core.data_qmi.os.path.isfile", return_value=True), \
                patch("core.data_qmi.os.access", return_value=True), \
                patch("core.data_qmi.socket.if_nametoindex", return_value=42), \
                patch("builtins.open", mock_open()), patch("core.data_qmi.subprocess.Popen") as popen:
            popen.return_value.poll.return_value = None
            self.assertTrue(ctrl._step_dhcp())
            env = popen.call_args.kwargs["env"]
            self.assertEqual((env["SCC_DHCP_IFINDEX"], env["SCC_DHCP_INTERFACE"]), ("42", w.wwan_iface))
            self.assertEqual(ctrl._dnsfile, "/run/udhcpc-" + env["SCC_DHCP_BINDING"] + ".dns")

    def test_concurrent_turnover_16_modules(self):
        workers = [self.module(i) for i in range(16)]
        barrier = threading.Barrier(16, timeout=10)

        def turn(w):
            self.verify(w)
            before = self.pool.get_qmi_ctrl(w)
            self.assertEqual(before.imei, w.imei)
            barrier.wait()
            self.enumerate_usb(w, 2)
            self.assertIsNone(self.pool.get_qmi_ctrl(w))
            self.assertFalse(before._current())
            barrier.wait()
            self.verify(w)
            after = self.pool.get_qmi_ctrl(w)
            self.assertEqual((after.imei, after.iface, after.identity[0]), (w.imei, w.wwan_iface, w.usb_path))
            self.assertTrue(after._current())
            return after

        with ThreadPoolExecutor(max_workers=16) as executor:
            current = list(executor.map(turn, workers))
        self.assertEqual(len(set(current)), 16)
        self.assertEqual(set(self.pool.qmi_controllers.values()), set(current))


class SerialTopologyTests(unittest.TestCase):
    def test_legacy_and_new_policy_table_on_restart(self):
        for marker, legacy in (("", True), (",v2", False)):
            with patch("builtins.open", mock_open(read_data="123,7,192.0.2.1" + marker)):
                ctrl = QmiDataController("/dev/cdc-wdm1", "wwan1", ".", ".", identity=("1-1", 1, 2, 3))
            self.assertEqual((ctrl._handle, ctrl._cid, ctrl._policy_ip), ("123", "7", "192.0.2.1"))
            self.assertEqual(ctrl._policy_table_id() < 20000000, legacy)

    @unittest.skipUnless(shutil.which("sh"), "requires a POSIX shell")
    def test_stale_dhcp_callback_cannot_configure_recycled_interface(self):
        # Redirect both filesystem paths and replace ip with a shell stub. No real network calls.
        script = (Path(__file__).resolve().parents[1] / "scripts/udhcpc-noroute.sh").read_text(encoding="utf-8")
        script = script.replace("/sys/class/net/$interface/ifindex", "./ifindex").replace("/run/", "./")
        script = ('ip() { echo "$@"; }\n'
                  'interface=wwan0 ip=192.0.2.1 mask=24 mtu="" dns=192.0.2.2\n' + script)
        env = dict(os.environ, SCC_DHCP_BINDING="1" * 24, SCC_DHCP_INTERFACE="wwan0", SCC_DHCP_IFINDEX="42")
        with tempfile.TemporaryDirectory() as td:
            index = Path(td) / "ifindex"
            for generation, expected in (("42", 0), ("43", 1)):
                index.write_bytes((generation + "\n").encode("ascii"))
                for event in ("bound", "renew", "deconfig", "nak"):
                    result = subprocess.run(["sh", "-c", script, "hook", event], cwd=td, env=env,
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual("addr flush dev wwan0" in result.stdout, expected == 0)

    def test_usb_serial_and_acm_parents_and_recycled_node(self):
        ser = Mock()
        ser.fileno.return_value = 30
        base = "/devices/usb1/1-1"
        for tty, suffix in (("ttyUSB7", "/ttyUSB7"), ("ttyACM0", "")):
            port = f"/dev/{tty}"

            def realpath(name):
                return port if name == port else base + "/1-1:1.3" + suffix

            def samefile(a, b):
                return (a, b) in ((port, 30), (base, "/sys/bus/usb/devices/1-1"))

            with patch("core.data_qmi.os.path.realpath", side_effect=realpath), \
                    patch("core.data_qmi.os.path.samefile", side_effect=samefile):
                self.assertTrue(QmiDataController.serial_matches_usb(ser, port, "1-1"))
                self.assertFalse(QmiDataController.serial_matches_usb(ser, port, "1-2"))
                self.assertFalse(QmiDataController.serial_matches_usb(Mock(), port, "1-1"))
