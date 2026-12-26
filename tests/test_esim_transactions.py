"""Offline regression tests for v1.16.1. No SIM, carrier account or serial port."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.esim import EsimError, EsimManager
from core.esim_network import NetworkError
from core.esim_tasks import Journal, fingerprint
from core.modem import Modem, ModemError, parse_ccho_channel
from test_esim_audit_regressions import (
    AID_STD, EID_A, EID_B, IMEI_A, IMEI_B, FakeModem, FakePopenStream, IsolatedEsimTestCase,
)

ICC = "8900000000000000001"
OTHER = "8900000000000000002"
TASK = "esim-dl-" + "a" * 32


def ok(data):
    return dict(ok=True, data=data)


class TestCardWrites(IsolatedEsimTestCase):
    def setUp(self):
        super().setUp()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.cfg, store, pool, app, self.client = self._make_env(td.name)
        self.addCleanup(store.close)
        self.addCleanup(pool.stop)
        self.worker = pool.get_worker(IMEI_A)
        self.em = app.config["SCC_ESIM"]
        self.em._aid_cache[IMEI_A] = ("test", AID_STD)
        self.identity = dict(module=IMEI_A, eid=EID_A, aid=AID_STD)
        self.rows = [{"iccid": ICC, "profileState": "disabled"}]
        self.eid = EID_A
        self.free = 160000
        self.commands = []
        self.notifications = []
        self.cleanup = MagicMock(return_value=dict(deleted_sims=1))
        self.worker.store.delete_sim_by_iccid = self.cleanup
        self.worker.store.set_module_sim = MagicMock()
        self.write = MagicMock(return_value=ok(None))
        for mock in (patch("core.modem.Modem", return_value=FakeModem()),
                     patch.object(self.em, "_exec_lpac", side_effect=self.lpac),
                     patch("core.esim.time.sleep", return_value=None)):
            mock.start()
            self.addCleanup(mock.stop)

    def lpac(self, port, args, **kwargs):
        self.commands.append(tuple(args))
        if args == ["chip", "info"]:
            return ok(dict(eidValue=self.eid, EUICCInfo2=dict(extCardResource=dict(freeNonVolatileMemory=self.free))))
        if args == ["profile", "list"]:
            return ok(self.rows)
        if args == ["notification", "list"]:
            return ok(self.notifications)
        return self.write(args)

    def delete(self):
        return self.client.post("/api/esim/delete", json=dict(self.identity, iccid=ICC, task_id=TASK)).get_json()

    def download(self):
        return self.client.post("/api/esim/download", json=dict(
            self.identity, smdp="smdp.invalid", matching_id="TOKEN-TEST", task_id=TASK)).get_json()

    def test_network_failure_is_pre_order_and_can_be_checked_again(self):
        self.em.engine = "libeuicc"
        self.em.dns_fallback = False
        with patch.dict("os.environ", LPAC_HTTP_TRUST_STORE="test-ca"), \
                patch("core.esim_network.preflight", side_effect=NetworkError("DNS", "timeout")) as probe:
            result = self.download()
            self.assertFalse(result["ok"])
            self.assertIn("DNS", result["error"])
            self.write.assert_not_called()
            record = self.em.journal.get(TASK)
            self.assertEqual(record["status"], "failed")
            self.assertEqual(record["diagnostics"]["network_stage"], "DNS")
            self.assertNotIn("TOKEN-TEST", str(record))
            probe.assert_called_once_with("smdp.invalid", "test-ca", fallback=False)
            probe.side_effect = NetworkError("TLS", "certificate")
            with self.assertRaisesRegex(EsimError, "TLS"):
                self.em.download_profile(self.worker, "smdp.invalid", "TOKEN-TEST",
                                         expected_eid=EID_A, expected_aid=AID_STD)
            self.write.assert_not_called()
            self.assertEqual(probe.call_count, 2)

    def test_network_check_never_runs_for_wrong_eid_or_legacy_engine(self):
        with patch("core.esim_network.preflight", side_effect=AssertionError) as probe:
            self.em.engine = "libeuicc"
            self.eid = EID_B
            self.assertFalse(self.download()["ok"])
            self.write.assert_not_called()
            self.eid = EID_A
            self.em.engine = "lpac"
            self.write.return_value = {"ok": False, "error": "unknown"}
            self.em.download_profile(self.worker, "smdp.invalid", "TEST2",
                                     expected_eid=EID_A, expected_aid=AID_STD)
            self.write.assert_called_once()
            probe.assert_not_called()

    def test_targeted_switch_requires_current_identity_and_order(self):
        self.em.engine = "libeuicc"
        self.notifications = [dict(seqNumber=n, profileManagementOperation=op,
                                   notificationAddress="switch.example.org", iccid=ICC)
                              for n, op in ((52, "disable"), (55, "enable"))]
        url = "/api/esim/notifications/sync"
        expected = dict(host="switch.example.org", operation="disable", iccid=ICC)
        for seq, spec in [(52, None), (52, {}), (52, dict(expected, host="other.example.org")),
                          (52, dict(expected, iccid=OTHER)), (52, dict(expected, operation="enable")),
                          (55, dict(expected, operation="enable")), (88, expected)]:
            response = self.client.post(url, json=dict(self.identity, target_seq=seq,
                                                       expected_notification=spec))
            self.assertFalse(response.get_json()["ok"])
        self.assertFalse(self.client.post(url, json=dict(self.identity, expected_notification=expected))
                         .get_json()["ok"])
        self.em.engine = "lpac"
        self.assertFalse(self.client.post(url, json=dict(self.identity, target_seq=52,
                                                       expected_notification=expected)).get_json()["ok"])
        self.write.assert_not_called()

    def test_incomplete_target_fails_closed_on_all_writes(self):
        for endpoint in ("download", "delete", "switch", "nickname", "notifications/sync"):
            for key in self.identity:
                req = dict(self.identity, iccid=ICC)
                del req[key]
                resp = self.client.post("/api/esim/" + endpoint, json=req)
                self.assertEqual(resp.status_code, 400)
        self.assertFalse(self.commands)

    def test_maintenance_blocks_restarts_and_replacement(self):
        with self.em.journal.operation():
            for url in ("/api/system/restart", "/api/settings/network/restart"):
                self.assertEqual(self.client.post(url, json={}).status_code, 409)
            self.assertFalse(self.em.install_lpac_bytes("dummy.zip", b"")["ok"])
        self.assertTrue(self.em.journal.begin_maintenance())
        self.assertFalse(self.delete()["ok"])
        self.assertFalse(self.commands)

    def test_delete_refuses_prefix_only(self):
        self.rows[0]["iccid"] += "7"
        self.assertFalse(self.delete()["ok"])
        self.write.assert_not_called()
        self.cleanup.assert_not_called()

    def test_no_delete_on_unverified_disable(self):
        self.rows[0]["profileState"] = "enabled"
        self.assertEqual(self.delete()["status"], "verification_required")
        self.assertNotIn(("profile", "delete", ICC), self.commands)
        self.cleanup.assert_not_called()

    def test_delete_success_but_target_still_present(self):
        self.assertEqual(self.delete()["status"], "verification_required")
        self.cleanup.assert_not_called()
        self.delete()
        self.write.assert_called_once()

    def test_eid_changed_before_delete_readback(self):
        def swap(args):
            self.eid, self.rows = EID_B, []
            return ok(None)
        self.write.side_effect = swap
        self.assertEqual(self.delete()["status"], "verification_required")
        self.cleanup.assert_not_called()

    def test_delete_recovered_on_readback_and_receipt_fault(self):
        def remove(args):
            if args[:2] == ["profile", "delete"]:
                self.rows = []
                self.notifications = [dict(seqNumber=5, iccid=ICC, profileManagementOperation="delete")]
                raise EsimError("interrupted cleanup")
            raise EsimError("offline")
        self.write.side_effect = remove
        result = self.delete()
        self.assertEqual(result["status"], "deleted_confirmed")
        self.assertEqual(result["notification_status"], "send_failed")
        self.cleanup.assert_called_once_with(ICC, eid=EID_A, module_imei=IMEI_A)
        saved = self.client.get("/api/esim/download/task/" + TASK).get_json()["task"]
        self.assertEqual(saved["status"], "deleted_confirmed")

    def test_profile_list_malformed_or_unreadable(self):
        for rows in (None, [{}], self.rows * 2):
            self.rows = rows
            with self.assertRaises(EsimError):
                self.em.delete_profile(self.worker, ICC, EID_A, AID_STD)
        self.write.assert_not_called()

    def test_no_space_or_unknown_space_stops_before_order(self):
        for self.free in (None, 0, 512):
            with self.assertRaises(EsimError):
                self.em.download_profile(self.worker, "smdp.invalid", "same", expected_eid=EID_A)
        self.write.assert_not_called()

    def test_conflicting_install_identity_does_not_confirm(self):
        def install(args):
            self.rows = self.rows + [dict(iccid=OTHER)]
            return dict(ok=True, data=dict(iccid=OTHER), preview_iccid=ICC)
        self.write.side_effect = install
        self.assertEqual(self.download()["status"], "verification_required")

    def test_unrelated_new_profile_is_not_proof_of_installation(self):
        def install(args):
            self.rows = self.rows + [dict(iccid=OTHER)]
            return ok({})
        self.write.side_effect = install
        self.assertEqual(self.download()["status"], "verification_required")

    def test_timeout_survives_restart_dedup_across_modems(self):
        self.write.side_effect = EsimError("TOKEN-TEST lost response")
        self.assertEqual(self.download()["status"], "verification_required")
        restarted = EsimManager(self.cfg, self.em.project_root)
        task = restarted.get_download_task(TASK)
        self.assertNotIn("TOKEN-TEST", json.dumps(task))
        self.assertEqual(task["status"], "verification_required")
        with self.assertRaisesRegex(EsimError, TASK):
            restarted.download_profile(MagicMock(imei=IMEI_B), "SMDP.INVALID:443", "TOKEN-TEST", expected_eid=EID_B)
        url = "/api/esim/download/task/" + TASK + "/resolve"
        self.assertEqual(self.client.post(url, json=self.identity).status_code, 400)
        self.assertEqual(self.client.post(url, json=dict(self.identity, verified=True)).status_code, 200)
        self.assertEqual(restarted.get_download_task(TASK)["status"], "resolved")
        self.write.assert_called_once()

    def test_no_delivery_without_notification_baseline_or_with_wrong_seq(self):
        self.notifications = [dict(seqNumber=21, iccid=ICC, profileManagementOperation="install")]
        for baseline, seq in ((([], False), 21), (([], True), 22)):
            result = self.em._notify_result("port", AID_STD, baseline, "install", ICC, seq)
            self.assertFalse(result["target_sent"])
        self.write.assert_not_called()

    def test_delivered_receipt_restart_retries_remove_only(self):
        self.em.journal.local.eid = EID_A
        self.write.side_effect = [dict(ok=False, lpa_reported_ok=True), dict(ok=False), dict(ok=False)]
        result = self.em._send_and_remove_notification("p", AID_STD, 7)
        self.assertTrue(result["remove_pending"])
        restarted = EsimManager(self.cfg, self.em.project_root)
        restarted.journal.local.eid = EID_A
        with patch.object(restarted, "_exec_lpac", return_value=ok(None)) as execute:
            self.assertTrue(restarted._send_and_remove_notification("p", AID_STD, 7)["removed"])
            execute.assert_called_once_with("p", ["notification", "remove", "7"], aid_hex=AID_STD, timeout=20)


class TestTransport(unittest.TestCase):
    def test_crash_holds_unfinished_task(self):
        with tempfile.TemporaryDirectory() as td:
            j = Journal(td)
            j.start(TASK, "download", "key", fingerprint(EID_A, AID_STD), IMEI_A)
            j2 = Journal(td)
            self.assertEqual(j2.get(TASK)["status"], "verification_required")
            with self.assertRaises(EsimError):
                j2.start("", "download", "key", "other", IMEI_B)

    def test_hex_channel_16_and_get_stage(self):
        mgr = EsimManager(None, "")
        modem = FakeModem()
        modem.open_logical_channel = lambda aid: 16
        events = [dict(type="apdu", payload=dict(func="logic_channel_open", param=AID_STD)),
                  dict(type="apdu", payload=dict(func="logic_channel_close", param="10")),
                  dict(type="progress", payload=dict(message="es9p_get_bound_profile_package")),
                  dict(type="lpa", payload=dict(code=-1, message="offline"))]
        with patch.object(mgr, "find_lpac", return_value="stub"), patch("core.modem.Modem", return_value=modem), \
                patch("subprocess.Popen", return_value=FakePopenStream([json.dumps(ev)+"\n" for ev in events])):
            result = mgr._exec_lpac("p", ["chip", "info"], aid_hex=AID_STD)
        self.assertEqual(modem.closed_channels, [16])
        self.assertTrue(result["bpp_requested"])
        self.assertFalse(result["bpp_fetched"])

    def test_malformed_apdu_and_split_sms(self):
        self.assertIsNone(parse_ccho_channel(["+CCHO: 99"]))
        self.assertIsNone(parse_ccho_channel(["+CCHO: 4junk"]))
        modem = Modem("fake")
        with patch.object(modem, "_cmd", return_value=['+CGLA: 4,"9000junk"']):
            with self.assertRaises(ModemError):
                modem.transmit_apdu(1, "00")
        lines = ["+CMGL: 1,0,,4", "0001", "+CMGL: 2,0,,4", "0001", "020304"]
        with patch.object(modem, "_cmd", return_value=lines), patch("core.modem.decode_pdu", return_value={}):
            self.assertEqual([m["index"] for m in modem.sms_list_pdu()], [2])

    def test_empty_handshake_cannot_pass(self):
        mgr = EsimManager(None, "")
        def reply(payload):
            return subprocess.CompletedProcess([], 0, json.dumps(payload), "")
        with patch("core.esim.os.name", "posix"), patch("os.path.isfile", return_value=True), \
                patch.object(mgr, "_build_lpac_env", return_value=({}, ".")), \
                patch("subprocess.run", side_effect=[
                    reply(dict(type="lpa", payload=dict(code=0, data="2.3.0.r469"))),
                    reply(dict(type="driver", payload=dict(LPAC_APDU=["stdio"], LPAC_HTTP=["curl"]))),
                    subprocess.CompletedProcess([], 1, "", "")]):
            self.assertFalse(mgr._verify_lpac_binary("fake")["runnable"])
