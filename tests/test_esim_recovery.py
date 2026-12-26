"""SCC order safety, using fake card state and lpac's actual stdio event shapes."""
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

from core.esim import EsimError, EsimManager
from core.esim_tasks import Journal, fingerprint
from test_esim_audit_regressions import (AID_STD, EID_A, EID_B, IMEI_A, FakeModem,
                                         FakePopenStream, IsolatedEsimTestCase)

ICC = "8900000000000000011"
OTHER = "8900000000000000012"
HOST = "smdp.invalid"
TOKEN = "MOCK-SECRET-ONLY"
TASK = "esim-dl-" + "8" * 32


def event(kind, message, data=None, code=0):
    return json.dumps(dict(type=kind, payload=dict(message=message, code=code, data=data))) + "\n"


class TestRecovery(IsolatedEsimTestCase):
    def setUp(self):
        super().setUp()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.cfg, store, pool, app, self.client = self._make_env(td.name)
        self.addCleanup(store.close)
        self.addCleanup(pool.stop)
        self.em = app.config["SCC_ESIM"]
        self.worker = pool.get_worker(IMEI_A)
        self.identity = dict(module=IMEI_A, eid=EID_A, aid=AID_STD)
        self.em._aid_cache[IMEI_A] = ("test", AID_STD)
        self.events = []
        self.rows, self.queue, self.commands = [], [], []
        self.effect = None
        self.reject_delivery = False
        for hook in (patch.object(self.em, "find_lpac", return_value="stub"),
                     patch.object(self.em, "_self_check", return_value=dict(runnable=True, version="2.3.0.mock")),
                     patch.object(self.em, "_get_esim_trust_store", return_value=""),
                     patch("core.modem.Modem", return_value=FakeModem()),
                     patch("core.esim.time.sleep"), patch("subprocess.Popen", side_effect=self.popen)):
            hook.start()
            self.addCleanup(hook.stop)

    def popen(self, cmd, **kwargs):
        args = cmd[1:]
        op = tuple(args[:2])
        self.commands.append(op)
        if op == ("chip", "info"):
            data = dict(eidValue=EID_A, EUICCInfo2=dict(extCardResource=dict(freeNonVolatileMemory=145538)))
        elif op == ("profile", "list"):
            data = self.rows
        elif op == ("notification", "list"):
            data = self.queue
        elif op == ("profile", "download"):
            if self.effect:
                self.effect()
            return FakePopenStream(self.events, returncode=1 if not self.effect else 0)
        elif op == ("profile", "delete"):
            self.rows = [row for row in self.rows if row["iccid"] != args[2]]
            self.queue.append(dict(seqNumber=21, iccid=args[2], profileManagementOperation="delete"))
            data = None
        elif op == ("notification", "process"):
            if self.reject_delivery:
                return FakePopenStream([event("lpa", "es9p_handle_notification", "offline", -1)], returncode=1)
            data = None
        elif op == ("notification", "remove"):
            self.queue = [n for n in self.queue if n["seqNumber"] != int(args[2])]
            data = None
        else:
            raise AssertionError(op)
        return FakePopenStream([event("lpa", "success", data)])

    def download(self, task_id=TASK, host=HOST):
        return self.client.post("/api/esim/download", json=dict(
            self.identity, task_id=task_id, smdp=host, matching_id=TOKEN)).get_json()

    def delete(self, iccid=ICC):
        return self.client.post("/api/esim/delete", json=dict(self.identity, iccid=iccid)).get_json()

    def install(self):
        self.rows.append(dict(iccid=ICC, profileState="disabled"))
        self.queue.append(dict(seqNumber=0, iccid=ICC, profileManagementOperation="install"))

    def successful(self):
        self.effect = self.install
        self.events = [event("lpa", "success", dict(iccid=ICC, seqNumber=0))]
        result = self.download()
        self.assertEqual(result["status"], "installed_confirmed")
        self.assertEqual(result["notification_status"], "sent")

    def test_unknown_bpp_cancel_checkpoints_and_redaction(self):
        stages = ["es9p_authenticate_client", "es9p_get_bound_profile_package",
                  "es10b_load_bound_profile_package", "es10b_load_bound_profile_package:result",
                  "es10b_cancel_session", "es9p_cancel_session"]
        self.events = [event("progress", name) for name in stages]
        self.events[3] = event("progress", stages[3], dict(
            seqNumber=0, bppCommandId="unknown", errorReason="unknown", iccid=None))
        self.queue = []
        self.events.insert(1, event("progress", TOKEN))
        self.events.append(event("lpa", stages[2], "unknown,unknown " + ICC + " " + TOKEN, -1))
        result = self.download()
        self.assertEqual(result["status"], "verification_required")
        reboot = EsimManager(self.cfg, self.em.project_root)
        receipt = reboot.get_download_task(TASK)
        for value in [ICC, EID_A, TOKEN]:
            self.assertNotIn(value, json.dumps(receipt))
        trace = receipt["diagnostics"]
        self.assertEqual(trace["stages"], stages)
        self.assertEqual(trace["cancel"], "attempted_unconfirmed")
        self.assertEqual(trace["errorReason"], "unknown")
        self.assertIsNone(trace["reported_seq"])
        self.assertTrue(trace["load_started"])
        self.assertEqual(trace["added_count"], 0)
        self.assertEqual(trace["lpac"], "2.3.0.mock")
        with self.assertRaisesRegex(EsimError, TASK):
            reboot.download_profile(self.worker, HOST + ":0443", TOKEN, expected_eid=EID_B, expected_aid=AID_STD)
        self.assertEqual(self.commands.count(("profile", "download")), 1)

    def test_transport_loss_during_auth_is_not_a_rejection(self):
        self.events = [event("lpa", "es9p_authenticate_client", "Connection reset by peer", -1)]
        self.assertEqual(self.download()["status"], "verification_required")
        self.assertIn(TASK, self.download("", "SMDP.INVALID:00443")["error"])
        self.assertEqual(self.commands.count(("profile", "download")), 1)

    def test_explicit_refusal_is_reported_without_retry(self):
        self.events = [event("lpa", "es9p_authenticate_client",
                             "MatchingID (AC_Token or EventID) is refused.", -1)]
        result = self.download()
        self.assertEqual((result["status"], result["code"]), ("failed", "matching_id_refused"))
        self.assertEqual(self.commands.count(("profile", "download")), 1)

    def test_reinstall_same_card_only_after_confirmed_delete_and_delivery(self):
        self.successful()
        self.assertIn(TASK, self.download("")["error"])
        deleted = self.delete()
        self.assertEqual(deleted["status"], "deleted_confirmed")
        self.assertEqual(deleted["notification_status"], "sent")
        with self.assertRaisesRegex(EsimError, TASK):
            self.em.download_profile(self.worker, HOST, TOKEN, expected_eid=EID_B, expected_aid=AID_STD)
        self.assertEqual(self.download("")["status"], "installed_confirmed")
        self.assertIn("重复提交", self.download("")["error"])
        self.assertEqual(self.commands.count(("profile", "download")), 2)
        self.assertEqual(self.em.journal.get(TASK)["status"], "installed_confirmed")

    def test_unrelated_deletion_does_not_release_order(self):
        self.rows.append(dict(iccid=OTHER, profileState="disabled"))
        self.successful()
        self.assertEqual(self.delete(OTHER)["status"], "deleted_confirmed")
        self.assertIn(TASK, self.download("")["error"])

    def test_reinstall_with_a_reader_does_not_authorize_another_download(self):
        self.successful()
        self.assertEqual(self.delete()["notification_status"], "sent")
        self.install()  # external installation, no second local order
        self.assertIn("原卡内", self.download("")["error"])
        self.assertEqual(self.commands.count(("profile", "download")), 1)

    def test_unsent_deletion_does_not_release_order(self):
        self.successful()
        self.reject_delivery = True
        deletion = self.delete()
        self.assertEqual(deletion["notification_status"], "send_failed")
        self.assertNotIn("_ack", json.dumps(deletion))
        self.assertIn(TASK, self.download("")["error"])
        self.assertEqual(len(self.queue), 1)
        self.reject_delivery = False
        self.queue.insert(0, dict(seqNumber=18, iccid=ICC, profileManagementOperation="delete"))
        for seq in (18, 21):
            r = self.client.post("/api/esim/notifications/sync", json=dict(self.identity, target_seq=seq))
            self.assertTrue(r.get_json()["target_sent"])
            if seq == 18:
                self.assertIn(TASK, self.download("")["error"])
        self.assertEqual(self.em.journal.get(deletion["task_id"])["notification_status"], "sent")
        self.assertEqual(self.download("")["status"], "installed_confirmed")

    def test_final_journal_error_does_not_report_a_failed_write(self):
        self.effect = self.install
        self.events = [event("lpa", "success", dict(iccid=ICC, seqNumber=0))]
        with patch.object(self.em.journal, "finish", side_effect=OSError("disk full")):
            with self.assertLogs("scc-plus.esim", "ERROR"):
                result = self.download()
        self.assertEqual(len(self.rows), 1)
        self.assertEqual((result["status"], result["task_id"]), ("verification_required", TASK))
        self.assertIn(TASK, self.download("")["error"])

    def test_failed_route_does_not_persist_cellular_egress(self):
        with patch("web.routes.api_device._get_qmi_ctl") as ctl, patch.object(self.cfg, "update") as update:
            ctl.return_value.get_ipv4.return_value = "192.0.2.3"
            ctl.return_value._setup_policy_route.return_value = False
            result = self.client.post("/api/data/egress", json={
                "notify_via_cellular": True, "notify_module": IMEI_A}).get_json()
        self.assertFalse(result["ok"])
        update.assert_not_called()

    def test_target_sync_api_never_converts_invalid_seq_to_a_batch(self):
        self.queue = [dict(seqNumber=n, iccid=ICC, profileManagementOperation="delete") for n in (0, 1)]
        url = "/api/esim/notifications/sync"
        for seq in (None, False, "0", 0.5, -1, 2**31):
            res = self.client.post(url, json=dict(self.identity, target_seq=seq))
            self.assertEqual(res.status_code, 400)
        self.assertFalse(self.commands)
        result = self.client.post(url, json=dict(self.identity, target_seq=0)).get_json()
        self.assertTrue(result["target_sent"])
        self.assertEqual([row["seqNumber"] for row in self.queue], [1])

    def test_viewer_cannot_read_diagnostic_task_or_post(self):
        self.successful()
        with self.client.session_transaction() as session:
            session["role"] = "viewer"
        self.assertEqual(self.client.get("/api/esim/download/task/" + TASK).status_code, 403)
        response = self.client.post("/api/esim/notifications/sync", json=self.identity)
        self.assertEqual(response.status_code, 403)

    def test_read_only_overview_masks_notification_iccid(self):
        self.queue = [dict(seqNumber=41, iccid=ICC, profileManagementOperation="delete")]
        with patch.object(self.em, "availability", return_value={"available": True}):
            overview = self.em.get_overview(self.worker)
        self.assertEqual(overview["notification_items"], [
            dict(seq=41, operation="delete", iccid_tail="***" + ICC[-4:])])
        self.assertNotIn(("notification", "process"), self.commands)

    def test_trace_storage_fault_after_start_must_not_abort_install(self):
        self.effect = self.install
        self.events = [event("progress", "es10b_load_bound_profile_package"),
                       event("lpa", "success", dict(iccid=ICC, seqNumber=0))]
        with patch.object(self.em.journal, "checkpoint", side_effect=[None, OSError("disk")]):
            with self.assertLogs("scc-plus.esim", "WARNING"):
                self.assertEqual(self.download()["status"], "installed_confirmed")
        self.assertEqual(self.commands.count(("profile", "download")), 1)


class TestOrderJournal(unittest.TestCase):
    def test_interrupted_checkpoint_is_preserved_and_cannot_be_replayed(self):
        with tempfile.TemporaryDirectory() as td:
            journal = Journal(td)
            journal.start(TASK, "download", "key", fingerprint(EID_A, AID_STD), IMEI_A)
            trace = dict(phase="download", stages=["es9p_get_bound_profile_package"])
            journal.checkpoint(TASK, trace)
            reboot = Journal(td)
            self.assertEqual(reboot.get(TASK)["diagnostics"], trace)
            self.assertEqual(reboot.get(TASK)["status"], "verification_required")
            with self.assertRaises(EsimError):
                reboot.start("", "download", "key", fingerprint(EID_B, AID_STD), IMEI_A)

    def test_concurrent_same_order_can_start_only_once(self):
        journal = Journal(None)
        self.addCleanup(journal.db.close)
        barrier = Barrier(16, timeout=10)
        def attempt(i):
            barrier.wait()
            try:
                return journal.start("", "download", "key", str(i), str(i))
            except EsimError:
                return None

        with ThreadPoolExecutor(max_workers=16) as executor:
            started = [tid for tid in executor.map(attempt, range(16)) if tid]
        self.assertEqual(len(started), 1)
