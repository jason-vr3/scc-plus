"""Notification safeguards with an in-memory journal and a simulated lpac."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from core.esim import EsimError, EsimManager


EID = "8904" + "0" * 28
AID = "A0000005591010FFFFFFFF8900000100"
ICC = "8900000000000000001"
OTHER = "8900000000000000002"


def notice(seq, op="install", iccid=ICC):
    return dict(seqNumber=seq, profileManagementOperation=op,
                notificationAddress="smdp.invalid", iccid=iccid)


def ok(data=None):
    return dict(ok=True, data=data)


class TestNotifications(unittest.TestCase):
    def setUp(self):
        self.em = EsimManager(None, "")
        self.addCleanup(self.em.journal.db.close)
        self.worker = SimpleNamespace(imei="0" * 15, port="stub", is_running=lambda: True, poll_once=Mock())
        self.chip = dict(eidValue=EID, EUICCInfo2=dict(extCardResource=dict(freeNonVolatileMemory=150000)))
        self.rows = [dict(iccid=ICC, profileState="enabled"), dict(iccid=OTHER, profileState="disabled")]
        self.queue = []
        self.listing = Mock(side_effect=lambda: ok(self.queue))
        self.write = Mock(return_value=ok())
        self.em._exec_lpac = self.lpac
        self.em._verify_worker_port_imei = Mock()
        self.em._run_serialized = lambda worker, fn, **kw: fn(worker.port)
        self.em._detect_aid = Mock(return_value=("test", AID, self.chip))
        sleep = patch("core.esim.time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def lpac(self, port, args, **kw):
        if args == ["chip", "info"]:
            return ok(self.chip)
        if args == ["profile", "list"]:
            return ok([dict(row) for row in self.rows])
        if args == ["notification", "list"]:
            return self.listing()
        return self.write(args)

    def sync(self, **kw):
        return self.em.sync_notifications(self.worker, expected_eid=EID, expected_aid=AID, **kw)

    def test_bad_baseline_blocks_before_download_or_disable_and_delete(self):
        for action in ("download", "delete"):
            with self.subTest(action=action):
                self.listing.side_effect = [EsimError("timeout"), ok(None), ok([notice(1), notice("1")])]
                with self.assertRaisesRegex(EsimError, "回执列表"):
                    if action == "download":
                        self.em.download_profile(self.worker, "smdp.invalid", "FAKE", expected_eid=EID)
                    else:
                        self.em.delete_profile(self.worker, ICC, EID, AID)
                self.assertEqual(self.listing.call_count, 3)
                self.listing.reset_mock()
                self.write.assert_not_called()

    def test_empty_after_retry_is_valid_and_only_one_download_is_submitted(self):
        self.listing.side_effect = [dict(ok=False), ok([]), ok([notice("7", iccid=None)])]

        def write(args):
            if args[:2] == ["profile", "download"]:
                return dict(ok=False, load_started=True, bpp_result=dict(seqNumber=7), error="interruption")
            return ok()

        self.write.side_effect = write
        result = self.em.download_profile(self.worker, "smdp.invalid", "FAKE", expected_eid=EID)
        self.assertEqual(result["status"], "verification_required")
        self.assertEqual(result["notification_status"], "sent")
        self.assertEqual([call.args[0][:2] for call in self.write.call_args_list], [
            ["profile", "download"], ["notification", "process"], ["notification", "remove"]])

    def test_invalid_or_ambiguous_queue_is_not_empty(self):
        for data in (None, [None], [{}], [notice(-1)], [notice(True)], [notice(2.3)],
                     [notice("1"), notice(1)], [notice(None)], [notice(1, "invalid")]):
            self.queue = data
            with self.subTest(queue=data):
                res = self.sync()
                self.assertFalse(res["ok"])
                self.assertEqual(res["status"], "list_failed")
                self.assertIsNone(res["remaining"])
                self.write.assert_not_called()

    def test_targeted_sync_cannot_fall_back_to_batch(self):
        self.queue = [notice(0), notice(2, "delete")]
        for target in (False, -1, 2**31, "2", 0.0):
            with self.assertRaises(EsimError):
                self.sync(target_seq=target)
        self.assertFalse(self.sync(target_seq=8)["ok"])
        self.write.assert_not_called()
        self.em._overview_cache[self.worker.imei] = {"pending_notifications": 2}
        result = self.sync(target_seq=0)
        self.assertNotIn(self.worker.imei, self.em._overview_cache)
        self.assertEqual(result["remaining"], 1)
        self.assertTrue(result["target_sent"])
        self.assertEqual([call.args[0] for call in self.write.call_args_list],
                         [["notification", "process", "0"], ["notification", "remove", "0"]])

    def test_unreachable_hosts_do_not_starve_later_receipts(self):
        self.queue = [notice(i) for i in range(1, 7)] + [notice(7, "delete")]
        self.write.side_effect = lambda args: ok() if args[-1] == "7" else dict(ok=False, timed_out=True)
        with self.assertLogs("scc-plus.esim", "WARNING"):
            self.assertEqual(self.sync()["remaining"], 7)
            self.assertEqual(self.sync(max_items=1)["remaining"], 6)
        self.assertEqual([call.args[0] for call in self.write.call_args_list],
                         [["notification", "process", str(i)] for i in range(1, 8)]
                         + [["notification", "remove", "7"]])

    def test_switch_sends_only_pinned_new_enable_and_disable(self):
        old = [notice(1, "delete"), notice(2), notice(3, "enable", OTHER)]
        new = [notice(4, "disable"), notice(5, "enable", OTHER), notice(6, "delete"),
               notice(7, "enable"), notice(8, "disable", OTHER)]
        # Another operation's receipt appears after the switch releases the lock.
        self.listing.side_effect = [ok(old), ok(old + new), ok(old + new + [notice(9, "enable", OTHER)])]

        def write(args):
            if args[:2] == ["profile", "enable"]:
                self.rows[0]["profileState"], self.rows[1]["profileState"] = "disabled", "enabled"
            return ok()

        self.write.side_effect = write
        with patch("core.esim.threading.Thread", side_effect=lambda target, **kw: SimpleNamespace(start=target)):
            self.em.switch_profile(self.worker, OTHER, soft_reset=False, expected_eid=EID, expected_aid=AID)
        self.assertEqual([call.args[0] for call in self.write.call_args_list],
                         [["profile", "enable", OTHER], ["notification", "process", "4"],
                          ["notification", "remove", "4"], ["notification", "process", "5"],
                          ["notification", "remove", "5"]])

    def test_switch_does_not_auto_send_if_baseline_unavailable(self):
        self.listing.side_effect = [dict(ok=False), ok([notice(4, "disable")])]

        def disable(args):
            self.rows[0]["profileState"] = "disabled"
            return ok()

        self.write.side_effect = disable
        with patch("core.esim.threading.Thread", side_effect=lambda target, **kw: SimpleNamespace(start=target)):
            result = self.em.switch_profile(self.worker, ICC, "disable", False, EID, AID)
        self.assertTrue(result["ok"])
        self.assertIn("回执", result["warning"])
        self.write.assert_called_once_with(["profile", "disable", ICC])
