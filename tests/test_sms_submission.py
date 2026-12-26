"""Offline SMS submission checks. No serial ports, network or carrier calls."""

import json
import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from flask import Flask

from core.bot_commands import BotCommandRouter, TelegramPoller
from core.modem import Modem, ModemError, SmsSubmissionError
from storage import Store
from web.routes.api_sms import api_sms_send


class TestSmsSubmission(unittest.TestCase):
    def setUp(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        with patch("storage.sqlite3.connect", return_value=db):
            self.store = Store("memory.db")
        self.modem = Modem("fake")
        self.modem._cmd = Mock()
        self.modem._cmd_prompt = Mock()
        sleep = patch("core.modem.time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)
        self.worker = Mock(imei="123456789012345", alias="test")
        self.imsi = "460001234567890"
        self.worker.get_snapshot.return_value = {"imsi": self.imsi}
        self.worker.run_with_modem.side_effect = lambda fn, **kw: fn(self.modem)
        self.pool = Mock(workers={self.worker.imei: self.worker})
        self.pool.get_worker.return_value = self.worker
        self.app = Flask(__name__)
        self.app.config.update(SCC_POOL=self.pool, SCC_STORE=self.store)

    def send(self, text="test"):
        params = dict(to="+123456789", text=text, module=self.worker.imei, imsi=self.imsi)
        with self.app.test_request_context(json=params):
            return api_sms_send.__wrapped__().get_json()

    def receipt(self):
        row = self.store.db.execute("SELECT * FROM sms_submissions ORDER BY id DESC LIMIT 1").fetchone()
        return dict(row) if row else None

    def bot_send(self, text, reply):
        router = BotCommandRouter(self.pool, self.store, None)
        inline = lambda target, **kw: SimpleNamespace(start=target)
        with patch("core.bot_commands.threading.Thread", side_effect=inline):
            router._cmd_send(["1", "+123456789", text], reply)

    def test_zero_reference_and_optional_ack_pdu(self):
        self.modem._cmd_prompt.side_effect = [["+CMTI: 1", "+CMGS: 255,00FF"], ["+CMGS: 0"]]
        result = self.send("A" * 161)
        self.assertTrue(result["ok"])
        self.assertEqual(result["mr"], 0)
        self.assertEqual(result["refs"], [255, 0])
        self.assertEqual(result["status"], "submitted")
        receipt = self.receipt()
        self.assertEqual(receipt["submitted"], 2)
        self.assertEqual(receipt["sms_id"], result["id"])
        self.assertEqual(receipt["recipient_tail"], "6789")
        self.assertNotIn("body", receipt)
        self.assertEqual(self.worker.run_with_modem.call_args.kwargs["expected_imsi"], self.imsi)
        self.assertEqual(len(self.store.export_sms()), 1)

    def test_ok_without_valid_cmgs_never_counts_as_sent(self):
        for lines in ([], ["+CMGS: 0xyz"], ["+CMGS: 256"], ["+CMGS: 42", "+CMGS: 43"]):
            with self.subTest(lines=lines):
                self.modem._cmd_prompt.return_value = lines
                result = self.send()
                self.assertFalse(result["ok"])
                self.assertEqual(result["status"], "unconfirmed")
                self.assertIn("勿重复发送", result["error"])
                self.assertEqual(self.receipt()["submitted"], 0)
        self.assertEqual(self.store.query_sms(), [])

    def test_partial_stops_before_remaining_pdus_and_commits_prefix(self):
        def send_segment(*args):
            if self.modem._cmd_prompt.call_count == 1:
                self.assertEqual(self.receipt()["status"], "unconfirmed")
                return ["+CMGS: 0"]
            return []

        self.modem._cmd_prompt.side_effect = send_segment
        result = self.send("中" * 150)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["segments"], 3)
        self.assertIn("1/3", result["error"])
        self.assertIn("勿重复发送", result["error"])
        self.assertEqual(self.modem._cmd_prompt.call_count, 2)
        self.assertEqual(self.receipt()["refs"], "[0]")
        self.assertIsNone(self.receipt()["sms_id"])
        self.assertFalse(self.store.export_sms())

    def test_interruption_leaves_committed_prefix(self):
        self.modem._cmd_prompt.side_effect = [["+CMGS: 17"], KeyboardInterrupt()]
        with self.assertRaises(KeyboardInterrupt):
            self.send("A" * 161)
        self.assertFalse(self.store.db.in_transaction)
        self.assertEqual(self.receipt()["status"], "partial")
        self.assertEqual(self.receipt()["refs"], "[17]")
        self.assertFalse(self.store.query_sms())

    def test_explicit_rejection_and_missing_final_ok_are_different(self):
        m = Modem("fake")
        m._cmd, m.ser = Mock(), Mock()
        for response, status in (([b"+CMS ERROR: 500\r\n"], "failed"),
                                 ([b"+CMGS: 2\r\n", OSError("lost")], "unconfirmed")):
            m.ser.readline.side_effect = [b"> ", *response]
            with self.assertRaises(SmsSubmissionError) as error:
                m.sms_send("10086", "abc")
            self.assertEqual(error.exception.status, status)

    def test_silent_progress_loss_blocks_next_segment(self):
        self.modem._cmd_prompt.return_value = ["+CMGS: 9"]
        with patch.object(self.store, "update_sms_submission", side_effect=sqlite3.Error("full")):
            result = self.send("A" * 161)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["refs"], [9])
        self.assertIn("记录", result["error"])
        self.assertIn("勿重复发送", result["error"])
        self.modem._cmd_prompt.assert_called_once()
        self.assertFalse(self.store.export_sms())

    def test_preflight_failure_vs_post_submission_db_failure(self):
        with patch.object(self.store, "begin_sms_submission", side_effect=sqlite3.Error("full")):
            self.assertEqual(self.send()["status"], "failed")
        self.modem._cmd_prompt.assert_not_called()
        self.modem._cmd_prompt.return_value = ["+CMGS: 42"]
        with patch.object(self.store, "save_outgoing", side_effect=sqlite3.Error("full")):
            result = self.send()
        self.assertTrue(result["ok"])
        self.assertIsNone(result["id"])
        self.assertIn("勿重复发送", result["warning"])
        self.assertEqual(self.receipt()["status"], "submitted")
        self.assertIsNone(self.receipt()["sms_id"])
        self.modem._cmd_prompt.assert_called_once()

    def test_confirmed_modem_submission_survives_final_metadata_error(self):
        self.modem._cmd_prompt.return_value = ["+CMGS: 0"]
        with patch.object(self.store, "update_sms_submission", side_effect=sqlite3.Error("full")):
            result = self.send()
        self.assertTrue(result["ok"])
        self.assertIsNone(result["id"])
        self.assertEqual(result["refs"], [0])
        self.assertIn("勿重复发送", result["warning"])
        self.assertEqual(self.receipt()["status"], "unconfirmed")
        self.assertFalse(self.store.query_sms())
        self.modem._cmd_prompt.assert_called_once()

    def test_history_link_is_atomic_and_metadata_expires_separately(self):
        self.modem._cmd_prompt.return_value = ["+CMGS: 7"]
        first = self.send()
        with self.assertRaises(RuntimeError):
            self.store.save_outgoing("123", "duplicate", submission_id=first["submission_id"])
        self.assertEqual(len(self.store.query_sms()), 1)
        with self.store.db:
            self.store.db.execute("UPDATE sms_submissions SET created_at=datetime('now','-31 days')")
        self.send()
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM sms_submissions").fetchone()[0], 1)
        self.assertEqual(len(self.store.export_sms()), 2)

    def test_bot_partial_and_post_submission_db_failure(self):
        self.modem._cmd_prompt.side_effect = [["+CMGS: 1"], ModemError("timeout"), ["+CMGS: 3"]]
        reply = Mock()
        self.bot_send("A" * 161, reply)
        self.assertEqual(self.receipt()["status"], "partial")
        self.assertIn("1/2", reply.call_args.args[0])
        self.assertIn("勿重复发送", reply.call_args.args[0])
        with patch.object(self.store, "save_outgoing", side_effect=sqlite3.Error("full")):
            self.bot_send("hello", reply)
        self.assertEqual(self.receipt()["status"], "submitted")
        self.assertIn("已全部提交", reply.call_args.args[0])
        self.assertIn("勿重复发送", reply.call_args.args[0])
        self.assertEqual(self.worker.run_with_modem.call_args.kwargs["op_name"], "bot_sms_send")
        self.assertEqual(self.worker.run_with_modem.call_args.kwargs["expected_imsi"], self.imsi)

    def test_bot_reply_failure_does_not_report_send_failure(self):
        reply = Mock(side_effect=OSError("bot unavailable"))
        self.modem._cmd_prompt.return_value = ["+CMGS: 9"]
        self.bot_send("hello", reply)
        reply.assert_called_once()
        self.modem._cmd_prompt.assert_called_once()
        self.assertEqual(self.receipt()["status"], "submitted")
        self.assertEqual(len(self.store.query_sms()), 1)

    def poll(self, token, updates, channel="c"):
        bot = SimpleNamespace(bot_token=token, chat_id="8", send=Mock())
        router = BotCommandRouter(self.pool, self.store, None)
        poller = TelegramPoller(channel, bot, router)
        replies = iter([(200, json.dumps({"ok": True, "result": updates}))])

        def get(*args, **kwargs):
            response = next(replies, None)
            if response:
                return response
            poller.stop()
            return 200, "{}"

        inline = lambda target, **kw: SimpleNamespace(start=target)
        with patch("core.bot_commands.http_get_egress", side_effect=get), \
                patch("core.bot_commands.threading.Thread", side_effect=inline):
            poller.run()
        return bot

    def test_restart_deduplicates_telegram_send_across_channels_per_bot(self):
        update = dict(update_id=123, message=dict(chat={"id": 8}, text="/SEND@Bot 1 10086 hello"))
        self.modem._cmd_prompt.return_value = ["+CMGS: 0"]
        self.poll("101:secret", [update, update])
        self.modem._cmd_prompt.assert_called_once()
        self.assertFalse(self.store.db.in_transaction)
        self.assertEqual(TelegramPoller.get_seen_chats("101:secret")[0]["last_msg"], "/send")
        # Re-open a copy of the committed database in a fresh Store and poller.
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        self.store.db.backup(db)
        with patch("storage.sqlite3.connect", return_value=db):
            self.store = Store("restored.db")
        self.poll("101:rotated", [update], channel="other")
        self.modem._cmd_prompt.assert_called_once()
        self.poll("202:secret", [update])
        self.poll("101:rotated", [dict(update, update_id=124)])
        self.assertEqual(self.modem._cmd_prompt.call_count, 3)
        keys = list(db.execute("SELECT key FROM telegram_send_claims"))
        self.assertEqual(len(keys), 3)
        for row in keys:
            self.assertRegex(row[0], r"^[0-9a-f]{64}$")

    def test_invalid_or_unauthorized_telegram_update_and_storage_failure(self):
        msg = dict(chat={"id": 8}, text="/send 1 10086 hello")
        self.poll("101:secret", [dict(message=msg), dict(update_id=True, message=msg),
                                 dict(update_id=1, message=dict(msg, chat={"id": 9}))])
        self.assertFalse(self.store.db.execute("SELECT * FROM telegram_send_claims").fetchall())
        with patch.object(self.store, "claim_telegram_send", side_effect=sqlite3.Error("full")):
            bot = self.poll("101:secret", [dict(update_id=1, message=msg)])
        self.assertIn("停止处理", bot.send.call_args.args[1])
        self.modem._cmd_prompt.assert_not_called()

    def test_telegram_send_claim_committed_before_dispatch_and_expires(self):
        msg = dict(update_id=1, message=dict(chat={"id": 8}, text="/send 1 10086 hello"))
        with patch.object(BotCommandRouter, "dispatch", side_effect=KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                self.poll("101:secret", [msg])
        self.poll("101:secret", [msg])
        self.modem._cmd_prompt.assert_not_called()
        with self.store.db:
            self.store.db.execute("UPDATE telegram_send_claims SET created_at=datetime('now','-8 days')")
        self.assertTrue(self.store.claim_telegram_send("101", 2))
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM telegram_send_claims").fetchone()[0], 1)
