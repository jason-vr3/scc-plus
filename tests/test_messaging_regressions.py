"""Offline regressions for message identity, queue permissions and older databases."""

import sqlite3
import threading
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock, patch

from flask import Flask

from config import ConfigManager
from core.bot_commands import BotCommandRouter, TelegramPoller
from core.notify import Notifier
from core.qq_receiver import QQReceiver
from core.sms_pdu import decode_pdu
from storage import Store
from web.routes.api_settings import api_notify_channels_upsert
from web.routes.api_sms import api_sms_send


class TestMessaging(unittest.TestCase):
    def database(self, schema=""):
        db = sqlite3.connect(":memory:")
        db.executescript(schema)
        self.addCleanup(db.close)
        with patch("storage.sqlite3.connect", return_value=db):
            return Store("memory.db")

    def test_legacy_nonempty_and_second_migration(self):
        st = self.database("""
            CREATE TABLE modules (imei TEXT PRIMARY KEY,alias TEXT,port TEXT,profile TEXT,enabled INTEGER);
            INSERT INTO modules VALUES('m','first','p','EC20',1);
            CREATE TABLE forward_queue (id INTEGER PRIMARY KEY,sms_id INTEGER,channel TEXT,
                                        status TEXT,attempts INTEGER,next_retry TIMESTAMP);
            INSERT INTO forward_queue VALUES(1,1,'qq','pending',0,'2020-01-01');
            CREATE TABLE concat_buf(id INTEGER PRIMARY KEY,module_id TEXT,imsi TEXT,sender TEXT,
                ref INTEGER,total INTEGER,seq INTEGER,body TEXT,sms_time TEXT,first_seen REAL,
                UNIQUE(module_id,sender,ref,seq));
            INSERT INTO concat_buf VALUES(1,'m','A','s',1,2,1,'one','',0);
        """)
        with st.db:
            st._migrate()
        self.assertTrue(st.get_module("m")["last_seen"])
        self.assertTrue(st.list_forward_queue()[0]["updated_at"])
        self.assertEqual(st.list_forward_queue()[0]["status"], "failed")
        self.assertEqual(st.concat_pop_ready("m")[0]["imsi"], "A")
        st.upsert_module("m", qmi_dev="q", wwan_iface="w")
        st.upsert_module("m", alias="renamed")
        self.assertEqual(st.get_module("m")["qmi_dev"], "q")
        st.upsert_module("m", qmi_dev="", wwan_iface="")
        self.assertFalse(st.get_module("m")["qmi_dev"])

    def test_delete_only_unambiguous_card(self):
        st = self.database()
        short = "8900000000000001481"
        for sim, suffix in [("A", "1"), ("B", "2")]:
            st.ensure_sim_number(sim, short + suffix, "eid", is_esim=True, module_imei="m")
        self.assertFalse(st.delete_sim_by_iccid(short, "eid", "m")["deleted_sims"])
        self.assertFalse(st.delete_sim_by_iccid(short + "1", "other")["deleted_sims"])
        st.ensure_sim_number("A", short + "2")
        self.assertEqual(st.delete_sim_by_iccid(short + "1", "eid")["imsis"], ["A"])
        self.assertFalse(st.delete_sim_by_iccid(short, "eid", "other")["deleted_sims"])
        self.assertEqual(st.delete_sim_by_iccid(short, "eid", "m")["imsis"], ["B"])

    def test_concat_isolation_and_atomic_flush(self):
        st = self.database()

        def part(sim, seq, body, when="2026-12-24 01:00:00", total=2):
            return st.concat_add_part("m", sim, "s", 9, total, seq, body, when)

        self.assertTrue(part("A", 1, "one"))
        self.assertTrue(part("A", 1, "one"))
        self.assertFalse(part("A", 1, "other"))
        self.assertTrue(part("B", 2, "wrong"))
        self.assertTrue(part("A", 2, "wrong", total=3))
        self.assertEqual(st.concat_pop_ready("m"), [])
        self.assertTrue(part("A", 2, "two"))
        with patch.object(st, "_enqueue", side_effect=RuntimeError("disk full")):
            with self.assertRaises(RuntimeError):
                st.concat_flush("m", lambda **kw: {"one": "target"}, True)
        self.assertFalse(st.export_sms())
        self.assertTrue(part("A", 2, "later", "2026-12-24 09:30:00"))
        targets = lambda imsi, module_id: {imsi: "destination"}
        self.assertEqual(st.concat_flush("m", targets, True), 1)
        self.assertEqual(st.export_sms()[0]["body"], "onetwo")
        self.assertEqual(st.concat_flush("m", targets, True, expire_sec=-1), 3)
        for row in st.get_due_forwards():
            self.assertEqual(row["channel"], row["imsi"])

    def test_archive_repeat_outgoing_and_flags(self):
        src, dest = self.database(), self.database()
        for _ in range(2):
            src.save_outgoing("10086", "hello", "m", "A")
        src.save_incoming(1, "10086", "OK", "stamp", "m", "A")
        archive = src.export_sms()
        self.assertEqual(src.import_sms(archive), 0)
        self.assertEqual(dest.import_sms(archive), 3)
        self.assertEqual(dest.import_sms(archive), 0)
        self.assertEqual(dest.export_sms(), archive)
        for row in archive:
            row.pop("archive_id")
        self.assertEqual(src.import_sms(archive), 0)
        self.assertEqual(self.database().import_sms(archive), 3)

    def test_truncated_ud_and_udh(self):
        head = "0000028121000862214031000023"
        self.assertEqual(decode_pdu(head + "044E2D6587")["body"], "中文")
        self.assertIsNone(decode_pdu(head + "044E2D"))
        self.assertIsNone(decode_pdu(head + "034E2D65"))
        concat = "0040" + head[4:] + "08050003AB02"
        self.assertEqual(decode_pdu(concat + "014E2D")["seq"], 1)
        self.assertIsNone(decode_pdu(concat + "034E2D"))
        self.assertIsNone(decode_pdu(concat.replace("0003AB", "0004AB") + "014E2D"))

    def test_traffic_session_spans_month_and_resets(self):
        st = self.database()
        with patch("storage.time.strftime", side_effect=lambda fmt: "2026-12" if fmt == "%Y-%m" else "2026-12-31"):
            session = st.traffic_start_session("m", "w")
            st.traffic_update_session(session, 100, 4)
        with patch("storage.time.strftime", side_effect=lambda fmt: "2027-01" if fmt == "%Y-%m" else "2027-01-01"):
            st.traffic_update_session(session, 125, 4)
            self.assertEqual(st.traffic_summary("m")["month_total"], 25)
            st.traffic_end_session(session, 5, 5)
            self.assertEqual(st.traffic_summary("m")["month_total"], 31)
            self.assertEqual(st.traffic_summary("m")["last_total"], 135)
            with patch.object(st, "_traffic_cutoff_month", return_value="2026-02"):
                hist = st.traffic_history("m")
                self.assertEqual([r["total_bytes"] for r in hist["daily"]], [31, 104])
                self.assertEqual([r["total_bytes"] for r in hist["monthly"]], [31, 104])

    def test_changed_destination_scope_and_disabled(self):
        ch = dict(id="c", type="webhook", enabled=True, scope=["A"], config={"url": "old"})
        notifier = Notifier({"channels": [ch]})
        fingerprint = notifier.sms_targets("A", "m")["c"]
        with patch("core.notify._build_client") as client:
            for override in (dict(enabled=False), dict(scope=["B"]), dict(config={"url": "changed"})):
                notifier.reload({"channels": [{**ch, **override}]})
                result = notifier.send_sms_to_channel("c", "s", "body", imsi="A", expected_target=fingerprint)
                self.assertFalse(result[0])
            client.assert_not_called()
            notifier.reload({"channels": [ch]})
            self.assertFalse(notifier.send_sms_to_channel("c", "s", "body", imsi="A", expected_target="")[0])
            client.return_value.send.return_value = True, ""
            self.assertTrue(notifier.send_sms_to_channel("c", "s", "body", imsi="A", expected_target=fingerprint)[0])

    def test_legacy_queue_requires_manual_retry(self):
        st = self.database()
        sms_id, _ = st.save_incoming(1, "s", "body", "stamp", "m", "A")
        st.queue_forward(sms_id, ["c"])
        row = st.get_due_forwards()[0]
        notifier = Notifier({"channels": [dict(id="c", type="webhook", enabled=True, scope=["A"])]})
        ok, err = notifier.send_sms_to_channel("c", "s", "body", imsi="A", expected_target=row["target"])
        self.assertFalse(ok)
        self.assertTrue(st.mark_forward_retry_or_fail(row["id"], 1, err))
        self.assertFalse(st.get_due_forwards())
        self.assertFalse(st.retry_forward(row["id"], lambda **kw: {}))
        self.assertTrue(st.retry_forward(row["id"], notifier.sms_targets))
        self.assertEqual(st.get_due_forwards()[0]["target"], notifier.sms_targets("A", "m")["c"])

    def test_notification_migration_and_partial_edit(self):
        legacy = {"notifications": {"webhook": {"enabled": True, "url": "old", "headers": {"X": "value"}}}}
        with patch.object(ConfigManager, "_read_yaml_safe", return_value=legacy), patch.object(ConfigManager, "save"):
            cfg = ConfigManager("fake.yaml")
            self.assertNotIn("webhook", cfg.get("notifications"))
            app = Flask(__name__)
            app.config.update(SCC_CFG=cfg, SCC_POOL=Mock())
            change = {"id": "webhook-default", "type": "webhook", "name": "new"}
            with app.test_request_context(json=change):
                saved = api_notify_channels_upsert.__wrapped__().get_json()["channel"]
                self.assertEqual(saved["config"]["headers"], {"X": "value"})
            legacy["notifications"]["channels"] = []
            self.assertEqual(cfg.load()["notifications"]["channels"], [])

    def test_first_and_second_retry_delays(self):
        st = self.database()
        st.save_incoming(1, "s", "text", "t", "m", "A", {"ch": "destination"})
        row = st.get_due_forwards()[0]
        with patch("storage.time.time", return_value=1750000000):
            for attempt, delay in ((1, 60), (2, 300)):
                self.assertFalse(st.mark_forward_retry_or_fail(row["id"], attempt))
                when = st.list_forward_queue()[0]["next_retry"]
                self.assertEqual(datetime.fromisoformat(when).timestamp(), 1750000000 + delay)
            self.assertTrue(st.mark_forward_retry_or_fail(row["id"], 3))

    def test_no_implicit_sms_target(self):
        app = Flask(__name__)
        worker = Mock(imei="m", alias="one")
        worker.get_snapshot.return_value = {"imsi": ""}
        pool = Mock(workers={"m": worker})
        pool.get_worker.return_value = worker
        store = Mock()
        app.config.update(SCC_POOL=pool, SCC_STORE=store)
        for extra in ({}, {"module": "m", "imsi": "A"}):
            with app.test_request_context(json={"to": "10086", "text": "test", **extra}):
                self.assertFalse(api_sms_send.__wrapped__().get_json()["ok"])
        worker.run_with_modem.assert_not_called()
        router = BotCommandRouter(pool, store, None)
        self.assertIn("未确认", router._cmd_sms(["1"]))
        store.query_sms.assert_not_called()

    def test_stopped_poller_and_stale_heartbeat(self):
        bot = SimpleNamespace(bot_token="t", chat_id="8", app_id="app", app_secret="secret", openid="id")
        router = Mock()
        poller = TelegramPoller("tg", bot, router)

        def stopped(*args, **kwargs):
            poller.stop()
            return 200, '{"ok":true,"result":[{"message":{"chat":{"id":8},"text":"/help"}}]}'

        with patch("core.bot_commands.http_get_egress", side_effect=stopped):
            poller.run()
        router.dispatch.assert_not_called()
        qq = QQReceiver("qq", bot, Mock())
        stale, qq._ws = Mock(), Mock()
        qq._heartbeat_interval = 0
        qq._heartbeat_loop(stale, threading.Event())
        stale.send.assert_not_called()
        qq._ws.send.assert_not_called()

    def test_profile_switch_checks_list_identity_and_readback(self):
        worker = Mock(imei="m", alias="one")
        em = Mock()
        em.get_overview.return_value = {
            "ok": True, "aid": "aid", "eid": "eid", "profiles": [{"iccid": "12345"}],
        }
        em.switch_profile.return_value = {"ok": True, "modem_iccid_verified": False}
        router = BotCommandRouter(Mock(workers={"m": worker}), Mock(), em)
        router._cmd_esim(["1"])
        reply = Mock()
        inline = lambda target, **kw: SimpleNamespace(start=target)
        with patch("core.bot_commands.threading.Thread", side_effect=inline):
            router._cmd_switch(["1", "1"], reply)
            em.switch_profile.assert_called_once_with(worker, iccid="12345", action="enable", soft_reset=True,
                                                       expected_eid="eid", expected_aid="aid")
            self.assertIn("待核验", reply.call_args.args[0])
            em.get_overview.return_value["eid"] = "other"
            router._cmd_switch(["1", "1"], reply)
            self.assertEqual(em.switch_profile.call_count, 1)
