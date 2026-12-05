"""Automated verification suite for SCC-plus (runs on Windows/Linux without physical modems)."""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from config import ConfigManager, hash_password, verify_password
from core.discovery import DiscoveredModem, SerialPortInfo, generate_udev_and_asterisk_config
from core.esim import parse_lpa_string
from core.modem import rssi_to_dbm
from core.pool import ModemPool
from core.sms_pdu import decode_pdu, encode_submit_pdus
from storage import Store
from web.app import create_app


class TestPDU(unittest.TestCase):
    def test_encode_short_and_long_gsm7(self):
        short = encode_submit_pdus("+8613800138000", "Hello 123456\nLine2")
        self.assertEqual(len(short), 1)
        long_msg = "A" * 180
        long_pdus = encode_submit_pdus("10086", long_msg)
        self.assertEqual(len(long_pdus), 2)

    def test_encode_short_and_long_ucs2(self):
        short_cn = encode_submit_pdus("13800138000", "您的验证码是 123456")
        self.assertEqual(len(short_cn), 1)
        long_cn = "这是一条超过七十个汉字的中文测试长短信，" * 5
        long_pdus = encode_submit_pdus("13800138000", long_cn)
        self.assertGreaterEqual(len(long_pdus), 2)

    def test_decode_alphanumeric_sender_and_newline(self):
        from core.sms_pdu import _gsm7_pack, _text_to_gsm7_septets
        sender_bytes = _gsm7_pack(_text_to_gsm7_septets("Google"))
        addr_len = len(sender_bytes) * 2
        body_septets = _text_to_gsm7_septets("Hi\nOK")
        body_bytes = _gsm7_pack(body_septets)
        pdu = (
            f"0004{addr_len:02X}D0{sender_bytes.hex().upper()}"
            f"000062214031000023{len(body_septets):02X}{body_bytes.hex().upper()}"
        )
        dec = decode_pdu(pdu)
        self.assertIsNotNone(dec)
        self.assertEqual(dec["sender"], "Google")
        self.assertIn("\n", dec["body"])
        self.assertEqual(dec["body"], "Hi\nOK")


class TestLegacyMigrationAndStorage(unittest.TestCase):
    def test_migrate_legacy_scc_lite_db_and_forward_deadletter(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "scc-lite.db")
            # Create minimal legacy v0.5.9 schema
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE sms (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    modem_index INTEGER,
                    direction TEXT NOT NULL,
                    sender TEXT,
                    body TEXT,
                    sms_time TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    forwarded INTEGER DEFAULT 0
                );
                INSERT INTO sms (direction, sender, body, sms_time) VALUES ('in', '10086', 'Old SMS', '26/10/01,10:00:00');
                """
            )
            conn.commit()
            conn.close()

            store = Store(db_path)
            try:
                msgs = store.query_sms()
                self.assertEqual(len(msgs), 1)
                self.assertEqual(msgs[0]["body"], "Old SMS")

                # Test forward_queue dead-letter does NOT infinite loop
                store.queue_forward(msgs[0]["id"], ["telegram"])
                due = store.get_due_forwards()
                self.assertEqual(len(due), 1)
                dead = store.mark_forward_retry_or_fail(due[0]["id"], 3, "HTTP 400")
                self.assertTrue(dead)
                # Must NOT appear in get_due_forwards() anymore!
                self.assertEqual(len(store.get_due_forwards()), 0)

                # Manual retry puts it back
                store.retry_forward(due[0]["id"])
                self.assertEqual(len(store.get_due_forwards()), 1)
            finally:
                store.close()


class TestHelpersAndWebAPI(unittest.TestCase):
    def test_password_hash_and_rssi(self):
        h = hash_password("MySecret123")
        self.assertTrue(h.startswith("pbkdf2:sha256:"))
        self.assertTrue(verify_password(h, "MySecret123"))
        self.assertFalse(verify_password(h, "wrong"))
        self.assertEqual(rssi_to_dbm(25), -63)
        self.assertIsNone(rssi_to_dbm(99))

    def test_lpa_and_udev_generator(self):
        p = parse_lpa_string("LPA:1$smdp.example.com$ABC-123")
        self.assertTrue(p["ok"])
        self.assertEqual(p["smdp"], "smdp.example.com")
        self.assertEqual(p["matching_id"], "ABC-123")

        dm = DiscoveredModem(
            usb_path="1-1.3",
            vid="2c7c",
            pid="0125",
            product="EC20",
            ports=[
                SerialPortInfo(dev="/dev/ttyUSB1", interface="01", by_path="/dev/serial/by-path/usb-0:1.3:1.1-port0"),
                SerialPortInfo(dev="/dev/ttyUSB2", interface="02", by_path="/dev/serial/by-path/usb-0:1.3:1.2-port0"),
                SerialPortInfo(dev="/dev/ttyUSB3", interface="03", by_path="/dev/serial/by-path/usb-0:1.3:1.3-port0"),
            ],
        )
        gen = generate_udev_and_asterisk_config([dm])
        self.assertIn("ec20-slot1-voice", gen["udev_rules"])
        self.assertIn("ec20-slot1-sms", gen["udev_rules"])
        self.assertIn("[quectel0]", gen["asterisk_conf"])

    def test_web_auth_and_endpoints(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_path = os.path.join(td, "config.yaml")
            cfg = ConfigManager(cfg_path)
            cfg.update({"data_dir": td, "discovery": {"auto_discover": False}})
            store = Store(os.path.join(td, "scc-plus.db"))
            pool = ModemPool(cfg, store)
            app = create_app(cfg, store, pool, ROOT)
            client = app.test_client()

            try:
                # Healthz is public
                r = client.get("/healthz")
                self.assertEqual(r.status_code, 200)
                self.assertTrue(r.get_json()["ok"])

                # API requires login
                self.assertEqual(client.get("/api/dashboard").status_code, 401)

                # Login succeeds
                r = client.post("/api/login", json={"username": "admin", "password": "admin"})
                self.assertEqual(r.status_code, 200)
                self.assertTrue(r.get_json()["ok"])

                # Authenticated endpoints respond cleanly
                self.assertEqual(client.get("/").status_code, 200)
                self.assertTrue(client.get("/api/dashboard").get_json()["ok"])
                self.assertTrue(client.get("/api/sms").get_json()["ok"])
                self.assertTrue(client.get("/api/sim_numbers").get_json()["ok"])
                self.assertTrue(client.get("/api/notify").get_json()["ok"])
                self.assertTrue(client.get("/api/alerts").get_json()["ok"])
                self.assertTrue(client.get("/api/esim/status").get_json()["ok"])
                self.assertTrue(client.get("/api/modules/udev").get_json()["ok"])

                # Multi-bot CRUD: add 2 Telegram bots + 1 QQ bot
                r1 = client.post("/api/notify/channels", json={
                    "type": "telegram", "name": "TG主控", "enabled": True, "allow_commands": True,
                    "config": {"bot_token": "tok1", "chat_id": "111"}
                }).get_json()
                r2 = client.post("/api/notify/channels", json={
                    "type": "telegram", "name": "TG家人只推", "enabled": True, "allow_commands": False,
                    "config": {"bot_token": "tok2", "chat_id": "222"}
                }).get_json()
                self.assertTrue(r1["ok"] and r2["ok"])
                chs = client.get("/api/notify/channels").get_json()["channels"]
                self.assertEqual(len(chs), 2)
                # Delete one
                client.delete(f"/api/notify/channels/{r2['channel']['id']}")
                self.assertEqual(len(client.get("/api/notify/channels").get_json()["channels"]), 1)

                # AT+CNUM auto-number fill should NEVER overwrite manual phone number
                store.ensure_sim_number("460001234567890", auto_number="+8613800138000")
                self.assertEqual(store.get_sim_label("460001234567890"), "+8613800138000")
                store.upsert_sim_number("460001234567890", number="13900139000", alias="主卡")
                store.ensure_sim_number("460001234567890", auto_number="+8613800138000")
                self.assertEqual(store.get_sim_label("460001234567890"), "13900139000 (主卡)")

                # Bot command router smoke test
                replies = []
                pool.cmd_router.dispatch("/help", replies.append)
                pool.cmd_router.dispatch("/list", replies.append)
                self.assertEqual(len(replies), 2)
                self.assertIn("/switch", replies[0])

                # Bundled multi-arch lpac files exist
                self.assertTrue(os.path.isfile(os.path.join(ROOT, "bin", "aarch64", "lpac")))
                self.assertTrue(os.path.isfile(os.path.join(ROOT, "bin", "x86_64", "lpac")))
            finally:
                store.close()

    def test_unplugged_module_isolation_and_sim_swap(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = ConfigManager(os.path.join(td, "config.yaml"))
            store = Store(os.path.join(td, "scc-plus.db"))
            pool = ModemPool(cfg, store)
            try:
                # 1. Register two modules: EC20 (unplugged) and EC25 (online)
                store.upsert_module("866041049020974", alias="EC20", port="", qmi_dev="", wwan_iface="")
                store.upsert_module("866069051445771", alias="EC25", port="/dev/ttyUSB3", qmi_dev="/dev/cdc-wdm0", wwan_iface="wwan0")

                # 2. SIM swap uniqueness: IMSI moves from EC20 to EC25 -> EC20's current_imsi must be cleared
                store.set_module_sim("866041049020974", "460001234567890", "89860012345678901234")
                store.set_module_sim("866069051445771", "460001234567890", "89860012345678901234")
                m_ec20 = store.get_module("866041049020974")
                m_ec25 = store.get_module("866069051445771")
                self.assertEqual(m_ec20["current_imsi"], "")
                self.assertEqual(m_ec25["current_imsi"], "460001234567890")
                store.ensure_sim_number("460001234567890", auto_number="13800138000")

                # 3. Flask API checks: unplugged EC20 must NOT fall back to wwan0; /api/sim_numbers must not crash on None esim summary
                app = create_app(cfg, store, pool, ROOT)
                client = app.test_client()
                self.assertEqual(client.post("/api/login", json={"username": "admin", "password": "admin"}).status_code, 200)

                r_data = client.get("/api/data?module=866041049020974").get_json()
                self.assertTrue(r_data["ok"])
                self.assertFalse(r_data["connected"])
                self.assertEqual(r_data["qmi_dev"], "未插入")

                r_on = client.post("/api/data/on", json={"module": "866041049020974"}).get_json()
                self.assertFalse(r_on["ok"])

                r_sims = client.get("/api/sim_numbers").get_json()
                self.assertTrue(r_sims["ok"])
                self.assertEqual(len(r_sims["sim_numbers"]), 1)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
