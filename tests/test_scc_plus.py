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
    def setUp(self):
        from unittest.mock import patch

        def _forbid_real_serial(modem_self):
            raise AssertionError(f"Hardware isolation violation: attempted to open real serial port {modem_self.port}")

        self._serial_guard = patch("core.modem.Modem.open", new=_forbid_real_serial)
        self._serial_guard.start()

    def tearDown(self):
        self._serial_guard.stop()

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
            pool = ModemPool(cfg, store, auto_start_workers=False)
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
            pool = ModemPool(cfg, store, auto_start_workers=False)
            try:
                imei_a = "350000000000014"
                imei_b = "350000000000022"
                # 1. Register two synthetic modules: MOD-A (unplugged) and MOD-B (online)
                store.upsert_module(imei_a, alias="MOD-A", port="", qmi_dev="", wwan_iface="")
                store.upsert_module(imei_b, alias="MOD-B", port="/dev/fake-tty0", qmi_dev="/dev/fake-wdm0", wwan_iface="wwan0")

                # 2. SIM swap uniqueness: IMSI moves from MOD-A to MOD-B -> MOD-A's current_imsi must be cleared
                store.set_module_sim(imei_a, "001010123456789", "89001012345678901234")
                store.set_module_sim(imei_b, "001010123456789", "89001012345678901234")
                m_ec20 = store.get_module(imei_a)
                m_ec25 = store.get_module(imei_b)
                self.assertEqual(m_ec20["current_imsi"], "")
                self.assertEqual(m_ec25["current_imsi"], "001010123456789")
                store.ensure_sim_number("001010123456789", auto_number="13800138000")

                # 3. Flask API checks: unplugged MOD-A must NOT fall back to wwan0; /api/sim_numbers must not crash on None esim summary
                app = create_app(cfg, store, pool, ROOT)
                client = app.test_client()
                self.assertEqual(client.post("/api/login", json={"username": "admin", "password": "admin"}).status_code, 200)

                r_data = client.get(f"/api/data?module={imei_a}").get_json()
                self.assertTrue(r_data["ok"])
                self.assertFalse(r_data["connected"])
                self.assertEqual(r_data["qmi_dev"], "未插入")

                r_on = client.post("/api/data/on", json={"module": imei_a}).get_json()
                self.assertFalse(r_on["ok"])

                r_sims = client.get("/api/sim_numbers").get_json()
                self.assertTrue(r_sims["ok"])
                self.assertEqual(len(r_sims["sim_numbers"]), 1)
            finally:
                store.close()

    def test_v113_new_bots_security_and_backup(self):
        import io
        import zipfile
        from unittest.mock import patch
        from core.data_qmi import QmiDataController
        from core.notify import DingTalkBot, FeishuBot, WeComBot, _validate_http_url

        # 1. URL scheme SSRF guard (blocks file://, ftp://, javascript:)
        self.assertFalse(_validate_http_url("file:///etc/passwd")[0])
        self.assertTrue(_validate_http_url("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc")[0])

        # 2. WeCom / DingTalk (HMAC sign) / Feishu (HMAC sign) payload & signature verification
        captured = []

        def _fake_post(url, data, headers=None, timeout=12):
            captured.append((url, data))
            return 200, '{"errcode":0,"code":0}'

        with patch("core.notify._http_post", side_effect=_fake_post):
            ok_w, err_w = WeComBot("abcd1234-ef56-7890-abcd-1234567890ab").send("标题", "内容")
            self.assertTrue(ok_w, err_w)
            self.assertIn("qyapi.weixin.qq.com", captured[-1][0])
            self.assertEqual(captured[-1][1]["msgtype"], "text")

            ok_d, err_d = DingTalkBot("https://oapi.dingtalk.com/robot/send?access_token=tok", "SECtestsecret").send("标题", "内容")
            self.assertTrue(ok_d, err_d)
            self.assertIn("timestamp=", captured[-1][0])
            self.assertIn("sign=", captured[-1][0])

            ok_f, err_f = FeishuBot("https://open.feishu.cn/open-apis/bot/v2/hook/tok", "feishusecret").send("标题", "内容")
            self.assertTrue(ok_f, err_f)
            self.assertEqual(captured[-1][1]["msg_type"], "text")
            self.assertIn("sign", captured[-1][1])
            self.assertIn("timestamp", captured[-1][1])

        # 3. Ping CLI flag injection guard & Web API: new bot channel CRUD, draft test, TG token format check, CSRF guard, security headers, hot backup
        with tempfile.TemporaryDirectory() as td:
            qctl = QmiDataController("/dev/cdc-wdm0", "wwan0", td, ROOT)
            bad_ping = qctl.ping_test("-f")
            self.assertFalse(bad_ping["ok"])
            self.assertIn("无效", bad_ping["raw"])

            cfg = ConfigManager(os.path.join(td, "config.yaml"))
            store = Store(os.path.join(td, "scc-plus.db"))
            pool = ModemPool(cfg, store, auto_start_workers=False)
            try:
                app = create_app(cfg, store, pool, ROOT)
                client = app.test_client()

                # Cross-origin POST must be blocked by CSRF Origin check
                r_csrf = client.post(
                    "/api/login",
                    json={"username": "admin", "password": "admin"},
                    headers={"Origin": "https://evil.example.com"},
                )
                self.assertEqual(r_csrf.status_code, 403)

                r_login = client.post("/api/login", json={"username": "admin", "password": "admin"})
                self.assertEqual(r_login.status_code, 200)
                self.assertEqual(r_login.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(r_login.headers.get("X-Frame-Options"), "SAMEORIGIN")

                # Upsert WeCom, DingTalk, Feishu channels
                for ctype, u in (
                    ("wecom", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=1234567890abcdef"),
                    ("dingtalk", "https://oapi.dingtalk.com/robot/send?access_token=123"),
                    ("feishu", "https://open.feishu.cn/open-apis/bot/v2/hook/123"),
                ):
                    rc = client.post(
                        "/api/notify/channels",
                        json={"type": ctype, "name": f"test-{ctype}", "enabled": True, "config": {"url": u, "secret": "SEC1"}},
                    )
                    self.assertTrue(rc.get_json()["ok"])

                with patch("core.notify._http_post", return_value=(200, '{"errcode":0,"code":0}')):
                    rd = client.post(
                        "/api/notify/test_draft",
                        json={"type": "dingtalk", "name": "钉钉测试", "config": {"url": "https://oapi.dingtalk.com/robot/send?access_token=1"}},
                    )
                    self.assertTrue(rd.get_json()["ok"])

                rtg = client.post("/api/notify/tg_chats", json={"bot_token": "invalid-token"}).get_json()
                self.assertFalse(rtg["ok"])

                # Hot backup ZIP integrity check
                rbak = client.get("/api/system/backup")
                self.assertEqual(rbak.status_code, 200)
                with zipfile.ZipFile(io.BytesIO(rbak.data)) as zf:
                    self.assertIn("data/scc-plus.db", zf.namelist())
                    self.assertIn("data/esim-operations.sqlite3", zf.namelist())
                    self.assertIn("config.yaml", zf.namelist())
            finally:
                store.close()

    def test_v114_esim_thorough_delete_and_notification_drain(self):
        from unittest.mock import patch
        from core.esim import EsimManager

        with tempfile.TemporaryDirectory() as td:
            cfg = ConfigManager(os.path.join(td, "config.yaml"))
            cfg.update({"data_dir": td})
            store = Store(os.path.join(td, "scc-plus.db"))
            pool = ModemPool(cfg, store, auto_start_workers=False)
            try:
                imei = "350000000000014"
                imsi = "001010000012345"
                eid = "89049032000000000000000000000001"
                iccid_19 = "8900000000000001481"
                iccid_20 = "89000000000000014817"  # 20-digit AT+QCCID variant with Luhn check digit

                store.upsert_module(imei, alias="MOD-TEST", port="/dev/fake-tty0")
                store.set_module_sim(imei, imsi, iccid_20)
                store.ensure_sim_number(imsi, iccid=iccid_20, auto_number="+15550109999", is_esim=True, module_imei=imei)
                store.save_incoming(1, "10086", "保留的历史验证码 8866", "2026-12-24 11:00:00", module_id=imei, imsi=imsi)
                pool._sync_workers_from_db()
                w = pool.get_worker(imei)
                self.assertIsNotNone(w)
                self.assertIsNone(w._thread)

                em = EsimManager(cfg, ROOT)
                trust_path = em._get_esim_trust_store()
                self.assertTrue(os.path.isfile(trust_path))
                with open(trust_path, "r", encoding="utf-8") as tf:
                    self.assertIn("GSM Association - RSP2 Root CI1", tf.read())
                em._aid_cache[imei] = ("GSMA 标准", "A0000005591010FFFFFFFF8900000100")

                calls = []
                state = {"deleted_on_card": False, "seq51_removed": False}

                def _fake_lpac(port, args, aid_hex="", timeout=45, secrets=None, task_id=""):
                    calls.append(tuple(args))
                    if args == ["chip", "info"]:
                        free = 220000 if state["deleted_on_card"] else 180000
                        return {"ok": True, "data": {"eidValue": eid, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": free}}}}
                    if args == ["profile", "list"]:
                        if state["deleted_on_card"]:
                            return {"ok": True, "data": []}
                        profile_state = "disabled" if state.get("disabled") else "enabled"
                        return {"ok": True, "data": [{"iccid": iccid_19, "profileState": profile_state, "profileName": "SyntheticPlan"}]}
                    if args == ["profile", "disable", iccid_19]:
                        state["disabled"] = True
                        return {"ok": True, "data": None}
                    if args == ["profile", "delete", iccid_19]:
                        state["deleted_on_card"] = True
                        return {"ok": True, "data": None}
                    if args == ["notification", "list"]:
                        items = [
                            {
                                "seqNumber": 36,
                                "profileManagementOperation": "enable",
                                "notificationAddress": "smdp-old.test.invalid",
                                "iccid": "8900000000000004939",
                            }
                        ]
                        if state["deleted_on_card"] and not state["seq51_removed"]:
                            items.append(
                                {
                                    "seqNumber": 51,
                                    "profileManagementOperation": "delete",
                                    "notificationAddress": "smdp.test.invalid",
                                    "iccid": iccid_19,
                                }
                            )
                        return {"ok": True, "data": items}
                    if args == ["notification", "process", "51"]:
                        return {"ok": True, "data": None}
                    if args == ["notification", "remove", "51"]:
                        state["seq51_removed"] = True
                        return {"ok": True, "data": None}
                    if args == ["notification", "process", "36"]:
                        # Unsent enable notification fails offline -> must NOT be removed from chip!
                        return {"ok": False, "error": "es9p_handle_notification: offline"}
                    return {"ok": False, "error": f"unexpected {args}"}

                class _DummyModem:
                    def __init__(self, *a, **kw):
                        pass

                    def __enter__(self):
                        return self

                    def __exit__(self, *a):
                        return False

                    def get_imei(self):
                        return imei

                    def refresh_sim(self):
                        return None

                with patch.object(em, "_exec_lpac", side_effect=_fake_lpac), patch("core.modem.Modem", _DummyModem):
                    res = em.delete_profile(w, iccid_19, expected_eid=eid)
                    sync_res = em.sync_notifications(w, expected_eid=eid)

                self.assertTrue(res["ok"])
                self.assertTrue(res["was_enabled"])
                self.assertTrue(res["notification"]["target_sent"])
                self.assertEqual(res["notification"]["status"], "sent")
                self.assertEqual(res["notification"]["sent"], 1)
                self.assertEqual(res["notification"]["removed"], 1)
                self.assertEqual(res["space_delta"], 40000)
                self.assertEqual(res["deleted_sims"], 1)

                # Never uses `-a` or `process -r`; and failed offline `enable` notification 36 is retained (not deleted)
                self.assertNotIn(("notification", "process", "-a", "-r"), calls)
                self.assertNotIn(("notification", "process", "-r", "51"), calls)
                self.assertIn(("notification", "process", "51"), calls)
                self.assertIn(("notification", "remove", "51"), calls)
                self.assertNotIn(("notification", "remove", "36"), calls)
                self.assertEqual(sync_res["remaining"], 1)
                self.assertEqual(sync_res["cleaned"], 0)

                # Option B verification: sim_numbers & module SIM binding removed, historical SMS kept!
                self.assertEqual(len(store.get_sim_numbers()), 0)
                self.assertEqual(store.get_module(imei)["current_imsi"], "")
                self.assertEqual(w.get_snapshot()["imsi"], "")
                kept_sms = store.query_sms(imsi=imsi)
                self.assertEqual(len(kept_sms), 1)
                self.assertIn("8866", kept_sms[0]["body"])
            finally:
                pool.stop()
                store.close()

    def test_v115_vohive_esim_safeguards(self):
        from unittest.mock import patch
        from core.esim import (
            DEFAULT_ES10X_MSS,
            EsimError,
            EsimManager,
            classify_download_error,
            validate_imei_luhn,
        )

        # 1. MSS matches VoHive (120) & Luhn IMEI validation
        self.assertEqual(DEFAULT_ES10X_MSS, "120")
        self.assertEqual(validate_imei_luhn("350225641234561"), "350225641234561")
        with self.assertRaises(EsimError):
            validate_imei_luhn("350225641234560")

        # 2. Chinese error classification
        self.assertIn("空间不足", classify_download_error("install_failed_due_to_insufficient_memory_for_profile"))
        self.assertIn("已存在相同 ICCID", classify_download_error("install_failed_due_to_iccid_already_exists_on_euicc"))
        self.assertIn("拒绝了该激活码", classify_download_error("es9p_authenticate_client: MatchingID is refused."))

        with tempfile.TemporaryDirectory() as td:
            cfg = ConfigManager(os.path.join(td, "config.yaml"))
            cfg.update({"data_dir": td})
            store = Store(os.path.join(td, "scc-plus.db"))
            pool = ModemPool(cfg, store, auto_start_workers=False)
            try:
                imei = "350225641234561"
                eid = "89049032000000000000000000000002"
                new_iccid = "8900000000000009999"
                store.upsert_module(imei, alias="MOD-SAFE", port="/dev/fake-tty1")
                pool._sync_workers_from_db()
                w = pool.get_worker(imei)
                em = EsimManager(cfg, ROOT)
                em._aid_cache[imei] = ("GSMA 标准", "A0000005591010FFFFFFFF8900000100")

                class _DummyModem:
                    def __init__(self, *a, **kw):
                        pass

                    def __enter__(self):
                        return self

                    def __exit__(self, *a):
                        return False

                    def get_imei(self):
                        return imei

                # 3. Anti-brick < 80KB guard blocks download BEFORE calling lpac profile download
                dl_called = []

                def _low_mem_lpac(port, args, aid_hex="", timeout=45, secrets=None, task_id=""):
                    if args == ["chip", "info"]:
                        return {"ok": True, "data": {"eidValue": eid, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 50000}}}}
                    if args[:2] == ["profile", "download"]:
                        dl_called.append(args)
                    return {"ok": True, "data": []}

                with patch.object(em, "_exec_lpac", side_effect=_low_mem_lpac), patch("core.modem.Modem", _DummyModem):
                    with self.assertRaises(EsimError) as ctx:
                        em.download_profile(w, "smdp.test.invalid", "TEST-LOWMEM", expected_eid=eid)
                    self.assertIn("防炸卡保护", str(ctx.exception))
                    self.assertEqual(dl_called, [])

                # 4. Passes -i <IMEI> & confirms post-terminal fault ONLY via same-EID profile list readback
                seen_args = []
                step = {"after_dl": False, "notif_removed": False}

                def _recover_lpac(port, args, aid_hex="", timeout=45, secrets=None, task_id=""):
                    seen_args.append(tuple(args))
                    if args == ["chip", "info"]:
                        free = 100000 if step["after_dl"] else 160000
                        return {"ok": True, "data": {"eidValue": eid, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": free}}}}
                    if args == ["profile", "list"]:
                        if not step["after_dl"]:
                            return {"ok": True, "data": []}
                        return {"ok": True, "data": [{"iccid": new_iccid, "profileState": "disabled", "profileName": "TestPlan"}]}
                    if args == ["notification", "list"]:
                        if not step["after_dl"]:
                            return {"ok": True, "data": [{"seqNumber": 10, "profileManagementOperation": "enable", "notificationAddress": "a.invalid", "iccid": "89000000000000000001"}]}
                        if step["notif_removed"]:
                            return {"ok": True, "data": []}
                        return {
                            "ok": True,
                            "data": [
                                {"seqNumber": 11, "profileManagementOperation": "install", "notificationAddress": "smdp.test.invalid", "iccid": new_iccid}
                            ],
                        }
                    if list(args[:2]) == ["profile", "download"]:
                        step["after_dl"] = True
                        return {
                            "ok": False,
                            "lpa_reported_ok": True,
                            "post_terminal_fault": True,
                            "load_started": True,
                            "data": {"iccid": new_iccid, "seqNumber": 11},
                            "error": "已收到成功终态但收尾异常 (timeout=False, exit=1)",
                        }
                    if args == ["notification", "process", "11"]:
                        return {"ok": True, "data": None}
                    if args == ["notification", "remove", "11"]:
                        step["notif_removed"] = True
                        return {"ok": True, "data": None}
                    return {"ok": True, "data": None}

                with patch.object(em, "_exec_lpac", side_effect=_recover_lpac), patch("core.modem.Modem", _DummyModem):
                    res = em.download_profile(w, "smdp.test.invalid", "TEST-RECOVER", expected_eid=eid)

                self.assertTrue(res["ok"])
                self.assertEqual(res["status"], "installed_confirmed")
                self.assertEqual(res["iccid"], new_iccid)
                self.assertTrue(res["install_notif_ok"])
                self.assertIn("收尾阶段出现异常", res["warning"])
                self.assertEqual(res["space_delta"], -60000)
                dl_args = next(a for a in seen_args if a[:2] == ("profile", "download"))
                self.assertIn("-i", dl_args)
                self.assertIn(imei, dl_args)
            finally:
                pool.stop()
                store.close()


if __name__ == "__main__":
    unittest.main()
