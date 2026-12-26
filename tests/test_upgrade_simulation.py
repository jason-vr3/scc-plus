"""Offline upgrade and backup round trip from populated v1.16.1 tables."""

from contextlib import closing
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

import yaml

from config import ConfigManager, VERSION, hash_password
from core.esim_tasks import EsimError, fingerprint
from core.pool import ModemPool
from storage import Store
from web.app import create_app


IMEI = "100000000000001"
IMSI = "460000000000001"
EID = "8900" + "1" * 28
AID = "A0000005591010FFFFFFFF8900000100"
TASK = "esim-dl-" + "a" * 32
DELIVERED = fingerprint(EID, AID, 17, "smdp.invalid")
LOGIN = {"username": "upgrade-admin", "password": "offline-test-only"}


def seed_v1161(root):
    # Use just the populated v1.16.1 tables, independent of today's schema and git history.
    data = root / "data"
    data.mkdir(parents=True)
    config = dict(data_dir="./data", sms={"poll_interval": 21},
                  web={"username": LOGIN["username"], "password": hash_password(LOGIN["password"]),
                       "secret_key": "offline-session-key", "port": 17578},
                  data={"apn_by_module": {IMEI: "legacy.apn"}})
    (root / "config.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
    with closing(sqlite3.connect(data / "scc-plus.db")) as db, db:
        db.executescript("""
            CREATE TABLE sms (
                id INTEGER PRIMARY KEY AUTOINCREMENT, modem_index INTEGER, direction TEXT NOT NULL,
                sender TEXT, body TEXT, sms_time TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                forwarded INTEGER DEFAULT 0, module_id TEXT DEFAULT '', read INTEGER DEFAULT 0,
                imsi TEXT DEFAULT '', archive_id TEXT);
            CREATE TABLE modules (
                imei TEXT PRIMARY KEY, alias TEXT DEFAULT '', port TEXT DEFAULT '', by_path TEXT DEFAULT '',
                usb_path TEXT DEFAULT '', qmi_dev TEXT DEFAULT '', wwan_iface TEXT DEFAULT '',
                profile TEXT DEFAULT 'EC20', model TEXT DEFAULT '', enabled INTEGER DEFAULT 1,
                current_imsi TEXT DEFAULT '', current_iccid TEXT DEFAULT '',
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP, added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
        """)
        db.execute("INSERT INTO modules(imei,alias,model) VALUES(?, '原模块', 'EC20F')", (IMEI,))
        db.execute("INSERT INTO sms(id,direction,body,module_id,imsi) VALUES(7,'in','升级前短信',?,?)",
                   (IMEI, IMSI))

    with closing(sqlite3.connect(data / "esim-operations.sqlite3")) as db, db:
        db.executescript("""
            CREATE TABLE operations (id TEXT PRIMARY KEY, key TEXT, target TEXT, state TEXT,
                                     updated INTEGER, receipt TEXT);
            CREATE INDEX by_key ON operations(key, updated);
            CREATE TABLE delivered (key TEXT PRIMARY KEY);
        """)
        now = int(time.time())
        receipt = dict(task_id=TASK, kind="download", module=IMEI, status="in_progress", started_at=now)
        key = fingerprint("download", "smdp.invalid:00443", "TEST", "")
        db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?)",
                   (TASK, key, fingerprint(EID, AID), "in_progress", now, json.dumps(receipt)))
        db.execute("INSERT INTO delivered VALUES(?)", (DELIVERED,))


class UpgradeSimulation(unittest.TestCase):
    def test_upgrade_and_restore(self):
        with tempfile.TemporaryDirectory() as td, patch("web.app.set_egress_resolver"):
            live, restored = Path(td) / "live", Path(td) / "restored"
            seed_v1161(live)
            for root in (live, restored):
                cfg = ConfigManager(str(root / "config.yaml"))
                self.assertEqual(Path(cfg.get("data_dir")), root / "data")
                self.assertEqual(cfg.get("sms", "poll_interval"), 21)
                self.assertEqual(cfg.get("web", "port"), 17578)
                with closing(Store(str(root / "data/scc-plus.db"))) as store:
                    pool = ModemPool(cfg, store, auto_start_workers=False)
                    pool._sync_workers_from_db()
                    self.assertEqual(pool.module_apn(IMEI), "legacy.apn")
                    self.assertEqual(pool.get_worker(IMEI).alias, "原模块")
                    app = create_app(cfg, store, pool, str(root))
                    client = app.test_client()
                    health = client.get("/healthz").get_json()
                    self.assertTrue(health["ok"])
                    self.assertEqual(health["version"], VERSION)
                    self.assertNotEqual(health["version"], "1.16.1")
                    self.assertTrue(client.post("/api/login", json=LOGIN).get_json()["ok"])
                    task = client.get("/api/esim/download/task/" + TASK).get_json()["task"]
                    self.assertEqual(task["status"], "verification_required")
                    esim = app.config["SCC_ESIM"]
                    self.assertTrue(esim.journal.delivered(DELIVERED))
                    # The old lock survives host normalization, migration and ZIP restore.
                    with patch.object(esim, "_run_serialized") as execute:
                        with self.assertRaisesRegex(EsimError, TASK):
                            esim.download_profile(pool.get_worker(IMEI), "smdp.invalid", "TEST",
                                                  expected_eid=EID, expected_aid=AID)
                        execute.assert_not_called()
                    with closing(sqlite3.connect(esim.journal.path)) as journal:
                        self.assertEqual(journal.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                        self.assertEqual(journal.execute("SELECT COUNT(*) FROM installations").fetchone()[0], 0)
                        self.assertEqual(journal.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 1)
                    self.assertEqual(store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                    msg = store.db.execute("SELECT body,module_id,imsi FROM sms WHERE id=7").fetchone()
                    self.assertEqual(tuple(msg), ("升级前短信", IMEI, IMSI))
                    if root == live:
                        self.assertEqual(store.db.execute("SELECT COUNT(*) FROM sms_submissions").fetchone()[0], 0)
                        sub = store.begin_sms_submission(IMEI, IMSI, "10086", 1)
                        store.update_sms_submission(sub, "submitted", [0])
                        sent = store.save_outgoing("10086", "升级后短信", IMEI, IMSI, submission_id=sub)
                        # Exercise the live WAL backup route and restore only known entries.
                        response = client.get("/api/system/backup")
                        self.assertEqual(response.status_code, 200)
                        with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
                            self.assertIsNone(archive.testzip())
                            for entry in ("config.yaml", "data/scc-plus.db", "data/esim-operations.sqlite3"):
                                archive.extract(entry, restored)
                    linked = store.db.execute("""SELECT sms.id,body,refs FROM sms
                        JOIN sms_submissions s ON s.sms_id=sms.id WHERE s.status='submitted'""").fetchall()
                    self.assertEqual([tuple(row) for row in linked], [(sent, "升级后短信", "[0]")])
