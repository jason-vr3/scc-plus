"""Durable, redacted eSIM operation receipts. One SCC service owns a data directory."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from functools import wraps

try:
    import fcntl
except ImportError:  # Windows development
    fcntl = None


class EsimError(Exception):
    pass


def fingerprint(*values):
    return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()


def connection(method):
    """Serialize short SQLite transactions and close file handles between requests."""
    @wraps(method)
    def run(self, *args, **kwargs):
        with self.lock:
            if self.db is not None:
                return method(self, *args, **kwargs)
            self.db = sqlite3.connect(self.path, timeout=10)
            try:
                return method(self, *args, **kwargs)
            finally:
                self.db.close()
                self.db = None
    return run


class Journal:
    def __init__(self, directory):
        self.directory = directory
        self.lock = threading.RLock()
        self.active = 0
        self.maintenance = False
        self.stopping = False
        self.local = threading.local()
        path = ":memory:"
        if directory:
            os.makedirs(directory, exist_ok=True)
            path = os.path.join(directory, "esim-operations.sqlite3")
        self.path = path
        self.db = None if directory else sqlite3.connect(path, check_same_thread=False)
        self._init_db()
        if directory and os.name == "posix":
            os.chmod(path, 0o600)

    @connection
    def _init_db(self):
        with self.db:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS operations (
                    id TEXT PRIMARY KEY, key TEXT, target TEXT, state TEXT,
                    updated INTEGER, receipt TEXT);
                CREATE INDEX IF NOT EXISTS by_key ON operations(key, updated);
                CREATE TABLE IF NOT EXISTS delivered (key TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS installations (
                    task_id TEXT PRIMARY KEY, profile TEXT NOT NULL, deleted_by TEXT, pending_ack TEXT);
                CREATE INDEX IF NOT EXISTS by_profile ON installations(profile);
            """)
            # Never resume, expire or replay a write interrupted by service restart.
            for (task_id,) in self.db.execute("SELECT id FROM operations WHERE state='in_progress'").fetchall():
                self.finish(task_id, {"status": "verification_required", "ok": False,
                                      "error": "服务中断，请核对卡内状态和订单，勿直接重试。"})

    @contextmanager
    def operation(self):
        with self.lock:
            if self.stopping or self.maintenance:
                raise EsimError("正在维护，请稍后再试")
            self.active += 1
        try:
            yield
        finally:
            with self.lock:
                self.active -= 1

    def begin_maintenance(self):
        with self.lock:
            if self.stopping or self.active or self.maintenance:
                return False
            self.maintenance = True
            return True

    def end_maintenance(self):
        with self.lock:
            self.maintenance = False

    @contextmanager
    def serial_session(self, worker):
        with self.operation():
            handle = None
            try:
                if fcntl and self.directory:
                    handle = open(os.path.join(self.directory, ".esim.lock"), "a+b")
                    try:
                        fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    except BlockingIOError:
                        raise EsimError("升级维护中，暂时无法访问 eSIM")
                self.local.worker = worker
                self.local.eid = ""
                self.local.candidates = []
                yield
            finally:
                self.local.__dict__.clear()
                if handle:
                    handle.close()

    @connection
    def backup(self, path):
        dest = sqlite3.connect(path)
        try:
            self.db.backup(dest)
        finally:
            dest.close()

    @connection
    def get(self, task_id):
        with self.lock:
            row = self.db.execute("SELECT receipt FROM operations WHERE id=?", (task_id,)).fetchone()
            return json.loads(row[0]) if row else None

    @connection
    def start(self, task_id, kind, key, target, module, legacy_keys=()):
        task_id = task_id or "esim-dl-" + secrets.token_hex(16)
        if not isinstance(task_id, str) or not re.fullmatch(r"esim-dl-[0-9a-f]{32}", task_id):
            raise EsimError("任务编号格式非法")
        now = int(time.time())
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.get(task_id):
                raise EsimError(f"任务 {task_id} 已提交，请查询原任务")
            # Old tasks lack an ICCID link. Never infer that a different card, failed
            # delete or merely expired HTTP request authorizes an early reinstall.
            keys = (key, *legacy_keys)
            marks = ",".join("?" for _ in keys)
            prev = self.db.execute(f"""SELECT id FROM operations o
                LEFT JOIN installations i ON o.id=i.task_id WHERE o.key IN ({marks}) AND
                (state IN ('in_progress','verification_required')
                 OR (state='installed_confirmed' AND updated>? AND
                     (i.deleted_by IS NULL OR i.pending_ack IS NOT NULL OR o.target<>?))) LIMIT 1""",
                (*keys, now-86400, target)).fetchone()
            if prev:
                raise EsimError(f"请勿重复提交，请先核对原任务 {prev[0]} 和卡内状态")
            self.db.execute("""DELETE FROM operations WHERE updated<? AND
                state NOT IN ('in_progress','verification_required')""", (now-30*86400,))
            self.db.execute("DELETE FROM installations WHERE task_id NOT IN (SELECT id FROM operations)")
            receipt = dict(task_id=task_id, kind=kind, module=module, status="in_progress", started_at=now)
            self.db.execute("INSERT INTO operations VALUES (?,?,?,?,?,?)",
                            (task_id, key, target, "in_progress", now, json.dumps(receipt)))
        return task_id

    @connection
    def check_reinstall(self, task_id, iccids):
        """Check the current inventory too: another LPA may have reinstalled the profile."""
        if not iccids:
            return
        key, target = self.db.execute("SELECT key,target FROM operations WHERE id=?", (task_id,)).fetchone()
        present = {fingerprint(target, iccid) for iccid in iccids}
        for (profile,) in self.db.execute("""SELECT profile FROM installations i
                JOIN operations o ON i.task_id=o.id WHERE o.key=? AND o.target=?""", (key, target)):
            if profile in present:
                raise EsimError("此订单对应的 Profile 仍在原卡内，未发起下载")

    @connection
    def checkpoint(self, task_id, diagnostics):
        """Store bounded, allow-listed progress only. Do not change the dedup state."""
        with self.db:
            receipt = self.get(task_id)
            if receipt and receipt["status"] == "in_progress":
                receipt["diagnostics"] = diagnostics
                self.db.execute("UPDATE operations SET receipt=? WHERE id=?", (json.dumps(receipt), task_id))

    @connection
    def finish(self, task_id, result):
        with self.lock, self.db:
            receipt = self.get(task_id)
            for k in ("ok", "status", "warning", "error", "notification_status", "remove_pending", "code",
                      "diagnostics"):
                if k in result:
                    receipt[k] = result[k]
            status = receipt["status"]
            iccid = result.get("iccid")
            if status in ("installed_confirmed", "deleted_confirmed") and iccid and result.get("ok"):
                target, = self.db.execute("SELECT target FROM operations WHERE id=?", (task_id,)).fetchone()
                profile = fingerprint(target, iccid)
                if status == "installed_confirmed":
                    self.db.execute("INSERT INTO installations(task_id, profile) VALUES(?,?)", (task_id, profile))
                elif result.get("notification_status") == "sent" or result.get("_pending_ack"):
                    # A delayed receipt can only release installations linked at deletion time.
                    self.db.execute("""UPDATE installations SET deleted_by=?,pending_ack=?
                        WHERE profile=? AND deleted_by IS NULL""",
                        (task_id, result.get("_pending_ack"), profile))
            receipt["finished_at"] = int(time.time())
            self.db.execute("UPDATE operations SET state=?,updated=?,receipt=? WHERE id=?",
                            (receipt["status"], receipt["finished_at"], json.dumps(receipt), task_id))

    @connection
    def deletion_delivered(self, ack, remove_pending):
        with self.db:
            rows = self.db.execute("SELECT DISTINCT deleted_by FROM installations WHERE pending_ack=?",
                                   (ack,)).fetchall()
            for (task_id,) in rows:
                receipt = self.get(task_id)
                if receipt and receipt["status"] == "deleted_confirmed":
                    receipt.update(notification_status="sent", remove_pending=remove_pending,
                                   synced_at=int(time.time()))
                    receipt["warning"] = receipt.get("warning", "").replace(
                        "删除回执尚未完成，请核对待同步回执", "删除回执已补发").strip("。")
                    self.db.execute("UPDATE operations SET receipt=? WHERE id=?", (json.dumps(receipt), task_id))
                    self.db.execute("UPDATE installations SET pending_ack=NULL WHERE deleted_by=? AND pending_ack=?",
                                    (task_id, ack))

    @connection
    def resolve(self, task_id, target):
        with self.lock:
            if not self.db.execute("""SELECT 1 FROM operations WHERE id=? AND target=?
                    AND state='verification_required'""", (task_id, target)).fetchone():
                raise EsimError("未找到此卡待核实的任务")
            self.finish(task_id, dict(status="resolved", error="", warning="管理员已确认核对结果，未再次执行写卡"))

    @connection
    def delivered(self, key):
        with self.lock:
            return bool(self.db.execute("SELECT 1 FROM delivered WHERE key=?", (key,)).fetchone())

    @connection
    def mark_delivered(self, key, pending):
        with self.lock, self.db:
            sql = "INSERT OR IGNORE INTO delivered VALUES (?)" if pending else "DELETE FROM delivered WHERE key=?"
            self.db.execute(sql, (key,))
