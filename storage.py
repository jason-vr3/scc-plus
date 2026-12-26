"""SCC-plus SQLite storage layer.

Features:
  - WAL mode + busy_timeout + thread-safe RLock for single-process concurrency.
  - 100% forward-compatible migration from legacy SCC-lite databases (scc-lite.db).
  - Persistent multipart SMS reassembly buffer (survives restarts).
  - Fixed forward_queue retry semantics (failed items do NOT infinite-loop).
  - Alert history & cooldown tracking.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

log = logging.getLogger("scc-plus.storage")

SCHEMA = """
CREATE TABLE IF NOT EXISTS sms (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    modem_index INTEGER,
    direction   TEXT NOT NULL,
    sender      TEXT,
    body        TEXT,
    sms_time    TEXT,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    forwarded   INTEGER DEFAULT 0,
    module_id   TEXT DEFAULT '',
    read        INTEGER DEFAULT 0,
    imsi        TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sms_created ON sms(created_at);
CREATE INDEX IF NOT EXISTS idx_sms_sender  ON sms(sender);

-- Outgoing submission metadata only. Never replay these records or display
-- incomplete multipart messages as sent in the conversation history.
CREATE TABLE IF NOT EXISTS sms_submissions (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    module_tail    TEXT NOT NULL,
    imsi_tail      TEXT NOT NULL,
    recipient_tail TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'unconfirmed',
    segments       INTEGER NOT NULL,
    submitted      INTEGER NOT NULL DEFAULT 0,
    refs           TEXT NOT NULL DEFAULT '[]',
    sms_id         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sms_submissions_created ON sms_submissions(created_at);

CREATE TABLE IF NOT EXISTS telegram_send_claims (
    key        TEXT PRIMARY KEY,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_telegram_send_created ON telegram_send_claims(created_at);

CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v TEXT
);

CREATE TABLE IF NOT EXISTS forward_queue (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    sms_id     INTEGER NOT NULL,
    channel    TEXT NOT NULL,
    status     TEXT DEFAULT 'pending',   -- pending | sent | failed
    attempts   INTEGER DEFAULT 0,
    next_retry TIMESTAMP,
    last_error TEXT DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(sms_id, channel)
);
CREATE INDEX IF NOT EXISTS idx_fwd_status ON forward_queue(status, next_retry);

CREATE TABLE IF NOT EXISTS modules (
    imei          TEXT PRIMARY KEY,
    alias         TEXT DEFAULT '',
    port          TEXT DEFAULT '',
    by_path       TEXT DEFAULT '',
    usb_path      TEXT DEFAULT '',
    qmi_dev       TEXT DEFAULT '',
    wwan_iface    TEXT DEFAULT '',
    profile       TEXT DEFAULT 'EC20',
    model         TEXT DEFAULT '',
    enabled       INTEGER DEFAULT 1,
    current_imsi  TEXT DEFAULT '',
    current_iccid TEXT DEFAULT '',
    last_seen     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    added_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sim_numbers (
    imsi         TEXT PRIMARY KEY,
    number       TEXT DEFAULT '',
    alias        TEXT DEFAULT '',
    iccid        TEXT DEFAULT '',
    eid          TEXT DEFAULT '',
    profile_name TEXT DEFAULT '',
    carrier      TEXT DEFAULT '',
    is_esim      INTEGER DEFAULT 0,
    updated_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

"""

CONCAT_SCHEMA = """
CREATE TABLE IF NOT EXISTS concat_buf (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    module_id  TEXT NOT NULL,
    imsi       TEXT DEFAULT '',
    sender     TEXT NOT NULL,
    ref        INTEGER NOT NULL,
    total      INTEGER NOT NULL,
    seq        INTEGER NOT NULL,
    body       TEXT NOT NULL,
    sms_time   TEXT DEFAULT '',
    first_seen REAL NOT NULL,
    batch      INTEGER NOT NULL DEFAULT 0,
    UNIQUE(module_id, imsi, sender, ref, total, batch, seq)
);
"""

SCHEMA += CONCAT_SCHEMA + """
CREATE TABLE IF NOT EXISTS alert_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    module_id  TEXT DEFAULT '',
    event_type TEXT NOT NULL,
    message    TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_alert_created ON alert_log(created_at);

CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT UNIQUE NOT NULL,
    password   TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT 'viewer',
    note       TEXT DEFAULT '',
    enabled    INTEGER DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cellular_traffic (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    imei       TEXT NOT NULL,
    iface      TEXT DEFAULT '',
    month      TEXT NOT NULL,
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ended_at   TIMESTAMP,
    rx_bytes   INTEGER DEFAULT 0,
    tx_bytes   INTEGER DEFAULT 0,
    active     INTEGER DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_traffic_imei_month ON cellular_traffic(imei, month);
CREATE TABLE IF NOT EXISTS traffic_daily (
    session_id INTEGER NOT NULL,
    day        TEXT NOT NULL,
    rx_bytes   INTEGER NOT NULL,
    tx_bytes   INTEGER NOT NULL,
    PRIMARY KEY(session_id, day)
);
"""


def _format_local_time(ts_str: str | None) -> str:
    """Convert SQLite UTC CURRENT_TIMESTAMP to system local time string."""
    if not ts_str:
        return ""
    try:
        dt = datetime.strptime(ts_str[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        local_dt = dt.astimezone()
        return local_dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ts_str


class Store:
    """Thread-safe SQLite store."""

    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=15)
        self.db.row_factory = sqlite3.Row
        with self._lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                self._migrate()

    def close(self) -> None:
        with self._lock:
            try:
                self.db.close()
            except Exception:
                pass

    def _add_col_if_missing(self, table: str, col: str, col_def: str) -> None:
        cols = {r["name"] for r in self.db.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in cols:
            if col_def == "TIMESTAMP DEFAULT CURRENT_TIMESTAMP":
                # SQLite cannot add a nonconstant default to a populated legacy table.
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} TIMESTAMP")
                self.db.execute(f"UPDATE {table} SET {col}=CURRENT_TIMESTAMP")
            else:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")
            log.info("DB migrated: added %s.%s", table, col)

    def _migrate(self) -> None:
        """Idempotent migration for legacy scc-lite.db databases."""
        # sms columns
        self._add_col_if_missing("sms", "module_id", "TEXT DEFAULT ''")
        self._add_col_if_missing("sms", "read", "INTEGER DEFAULT 0")
        self._add_col_if_missing("sms", "imsi", "TEXT DEFAULT ''")
        self._add_col_if_missing("sms", "archive_id", "TEXT")
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_sms_archive ON sms(archive_id)")
        self.db.execute("INSERT OR IGNORE INTO kv(k,v) VALUES('sms_source',?)", (uuid.uuid4().hex,))
        self._sms_source = self.db.execute("SELECT v FROM kv WHERE k='sms_source'").fetchone()[0]
        if "batch" not in {r["name"] for r in self.db.execute("PRAGMA table_info(concat_buf)")}:
            self.db.execute("ALTER TABLE concat_buf RENAME TO old_concat_buf")
            self.db.execute(CONCAT_SCHEMA)
            self.db.execute("""INSERT INTO concat_buf
                (id,module_id,imsi,sender,ref,total,seq,body,sms_time,first_seen)
                SELECT id,module_id,imsi,sender,ref,total,seq,body,sms_time,first_seen FROM old_concat_buf""")
            self.db.execute("DROP TABLE old_concat_buf")
        self._add_col_if_missing("cellular_traffic", "last_rx", "INTEGER")
        self._add_col_if_missing("cellular_traffic", "last_tx", "INTEGER")
        self.db.execute("""INSERT OR IGNORE INTO traffic_daily
            SELECT id, date(started_at,'localtime'), rx_bytes, tx_bytes FROM cellular_traffic
            WHERE last_rx IS NULL""")
        self.db.execute("UPDATE cellular_traffic SET last_rx=rx_bytes,last_tx=tx_bytes WHERE last_rx IS NULL")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_sms_module ON sms(module_id)")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_sms_imsi ON sms(imsi)")

        # modules columns
        self._add_col_if_missing("modules", "model", "TEXT DEFAULT ''")
        self._add_col_if_missing("modules", "current_imsi", "TEXT DEFAULT ''")
        self._add_col_if_missing("modules", "current_iccid", "TEXT DEFAULT ''")
        self._add_col_if_missing("modules", "by_path", "TEXT DEFAULT ''")
        self._add_col_if_missing("modules", "usb_path", "TEXT DEFAULT ''")
        self._add_col_if_missing("modules", "qmi_dev", "TEXT DEFAULT ''")
        self._add_col_if_missing("modules", "wwan_iface", "TEXT DEFAULT ''")
        self._add_col_if_missing("modules", "last_seen", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP")

        # sim_numbers columns
        self._add_col_if_missing("sim_numbers", "iccid", "TEXT DEFAULT ''")
        self._add_col_if_missing("sim_numbers", "eid", "TEXT DEFAULT ''")
        self._add_col_if_missing("sim_numbers", "profile_name", "TEXT DEFAULT ''")
        self._add_col_if_missing("sim_numbers", "carrier", "TEXT DEFAULT ''")
        self._add_col_if_missing("sim_numbers", "is_esim", "INTEGER DEFAULT 0")
        self._add_col_if_missing("sim_numbers", "last_module_imei", "TEXT DEFAULT ''")
        self._add_col_if_missing("sim_numbers", "last_seen_at", "TIMESTAMP")

        # Backfill last_module_imei for existing SIMs from active modules and latest SMS history
        try:
            self.db.execute(
                """UPDATE sim_numbers
                   SET last_module_imei = COALESCE((
                       SELECT m.imei FROM modules m WHERE m.current_imsi = sim_numbers.imsi LIMIT 1
                   ), last_module_imei)
                   WHERE COALESCE(last_module_imei, '') = ''"""
            )
            self.db.execute(
                """UPDATE sim_numbers
                   SET last_module_imei = COALESCE((
                       SELECT s.module_id FROM sms s
                       WHERE s.imsi = sim_numbers.imsi AND COALESCE(s.module_id, '') != ''
                       ORDER BY s.id DESC LIMIT 1
                   ), last_module_imei)
                   WHERE COALESCE(last_module_imei, '') = ''"""
            )
        except Exception:
            log.warning("Legacy SIM history could not be backfilled", exc_info=True)

        # forward_queue columns
        self._add_col_if_missing("forward_queue", "last_error", "TEXT DEFAULT ''")
        self._add_col_if_missing("forward_queue", "created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP")
        self._add_col_if_missing("forward_queue", "updated_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP")
        self._add_col_if_missing("forward_queue", "target", "TEXT DEFAULT ''")
        self.db.execute("""UPDATE forward_queue SET status='failed',updated_at=CURRENT_TIMESTAMP,
                         last_error='升级前的任务缺少原始目标，请核实当前收件人后手动重试'
                         WHERE status='pending' AND COALESCE(target,'')=''""")

    # ------------------------------------------------------------------
    # SMS operations
    # ------------------------------------------------------------------
    def save_incoming(
        self,
        modem_index: int,
        sender: str,
        body: str,
        sms_time: str,
        module_id: str = "",
        imsi: str = "",
        channels: dict[str, str] | None | tuple[()] = (),
    ) -> tuple[int, bool]:
        """Insert SMS and queue together. None marks historical SMS on first poll."""
        with self._lock, self.db:
            return self._insert_incoming(modem_index, sender, body, sms_time, module_id, imsi, channels)

    def _insert_incoming(self, modem_index, sender, body, sms_time, module_id, imsi, channels):
        row = self.db.execute(
            "SELECT id FROM sms WHERE direction='in' AND sender=? AND sms_time=? AND body=?"
            " AND COALESCE(imsi,'')=COALESCE(?, '')",
            (sender, sms_time, body, imsi),
        ).fetchone()
        if row:
            return row["id"], False
        cur = self.db.execute(
            "INSERT INTO sms (modem_index, direction, sender, body, sms_time, module_id, imsi, forwarded)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (modem_index, "in", sender, body, sms_time, module_id, imsi, int(channels is None)),
        )
        if channels:
            self._enqueue(cur.lastrowid, channels)
        return cur.lastrowid, True

    def claim_telegram_send(self, bot_id: str, update_id: int) -> bool:
        """Commit before dispatch, even if the application then exits before the next poll."""
        key = hashlib.sha256(f"telegram-send:{bot_id}:{update_id}".encode()).hexdigest()
        with self._lock, self.db:
            self.db.execute("DELETE FROM telegram_send_claims WHERE created_at < datetime('now','-7 days')")
            cur = self.db.execute("INSERT OR IGNORE INTO telegram_send_claims(key) VALUES (?)", (key,))
            return cur.rowcount == 1

    def begin_sms_submission(self, module_id: str, imsi: str, recipient: str, segments: int) -> int:
        with self._lock, self.db:
            self.db.execute("DELETE FROM sms_submissions WHERE created_at < datetime('now','-30 days')")
            cur = self.db.execute(
                "INSERT INTO sms_submissions (module_tail, imsi_tail, recipient_tail, segments) VALUES (?,?,?,?)",
                (module_id[-4:], imsi[-4:], recipient.replace(" ", "").replace("-", "")[-4:], segments),
            )
            return cur.lastrowid

    def update_sms_submission(self, submission_id: int, status: str, refs: list[int]) -> None:
        with self._lock, self.db:
            cur = self.db.execute(
                "UPDATE sms_submissions SET status=?, submitted=?, refs=? WHERE id=?",
                (status, len(refs), json.dumps(refs), submission_id),
            )
            if cur.rowcount != 1:
                raise RuntimeError("未找到短信提交记录")

    def save_outgoing(self, recipient: str, body: str, module_id: str = "", imsi: str = "",
                      *, submission_id: int | None = None) -> int:
        with self._lock, self.db:
            cur = self.db.execute(
                "INSERT INTO sms (direction, sender, body, forwarded, read, module_id, imsi)"
                " VALUES ('out',?,?,1,1,?,?)",
                (recipient, body, module_id, imsi),
            )
            if submission_id is not None:
                linked = self.db.execute(
                    "UPDATE sms_submissions SET sms_id=? WHERE id=? AND status='submitted' AND sms_id IS NULL",
                    (cur.lastrowid, submission_id),
                )
                if linked.rowcount != 1:
                    raise RuntimeError("无法关联已确认的短信提交记录")
            return cur.lastrowid

    def mark_forwarded(self, row_id: int) -> None:
        with self._lock:
            self.db.execute("UPDATE sms SET forwarded=1 WHERE id=?", (row_id,))
            self.db.commit()

    def query_sms(
        self,
        number: str = "",
        imsi: str = "",
        sender: str = "",
        keyword: str = "",
        after_id: int = 0,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict]:
        """Flexible SMS query supporting SIM/number filter, search, incremental polling, pagination."""
        with self._lock:
            where = ["1=1"]
            params: list = []

            if number:
                imsis = self.imsis_for_number(number)
                if not imsis:
                    return []
                ph = ",".join("?" * len(imsis))
                where.append(f"imsi IN ({ph})")
                params.extend(imsis)
            elif imsi:
                where.append("imsi=?")
                params.append(imsi)

            if sender:
                where.append("sender=?")
                params.append(sender)

            if keyword:
                where.append("(sender LIKE ? OR body LIKE ?)")
                like = f"%{keyword}%"
                params.extend([like, like])

            if after_id > 0:
                where.append("id > ?")
                params.append(after_id)

            sql = (
                f"SELECT * FROM sms WHERE {' AND '.join(where)}"
                " ORDER BY id DESC LIMIT ? OFFSET ?"
            )
            params.extend([min(max(int(limit), 1), 1000), max(int(offset), 0)])
            rows = self.db.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["created_at"] = _format_local_time(d.get("created_at"))
                out.append(d)
            return out

    def get_contacts_summary(self, number: str = "", imsi: str = "", keyword: str = "") -> list[dict]:
        """Return contacts grouped by sender with latest message, count, and unread count."""
        with self._lock:
            where = ["sender IS NOT NULL", "sender != ''"]
            params: list = []

            if number:
                imsis = self.imsis_for_number(number)
                if not imsis:
                    return []
                ph = ",".join("?" * len(imsis))
                where.append(f"imsi IN ({ph})")
                params.extend(imsis)
            elif imsi:
                where.append("imsi=?")
                params.append(imsi)

            if keyword:
                where.append("(sender LIKE ? OR body LIKE ?)")
                like = f"%{keyword}%"
                params.extend([like, like])

            sql = f"""
                SELECT s.sender,
                       MAX(s.id) AS last_id,
                       COUNT(*) AS total,
                       SUM(CASE WHEN s.direction='in' AND COALESCE(s.read,0)=0 THEN 1 ELSE 0 END) AS unread
                FROM sms s
                WHERE {' AND '.join(where)}
                GROUP BY s.sender
                ORDER BY last_id DESC
                LIMIT 300
            """
            rows = self.db.execute(sql, params).fetchall()
            result = []
            for r in rows:
                last_row = self.db.execute("SELECT * FROM sms WHERE id=?", (r["last_id"],)).fetchone()
                last_d = dict(last_row) if last_row else {}
                result.append(
                    {
                        "sender": r["sender"],
                        "last_id": r["last_id"],
                        "total": r["total"],
                        "unread": r["unread"] or 0,
                        "preview": (last_d.get("body") or "")[:60],
                        "last_time": last_d.get("sms_time") or _format_local_time(last_d.get("created_at")),
                        "direction": last_d.get("direction", "in"),
                        "imsi": last_d.get("imsi", ""),
                    }
                )
            return result

    def mark_read(self, number: str = "", imsi: str = "", sender: str = "") -> int:
        """Mark incoming SMS as read, scoped by optional number/imsi and/or contact sender."""
        with self._lock:
            where = ["direction='in'", "COALESCE(read,0)=0"]
            params: list = []
            if number:
                imsis = self.imsis_for_number(number)
                if not imsis:
                    return 0
                ph = ",".join("?" * len(imsis))
                where.append(f"imsi IN ({ph})")
                params.extend(imsis)
            elif imsi:
                where.append("imsi=?")
                params.append(imsi)
            if sender:
                where.append("sender=?")
                params.append(sender)
            cur = self.db.execute(f"UPDATE sms SET read=1 WHERE {' AND '.join(where)}", params)
            self.db.commit()
            return cur.rowcount

    def delete_sms(self, msg_id: int) -> int:
        with self._lock:
            cur = self.db.execute("DELETE FROM sms WHERE id=?", (msg_id,))
            self.db.commit()
            return cur.rowcount

    def delete_contact(self, sender: str, number: str = "", imsi: str = "") -> int:
        """Delete conversation with a sender, optionally scoped to a specific number/imsi."""
        with self._lock:
            where = ["sender=?"]
            params: list = [sender]
            if number:
                imsis = self.imsis_for_number(number)
                if not imsis:
                    return 0
                ph = ",".join("?" * len(imsis))
                where.append(f"imsi IN ({ph})")
                params.extend(imsis)
            elif imsi:
                where.append("imsi=?")
                params.append(imsi)
            cur = self.db.execute(f"DELETE FROM sms WHERE {' AND '.join(where)}", params)
            self.db.commit()
            return cur.rowcount

    def sms_stats(self) -> dict:
        with self._lock:
            total = self.db.execute("SELECT COUNT(*) c FROM sms").fetchone()["c"]
            unread = self.db.execute(
                "SELECT COUNT(*) c FROM sms WHERE direction='in' AND COALESCE(read,0)=0"
            ).fetchone()["c"]
            unassigned = self.db.execute(
                "SELECT COUNT(*) c FROM sms WHERE imsi='' OR imsi IS NULL"
            ).fetchone()["c"]
            return {"total": total, "unread": unread, "unassigned": unassigned}

    def sms_counts_by_imsi(self) -> dict[str, dict]:
        with self._lock:
            rows = self.db.execute(
                """SELECT COALESCE(imsi,'') AS imsi,
                          COUNT(*) AS total,
                          SUM(CASE WHEN direction='in' AND COALESCE(read,0)=0 THEN 1 ELSE 0 END) AS unread
                   FROM sms GROUP BY COALESCE(imsi,'')"""
            ).fetchall()
            return {
                r["imsi"]: {"total": r["total"], "unread": r["unread"] or 0}
                for r in rows
            }

    def export_sms(self, sender: str = "", number: str = "", imsi: str = "") -> list[dict]:
        with self._lock:
            where = ["1=1"]
            params: list = []
            if sender:
                where.append("sender=?")
                params.append(sender)
            if number:
                imsis = self.imsis_for_number(number)
                if not imsis:
                    return []
                ph = ",".join("?" * len(imsis))
                where.append(f"imsi IN ({ph})")
                params.extend(imsis)
            elif imsi:
                where.append("imsi=?")
                params.append(imsi)
            rows = self.db.execute(
                f"SELECT * FROM sms WHERE {' AND '.join(where)} ORDER BY id", params
            ).fetchall()
            messages = []
            for row in rows:
                msg = dict(row)
                msg["archive_id"] = msg["archive_id"] or f"{self._sms_source}:{msg['id']}"
                messages.append(msg)
            return messages

    def import_sms(self, msgs: list[dict]) -> int:
        with self._lock, self.db:
            imported = 0
            for m in msgs:
                if not isinstance(m, dict):
                    raise ValueError("短信记录格式错误")
                sender, body = str(m.get("sender") or ""), str(m.get("body") or "")
                sms_time = m.get("sms_time")
                direction = "out" if m.get("direction") == "out" else "in"
                imsi, module_id = str(m.get("imsi") or ""), str(m.get("module_id") or "")
                created = m.get("created_at") or None
                if any(value is not None and not isinstance(value, str) for value in (created, sms_time)):
                    raise ValueError("短信时间格式错误")
                if m.get("modem_index") is not None and not isinstance(m["modem_index"], int):
                    raise ValueError("短信索引格式错误")
                key = str(m.get("archive_id") or "")
                if key:
                    prefix, _, source_id = key.partition(":")
                    if prefix == self._sms_source and self.db.execute(
                        "SELECT 1 FROM sms WHERE id=? AND archive_id IS NULL", (source_id,)
                    ).fetchone():
                        continue
                else:
                    # v1.16.0 archives have the source row ID but no instance UUID.
                    identity = (m.get("id"), direction, sender, body, sms_time, imsi, module_id, created)
                    if self.db.execute(
                        """SELECT 1 FROM sms WHERE id=? AND direction=? AND sender=? AND body=?
                           AND sms_time IS ? AND imsi=? AND module_id=? AND created_at IS ?""",
                        identity,
                    ).fetchone():
                        continue
                    key = "legacy:" + hashlib.sha256(json.dumps(identity).encode()).hexdigest()
                cur = self.db.execute(
                    """INSERT OR IGNORE INTO sms
                       (archive_id, direction, sender, body, sms_time, forwarded, read, module_id, imsi,
                        created_at, modem_index) VALUES (?,?,?,?,?,?,?,?,?,COALESCE(?,CURRENT_TIMESTAMP),?)""",
                    (key, direction, sender, body, sms_time, int(bool(m.get("forwarded", 1))),
                     int(bool(m.get("read", 1))), module_id, imsi, created, m.get("modem_index")),
                )
                imported += cur.rowcount
            return imported

    # ------------------------------------------------------------------
    # Persistent multipart SMS reassembly buffer
    # ------------------------------------------------------------------
    def concat_add_part(
        self, module_id: str, imsi: str, sender: str, ref: int, total: int, seq: int, body: str, sms_time: str
    ) -> bool:
        """Only acknowledge parts that are durably stored or exact duplicates."""
        if not module_id or not imsi or not 1 <= seq <= total <= 255:
            return False
        key = (module_id, imsi, sender, ref, total)
        now = time.time()
        with self._lock, self.db:
            rows = self.db.execute(
                """SELECT batch,seq,body,sms_time,first_seen FROM concat_buf
                   WHERE module_id=? AND imsi=? AND sender=? AND ref=? AND total=?
                   ORDER BY batch DESC, first_seen""", key,
            ).fetchall()
            if any(r["seq"] == seq and r["sms_time"] == sms_time and r["body"] == body for r in rows):
                return True
            batch = 0
            if rows:
                # A reference is only unique for a short time. Use SCTS even when
                # several old messages are first polled together after a restart.
                anchor = rows[0]
                batch = anchor["batch"]
                elapsed = now - anchor["first_seen"]
                try:
                    dt = datetime.fromisoformat(sms_time) - datetime.fromisoformat(anchor["sms_time"])
                    elapsed = max(elapsed, abs(dt.total_seconds()))
                except (TypeError, ValueError):
                    pass
                if elapsed > 900:
                    batch += 1
                elif any(r["batch"] == batch and r["seq"] == seq for r in rows):
                    return False  # ambiguous reference reuse, retain original on SIM
            self.db.execute(
                """INSERT INTO concat_buf
                   (module_id,imsi,sender,ref,total,seq,body,sms_time,first_seen,batch)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""", (*key, seq, body, sms_time, now, batch),
            )
            return True

    def _ready_parts(self, module_id, expire_sec):
        now = time.time()
        groups = self.db.execute(
            """SELECT imsi,sender,ref,total,batch,MIN(first_seen) AS first_seen, MIN(sms_time) AS sms_time
               FROM concat_buf WHERE module_id=? AND COALESCE(imsi,'')!=''
               GROUP BY imsi,sender,ref,total,batch""", (module_id,),
        ).fetchall()
        for g in groups:
            key = (module_id, g["imsi"], g["sender"], g["ref"], g["total"], g["batch"])
            rows = self.db.execute(
                """SELECT seq,body FROM concat_buf
                   WHERE module_id=? AND imsi=? AND sender=? AND ref=? AND total=? AND batch=?
                   ORDER BY seq""", key,
            ).fetchall()
            complete = [r["seq"] for r in rows] == list(range(1, g["total"] + 1))
            if not complete and now - g["first_seen"] <= expire_sec:
                continue
            body = "".join(r["body"] for r in rows)
            if not complete:
                body += f" [分片不完整 {len(rows)}/{g['total']}]"
            yield key, {"sender": g["sender"], "body": body, "sms_time": g["sms_time"] or "",
                        "imsi": g["imsi"], "complete": complete}

    def concat_flush(self, module_id: str, targets, primed: bool, expire_sec: int = 86400) -> int:
        """Commit message, queue and removal together. Route by the original card."""
        count = 0
        with self._lock, self.db:
            for key, msg in self._ready_parts(module_id, expire_sec):
                channels = targets(imsi=msg["imsi"], module_id=module_id) if primed else None
                _, added = self._insert_incoming(
                    -1, msg["sender"], msg["body"], msg["sms_time"], module_id, msg["imsi"], channels,
                )
                count += int(added)
                self.db.execute(
                    """DELETE FROM concat_buf
                       WHERE module_id=? AND imsi=? AND sender=? AND ref=? AND total=? AND batch=?""", key,
                )
        return count

    def concat_pop_ready(self, module_id: str, expire_sec: int = 86400) -> list[dict]:
        """Compatibility API. Persist before consuming, even if the caller exits early."""
        with self._lock:
            messages = [msg for _, msg in self._ready_parts(module_id, expire_sec)]
            self.concat_flush(module_id, lambda **kw: {}, True, expire_sec)
            return messages

    # ------------------------------------------------------------------
    # Forward queue (fixed dead-letter semantics)
    # ------------------------------------------------------------------
    def _enqueue(self, sms_id, channels):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        for ch in channels:
            target = channels[ch] if isinstance(channels, dict) else ""
            self.db.execute(
                "INSERT INTO forward_queue (sms_id, channel, status, next_retry, target, created_at, updated_at)"
                " VALUES (?,?,'pending',?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP) ON CONFLICT DO NOTHING",
                (sms_id, ch, now, target),
            )

    def queue_forward(self, sms_id: int, channels: list[str] | dict[str, str]) -> None:
        with self._lock, self.db:
            self._enqueue(sms_id, channels)

    def get_due_forwards(self, limit: int = 50) -> list[dict]:
        """Only pick status='pending' whose next_retry <= now (failed = dead-letter)."""
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            cur = self.db.execute(
                """SELECT q.*, s.sender, s.body, s.sms_time, s.imsi, s.module_id
                   FROM forward_queue q
                   JOIN sms s ON s.id = q.sms_id
                   WHERE q.status = 'pending' AND q.next_retry <= ?
                   ORDER BY q.id LIMIT ?""",
                (now, limit),
            )
            return [dict(r) for r in cur.fetchall()]

    def mark_forward_sent(self, qid: int) -> None:
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            self.db.execute(
                "UPDATE forward_queue SET status='sent', last_error='', updated_at=? WHERE id=?",
                (now, qid),
            )
            self.db.commit()

    def mark_forward_retry_or_fail(self, qid: int, attempts: int, error_msg: str = "") -> bool:
        """Three attempts total: retry after 60 s and 300 s, then mark 'failed'.
        Returns True if transitioned to final 'failed' state."""
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        backoff = (60, 300)
        with self._lock:
            if attempts >= 3 or error_msg.startswith("投递已暂停"):
                self.db.execute(
                    "UPDATE forward_queue SET status='failed', attempts=?, last_error=?, updated_at=?"
                    " WHERE id=?",
                    (attempts, error_msg[:300], now, qid),
                )
                self.db.commit()
                return True
            nxt = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() + backoff[max(0, attempts - 1)]))
            self.db.execute(
                "UPDATE forward_queue SET status='pending', attempts=?, next_retry=?, last_error=?, updated_at=?"
                " WHERE id=?",
                (attempts, nxt, error_msg[:300], now, qid),
            )
            self.db.commit()
            return False

    def retry_forward(self, qid: int, targets=None) -> bool:
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock, self.db:
            target = None
            if targets is not None:
                row = self.db.execute(
                    """SELECT q.channel,s.imsi,s.module_id FROM forward_queue q JOIN sms s ON s.id=q.sms_id
                       WHERE q.id=? AND q.status='failed'""", (qid,),
                ).fetchone()
                if not row or not row["imsi"]:
                    return False
                target = targets(imsi=row["imsi"], module_id=row["module_id"]).get(row["channel"])
                if not target:
                    return False
            cur = self.db.execute(
                "UPDATE forward_queue SET status='pending', attempts=0, next_retry=?, last_error='',"
                " updated_at=?, target=COALESCE(?,target)"
                " WHERE id=?",
                (now, now, target, qid),
            )
            return cur.rowcount > 0

    def list_forward_queue(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                """SELECT q.id,q.sms_id,q.channel,q.status,q.attempts,q.next_retry,q.last_error,
                          q.created_at,q.updated_at,s.sender,substr(s.body, 1, 80) AS body_preview,s.imsi
                   FROM forward_queue q
                   LEFT JOIN sms s ON s.id = q.sms_id
                   ORDER BY q.id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Modules registry
    # ------------------------------------------------------------------
    def upsert_module(
        self,
        imei: str,
        alias: str = "",
        port: str = "",
        by_path: str = "",
        usb_path: str = "",
        qmi_dev: str | None = None,
        wwan_iface: str | None = None,
        profile: str = "EC20",
        model: str = "",
        enabled: int | None = None,
    ) -> None:
        if not imei:
            return
        with self._lock:
            existing = self.db.execute("SELECT * FROM modules WHERE imei=?", (imei,)).fetchone()
            if existing:
                new_alias = alias or existing["alias"] or f"{model or profile}-{imei[-4:]}"
                new_enabled = existing["enabled"] if enabled is None else (1 if enabled else 0)
                self.db.execute(
                    """UPDATE modules
                       SET alias=?, port=?, by_path=?, usb_path=?, qmi_dev=?, wwan_iface=?,
                           profile=?, model=?, enabled=?, last_seen=CURRENT_TIMESTAMP
                       WHERE imei=?""",
                    (
                        new_alias,
                        port or existing["port"],
                        by_path or existing["by_path"],
                        usb_path or existing["usb_path"],
                        existing["qmi_dev"] if qmi_dev is None else qmi_dev,
                        existing["wwan_iface"] if wwan_iface is None else wwan_iface,
                        profile or existing["profile"],
                        model or existing["model"],
                        new_enabled,
                        imei,
                    ),
                )
            else:
                final_alias = alias or f"{model or profile}-{imei[-4:]}"
                self.db.execute(
                    """INSERT INTO modules
                       (imei, alias, port, by_path, usb_path, qmi_dev, wwan_iface, profile, model, enabled,last_seen)
                       VALUES (?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
                    (
                        imei,
                        final_alias,
                        port,
                        by_path,
                        usb_path,
                        qmi_dev or "",
                        wwan_iface or "",
                        profile,
                        model,
                        1 if (enabled is None or enabled) else 0,
                    ),
                )
            self.db.commit()

    def get_modules(self, only_enabled: bool = False) -> list[dict]:
        with self._lock:
            q = "SELECT * FROM modules"
            if only_enabled:
                q += " WHERE enabled=1"
            q += " ORDER BY added_at"
            return [dict(r) for r in self.db.execute(q).fetchall()]

    def get_module(self, imei: str) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT * FROM modules WHERE imei=?", (imei,)).fetchone()
            return dict(r) if r else None

    def set_module_enabled(self, imei: str, enabled: bool) -> None:
        with self._lock:
            self.db.execute("UPDATE modules SET enabled=? WHERE imei=?", (1 if enabled else 0, imei))
            self.db.commit()

    def set_module_alias(self, imei: str, alias: str) -> None:
        with self._lock:
            self.db.execute("UPDATE modules SET alias=? WHERE imei=?", (alias.strip(), imei))
            self.db.commit()

    def set_module_sim(self, imei: str, imsi: str, iccid: str = "") -> None:
        imsi_s = (imsi or "").strip()
        iccid_s = (iccid or "").strip()
        with self._lock:
            if imsi_s:
                # An IMSI can only physically sit in one module at a time (handles SIM swaps cleanly)
                self.db.execute(
                    "UPDATE modules SET current_imsi='', current_iccid='' WHERE imei!=? AND current_imsi=?",
                    (imei, imsi_s),
                )
            self.db.execute(
                "UPDATE modules SET current_imsi=?, current_iccid=?, last_seen=CURRENT_TIMESTAMP WHERE imei=?",
                (imsi_s, iccid_s, imei),
            )
            self.db.commit()

    def clear_module_binding(self, imei: str) -> None:
        with self._lock:
            self.db.execute(
                "UPDATE modules SET port='', by_path='', usb_path='', qmi_dev='', wwan_iface='' WHERE imei=?",
                (imei,),
            )
            self.db.commit()

    def delete_module(self, imei: str) -> None:
        with self._lock:
            self.db.execute("DELETE FROM modules WHERE imei=?", (imei,))
            self.db.commit()

    # ------------------------------------------------------------------
    # SIM numbers (IMSI-centric, eSIM-friendly)
    # ------------------------------------------------------------------
    def get_sim_numbers(self) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT imsi, number, alias, iccid, eid, profile_name, carrier, is_esim,"
                " last_module_imei, last_seen_at, updated_at"
                " FROM sim_numbers ORDER BY COALESCE(last_seen_at, updated_at) DESC, number='', number, imsi"
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["is_esim"] = bool(d.get("is_esim"))
                d["last_module_imei"] = d.get("last_module_imei") or ""
                d["last_seen_at"] = _format_local_time(d.get("last_seen_at"))
                out.append(d)
            return out

    def ensure_sim_number(
        self,
        imsi: str,
        iccid: str = "",
        eid: str = "",
        profile_name: str = "",
        auto_number: str = "",
        carrier: str = "",
        is_esim: bool | None = None,
        module_imei: str = "",
    ) -> dict | None:
        if not imsi:
            return None
        auto_num = (auto_number or "").strip()
        carrier_s = (carrier or "").strip()
        mod_s = (module_imei or "").strip()
        with self._lock:
            old = self.db.execute("SELECT * FROM sim_numbers WHERE imsi=?", (imsi,)).fetchone()
            if old and ((eid and old["eid"] and old["eid"] != eid)
                        or (iccid and old["iccid"] and old["iccid"] != iccid)):
                log.warning("Ignoring conflicting automatic SIM identity update")
                return dict(old)
            self.db.execute("INSERT OR IGNORE INTO sim_numbers (imsi) VALUES (?)", (imsi,))
            if iccid or eid or profile_name or auto_num or carrier_s or mod_s or is_esim is not None:
                esim_flag = -1 if is_esim is None else (1 if is_esim else 0)
                self.db.execute(
                    """UPDATE sim_numbers
                       SET iccid = CASE WHEN ?!='' THEN ? ELSE iccid END,
                           eid = CASE WHEN ?!='' THEN ? ELSE eid END,
                           profile_name = CASE WHEN ?!='' THEN ? ELSE profile_name END,
                           carrier = CASE WHEN ?!='' THEN ? ELSE carrier END,
                           is_esim = CASE WHEN ?>0 THEN 1 WHEN ?=0 AND COALESCE(is_esim,0)=0 THEN 0 ELSE is_esim END,
                           number = CASE WHEN COALESCE(number,'')='' AND ?!='' THEN ? ELSE number END,
                           last_module_imei = CASE WHEN ?!='' THEN ? ELSE last_module_imei END,
                           last_seen_at = CASE WHEN ?!='' THEN CURRENT_TIMESTAMP ELSE last_seen_at END
                       WHERE imsi=?""",
                    (
                        iccid, iccid,
                        eid, eid,
                        profile_name, profile_name,
                        carrier_s, carrier_s,
                        esim_flag, esim_flag,
                        auto_num, auto_num,
                        mod_s, mod_s,
                        mod_s,
                        imsi,
                    ),
                )
            self.db.commit()
            r = self.db.execute("SELECT * FROM sim_numbers WHERE imsi=?", (imsi,)).fetchone()
            return dict(r) if r else None

    def upsert_sim_number(
        self,
        imsi: str,
        number: str = "",
        alias: str = "",
        is_esim: bool | None = None,
        profile_name: str | None = None,
        carrier: str | None = None,
        module_imei: str | None = None,
    ) -> None:
        imsi_s = imsi.strip()
        with self._lock:
            self.db.execute(
                """INSERT INTO sim_numbers (imsi, number, alias, updated_at)
                   VALUES (?,?,?,CURRENT_TIMESTAMP)
                   ON CONFLICT(imsi) DO UPDATE SET
                     number=excluded.number, alias=excluded.alias, updated_at=CURRENT_TIMESTAMP""",
                (imsi_s, number.strip(), alias.strip()),
            )
            if is_esim is not None:
                self.db.execute("UPDATE sim_numbers SET is_esim=? WHERE imsi=?", (1 if is_esim else 0, imsi_s))
            if profile_name is not None:
                self.db.execute("UPDATE sim_numbers SET profile_name=? WHERE imsi=?", (profile_name.strip(), imsi_s))
            if module_imei is not None and module_imei.strip():
                self.db.execute(
                    "UPDATE sim_numbers SET last_module_imei=?, last_seen_at=CURRENT_TIMESTAMP WHERE imsi=?",
                    (module_imei.strip(), imsi_s),
                )
            if carrier is not None:
                self.db.execute("UPDATE sim_numbers SET carrier=? WHERE imsi=?", (carrier.strip(), imsi.strip()))
            self.db.commit()

    def delete_sim_number(self, imsi: str) -> bool:
        with self._lock:
            cur = self.db.execute("DELETE FROM sim_numbers WHERE imsi=?", (imsi.strip(),))
            self.db.commit()
            return cur.rowcount > 0

    def delete_sim_by_iccid(self, iccid: str, eid: str = "", module_imei: str = "") -> dict:
        """Remove one verified mapping only. Never delete SMS or clear a different live card."""
        iccid, eid = (iccid or "").strip(), (eid or "").strip()
        none = {"deleted_sims": 0, "imsis": []}
        if not 18 <= len(iccid) <= 22 or not iccid.isascii() or not iccid.isdigit():
            return none
        with self._lock, self.db:
            rows = self.db.execute("SELECT * FROM sim_numbers WHERE iccid=?", (iccid,)).fetchall()
            if not rows and len(iccid) == 19 and module_imei and eid:
                # A caller that verified the card and ruled out sibling profiles
                # may opt into the historical AT+QCCID extra digit convention.
                rows = self.db.execute(
                    "SELECT * FROM sim_numbers WHERE length(iccid)=20 AND substr(iccid,1,19)=?", (iccid,),
                ).fetchall()
                if (len(rows) != 1 or not rows[0]["is_esim"] or not rows[0]["iccid"].isdigit()
                        or rows[0]["last_module_imei"] != module_imei):
                    return none
            if eid:
                rows = [r for r in rows if not r["eid"] or r["eid"] == eid]
            if len(rows) != 1 or not rows[0]["imsi"]:
                return none
            row = rows[0]
            if eid and not row["eid"] and (not module_imei or row["last_module_imei"] != module_imei):
                return none
            self.db.execute("DELETE FROM sim_numbers WHERE imsi=?", (row["imsi"],))
            self.db.execute(
                """UPDATE modules SET current_imsi='', current_iccid=''
                   WHERE current_imsi=? AND current_iccid IN (?,?)""", (row["imsi"], row["iccid"], iccid),
            )
            return {"deleted_sims": 1, "imsis": [row["imsi"]]}

    def get_sim_label(self, imsi: str) -> str:
        """Human-friendly label for push notifications: e.g. '13800138000 (主卡)' or IMSI tail."""
        if not imsi:
            return "未知卡"
        with self._lock:
            r = self.db.execute(
                "SELECT number, alias, profile_name FROM sim_numbers WHERE imsi=?", (imsi,)
            ).fetchone()
            if not r:
                return f"SIM-{imsi[-6:]}"
            num = (r["number"] or "").strip()
            alias = (r["alias"] or r["profile_name"] or "").strip()
            if num and alias:
                return f"{num} ({alias})"
            return num or alias or f"SIM-{imsi[-6:]}"

    def imsis_for_number(self, number: str) -> list[str]:
        with self._lock:
            rows = self.db.execute("SELECT imsi FROM sim_numbers WHERE number=?", (number,)).fetchall()
            return [r["imsi"] for r in rows]

    def assign_unassigned_sms(self, imsi: str) -> int:
        with self._lock:
            cur = self.db.execute("UPDATE sms SET imsi=? WHERE imsi='' OR imsi IS NULL", (imsi,))
            self.db.commit()
            return cur.rowcount

    # ------------------------------------------------------------------
    # Alerts log
    # ------------------------------------------------------------------
    def record_alert(self, module_id: str, event_type: str, message: str) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO alert_log (module_id, event_type, message) VALUES (?,?,?)",
                (module_id, event_type, message),
            )
            self.db.commit()

    def list_alerts(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM alert_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["created_at"] = _format_local_time(d.get("created_at"))
                out.append(d)
            return out

    # ------------------------------------------------------------------
    # Users (RBAC: ordinary viewer accounts managed by admin)
    # ------------------------------------------------------------------
    def list_users(self) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT id, username, role, note, enabled, created_at, last_login FROM users ORDER BY id"
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["enabled"] = bool(d.get("enabled", 1))
                d["created_at"] = _format_local_time(d.get("created_at"))
                d["last_login"] = _format_local_time(d.get("last_login"))
                out.append(d)
            return out

    def get_user_by_username(self, username: str) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT * FROM users WHERE username=?", (username.strip(),)).fetchone()
            if not r:
                return None
            d = dict(r)
            d["enabled"] = bool(d.get("enabled", 1))
            return d

    def create_user(self, username: str, password_hash: str, role: str = "viewer", note: str = "") -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO users (username, password, role, note, enabled) VALUES (?,?,?,?,1)",
                (username.strip(), password_hash, role, note.strip()),
            )
            self.db.commit()
            return cur.lastrowid

    def update_user_password(self, username: str, password_hash: str) -> bool:
        with self._lock:
            cur = self.db.execute("UPDATE users SET password=? WHERE username=?", (password_hash, username.strip()))
            self.db.commit()
            return cur.rowcount > 0

    def set_user_enabled(self, user_id: int, enabled: bool) -> bool:
        with self._lock:
            cur = self.db.execute("UPDATE users SET enabled=? WHERE id=?", (1 if enabled else 0, user_id))
            self.db.commit()
            return cur.rowcount > 0

    def update_user_by_id(self, user_id: int, password_hash: str | None = None, note: str | None = None) -> bool:
        with self._lock:
            if password_hash is not None:
                self.db.execute("UPDATE users SET password=? WHERE id=?", (password_hash, user_id))
            if note is not None:
                self.db.execute("UPDATE users SET note=? WHERE id=?", (note.strip(), user_id))
            self.db.commit()
            return True

    def touch_user_login(self, username: str) -> None:
        with self._lock:
            self.db.execute("UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE username=?", (username.strip(),))
            self.db.commit()

    def delete_user(self, user_id: int) -> bool:
        with self._lock:
            cur = self.db.execute("DELETE FROM users WHERE id=?", (user_id,))
            self.db.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Cellular traffic accounting (per-dial session & monthly totals)
    # ------------------------------------------------------------------
    def traffic_start_session(self, imei: str, iface: str) -> int:
        month = time.strftime("%Y-%m")
        with self._lock:
            # Close any stale active session for this module first
            self.db.execute(
                "UPDATE cellular_traffic SET active=0, ended_at=COALESCE(ended_at, CURRENT_TIMESTAMP)"
                " WHERE imei=? AND active=1",
                (imei,),
            )
            cur = self.db.execute(
                "INSERT INTO cellular_traffic (imei, iface, month, rx_bytes, tx_bytes, active, last_rx,last_tx)"
                " VALUES (?,?,?,0,0,1,0,0)",
                (imei, iface, month),
            )
            self.db.commit()
            return cur.lastrowid

    def _traffic_sample(self, session_id: int, rx_bytes: int, tx_bytes: int) -> None:
        old = self.db.execute(
            "SELECT last_rx,last_tx FROM cellular_traffic WHERE id=? AND active=1", (session_id,),
        ).fetchone()
        if old is None:
            return
        rx, tx = max(0, int(rx_bytes)), max(0, int(tx_bytes))
        # A reset of one interface counter must not erase previous usage.
        last_rx, last_tx = old["last_rx"] or 0, old["last_tx"] or 0
        drx = rx - last_rx if rx >= last_rx else rx
        dtx = tx - last_tx if tx >= last_tx else tx
        self.db.execute(
            """UPDATE cellular_traffic SET last_rx=?,last_tx=?,rx_bytes=rx_bytes+?,tx_bytes=tx_bytes+?
               WHERE id=?""", (rx, tx, drx, dtx, session_id),
        )
        self.db.execute(
            """INSERT INTO traffic_daily(session_id,day,rx_bytes,tx_bytes) VALUES(?,?,?,?)
               ON CONFLICT(session_id,day) DO UPDATE SET rx_bytes=rx_bytes+excluded.rx_bytes,
               tx_bytes=tx_bytes+excluded.tx_bytes""", (session_id, time.strftime("%Y-%m-%d"), drx, dtx),
        )

    def traffic_update_session(self, session_id: int, rx_bytes: int, tx_bytes: int) -> None:
        with self._lock, self.db:
            self._traffic_sample(session_id, rx_bytes, tx_bytes)

    def traffic_end_session(self, session_id: int, rx_bytes: int | None = None, tx_bytes: int | None = None) -> None:
        with self._lock, self.db:
            if rx_bytes is not None and tx_bytes is not None:
                self._traffic_sample(session_id, rx_bytes, tx_bytes)
            self.db.execute(
                "UPDATE cellular_traffic SET active=0, ended_at=CURRENT_TIMESTAMP WHERE id=? AND active=1",
                (session_id,),
            )

    def traffic_summary(self, imei: str) -> dict:
        month = time.strftime("%Y-%m")
        with self._lock:
            mr = self.db.execute(
                """SELECT COALESCE(SUM(d.rx_bytes),0) AS rx, COALESCE(SUM(d.tx_bytes),0) AS tx
                   FROM traffic_daily d JOIN cellular_traffic t ON t.id=d.session_id
                   WHERE t.imei=? AND substr(d.day,1,7)=?""",
                (imei, month),
            ).fetchone()
            last = self.db.execute(
                "SELECT id, rx_bytes, tx_bytes, active, started_at, ended_at"
                " FROM cellular_traffic WHERE imei=? ORDER BY id DESC LIMIT 1",
                (imei,),
            ).fetchone()
            month_rx = int(mr["rx"]) if mr else 0
            month_tx = int(mr["tx"]) if mr else 0
            last_rx = int(last["rx_bytes"]) if last else 0
            last_tx = int(last["tx_bytes"]) if last else 0
            return {
                "month": month,
                "month_rx": month_rx,
                "month_tx": month_tx,
                "month_total": month_rx + month_tx,
                "last_rx": last_rx,
                "last_tx": last_tx,
                "last_total": last_rx + last_tx,
                "last_active": bool(last["active"]) if last else False,
            }

    @staticmethod
    def _traffic_cutoff_month(keep_months: int = 12) -> str:
        t = time.localtime()
        total = t.tm_year * 12 + (t.tm_mon - 1) - max(0, keep_months - 1)
        y, m0 = divmod(total, 12)
        return f"{y:04d}-{m0 + 1:02d}"

    def traffic_prune_old(self, keep_months: int = 12) -> None:
        cutoff = self._traffic_cutoff_month(keep_months)
        with self._lock:
            self.db.execute("DELETE FROM traffic_daily WHERE day < ?", (cutoff,))
            self.db.execute(
                """DELETE FROM cellular_traffic WHERE month < ? AND active=0 AND NOT EXISTS
                   (SELECT 1 FROM traffic_daily d WHERE d.session_id=cellular_traffic.id)""", (cutoff,),
            )
            self.db.commit()

    def traffic_clear(self, imei: str) -> int:
        with self._lock:
            self.db.execute(
                "DELETE FROM traffic_daily WHERE session_id IN (SELECT id FROM cellular_traffic WHERE imei=?)",
                (imei,),
            )
            cur = self.db.execute("DELETE FROM cellular_traffic WHERE imei=?", (imei,))
            self.db.commit()
            return cur.rowcount

    def traffic_history(self, imei: str, limit: int = 400) -> dict:
        self.traffic_prune_old(12)
        cutoff = self._traffic_cutoff_month(12)
        with self._lock:
            sess_rows = self.db.execute(
                "SELECT id, iface, month, started_at, ended_at, rx_bytes, tx_bytes, active"
                " FROM cellular_traffic WHERE imei=? ORDER BY id DESC LIMIT ?",
                (imei, limit),
            ).fetchall()
            sessions = []
            for r in sess_rows:
                d = dict(r)
                d["started_at"] = _format_local_time(d.get("started_at"))
                d["ended_at"] = _format_local_time(d.get("ended_at"))
                d["total_bytes"] = int(d.get("rx_bytes") or 0) + int(d.get("tx_bytes") or 0)
                d["active"] = bool(d.get("active"))
                sessions.append(d)

            daily = [dict(row) for row in self.db.execute(
                """SELECT d.day AS date, COUNT(*) AS sessions, SUM(d.rx_bytes) AS rx_bytes,
                          SUM(d.tx_bytes) AS tx_bytes, SUM(d.rx_bytes+d.tx_bytes) AS total_bytes
                   FROM traffic_daily d JOIN cellular_traffic t ON t.id=d.session_id
                   WHERE t.imei=? AND d.day>=? GROUP BY d.day ORDER BY d.day DESC""", (imei, cutoff),
            )]
            mon_rows = self.db.execute(
                """SELECT substr(d.day,1,7) AS month, COUNT(DISTINCT d.session_id) AS sessions,
                          SUM(d.rx_bytes) AS rx_bytes, SUM(d.tx_bytes) AS tx_bytes
                   FROM traffic_daily d JOIN cellular_traffic t ON t.id=d.session_id
                   WHERE t.imei=? AND d.day>=? GROUP BY substr(d.day,1,7) ORDER BY 1 DESC LIMIT 12""",
                (imei, cutoff),
            ).fetchall()
            monthly = []
            for r in mon_rows:
                d = dict(r)
                d["total_bytes"] = int(d["rx_bytes"]) + int(d["tx_bytes"])
                monthly.append(d)
            return {"sessions": sessions, "daily": daily, "monthly": monthly}

    # ------------------------------------------------------------------
    # KV
    # ------------------------------------------------------------------
    def get_kv(self, k: str, default: str = "") -> str:
        with self._lock:
            r = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
            return r["v"] if r else default

    def set_kv(self, k: str, v: str) -> None:
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)", (k, v))
            self.db.commit()
