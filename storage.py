"""SCC-plus SQLite storage layer.

Features:
  - WAL mode + busy_timeout + thread-safe RLock for single-process concurrency.
  - 100% forward-compatible migration from legacy SCC-lite databases (scc-lite.db).
  - Persistent multipart SMS reassembly buffer (survives restarts).
  - Fixed forward_queue retry semantics (failed items do NOT infinite-loop).
  - Alert history & cooldown tracking.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time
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
    UNIQUE(module_id, sender, ref, seq)
);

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
            self._migrate()
            self.db.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self.db.close()
            except Exception:
                pass

    def _add_col_if_missing(self, table: str, col: str, col_def: str) -> None:
        cols = {r["name"] for r in self.db.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in cols:
            self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")
            log.info("DB migrated: added %s.%s", table, col)

    def _migrate(self) -> None:
        """Idempotent migration for legacy scc-lite.db databases."""
        # sms columns
        self._add_col_if_missing("sms", "module_id", "TEXT DEFAULT ''")
        self._add_col_if_missing("sms", "read", "INTEGER DEFAULT 0")
        self._add_col_if_missing("sms", "imsi", "TEXT DEFAULT ''")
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
            self.db.commit()
        except Exception:
            pass

        # forward_queue columns
        self._add_col_if_missing("forward_queue", "last_error", "TEXT DEFAULT ''")
        self._add_col_if_missing("forward_queue", "updated_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP")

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
    ) -> tuple[int, bool]:
        """Insert incoming SMS if not duplicate. Returns (row_id, is_new)."""
        with self._lock:
            cur = self.db.execute(
                "SELECT id FROM sms WHERE direction='in' AND sender=? AND sms_time=? AND body=?"
                " AND COALESCE(imsi,'')=COALESCE(?, '')",
                (sender, sms_time, body, imsi),
            )
            row = cur.fetchone()
            if row:
                return row["id"], False
            cur = self.db.execute(
                "INSERT INTO sms (modem_index, direction, sender, body, sms_time, module_id, imsi)"
                " VALUES (?,?,?,?,?,?,?)",
                (modem_index, "in", sender, body, sms_time, module_id, imsi),
            )
            self.db.commit()
            return cur.lastrowid, True

    def save_outgoing(self, recipient: str, body: str, module_id: str = "", imsi: str = "") -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO sms (direction, sender, body, forwarded, read, module_id, imsi)"
                " VALUES ('out',?,?,1,1,?,?)",
                (recipient, body, module_id, imsi),
            )
            self.db.commit()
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
            return [dict(r) for r in rows]

    def import_sms(self, msgs: list[dict]) -> int:
        with self._lock:
            imported = 0
            for m in msgs:
                sender = str(m.get("sender", ""))
                body = str(m.get("body", ""))
                sms_time = str(m.get("sms_time", ""))
                direction = m.get("direction", "in")
                if direction not in ("in", "out"):
                    direction = "in"
                imsi = str(m.get("imsi", "") or "")
                module_id = str(m.get("module_id", "") or "")
                cur = self.db.execute(
                    "SELECT id FROM sms WHERE direction=? AND sender=? AND sms_time=? AND body=?"
                    " AND COALESCE(imsi,'')=COALESCE(?, '')",
                    (direction, sender, sms_time, body, imsi),
                )
                if cur.fetchone():
                    continue
                self.db.execute(
                    "INSERT INTO sms (direction, sender, body, sms_time, forwarded, read, module_id, imsi)"
                    " VALUES (?,?,?,?,1,1,?,?)",
                    (direction, sender, body, sms_time, module_id, imsi),
                )
                imported += 1
            self.db.commit()
            return imported

    # ------------------------------------------------------------------
    # Persistent multipart SMS reassembly buffer
    # ------------------------------------------------------------------
    def concat_add_part(
        self, module_id: str, imsi: str, sender: str, ref: int, total: int, seq: int, body: str, sms_time: str
    ) -> None:
        with self._lock:
            self.db.execute(
                """INSERT OR IGNORE INTO concat_buf
                   (module_id, imsi, sender, ref, total, seq, body, sms_time, first_seen)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (module_id, imsi, sender, ref, total, seq, body, sms_time, time.time()),
            )
            self.db.commit()

    def concat_pop_ready(self, module_id: str, expire_sec: int = 86400) -> list[dict]:
        """Return completed or expired multipart messages and remove them from buffer."""
        now = time.time()
        ready = []
        with self._lock:
            groups = self.db.execute(
                """SELECT sender, ref, MAX(total) AS total, MIN(first_seen) AS first_seen,
                          MIN(sms_time) AS sms_time, MAX(imsi) AS imsi
                   FROM concat_buf WHERE module_id=?
                   GROUP BY sender, ref""",
                (module_id,),
            ).fetchall()
            for g in groups:
                parts = self.db.execute(
                    "SELECT seq, body FROM concat_buf WHERE module_id=? AND sender=? AND ref=? ORDER BY seq",
                    (module_id, g["sender"], g["ref"]),
                ).fetchall()
                part_map = {p["seq"]: p["body"] for p in parts}
                total = g["total"]
                complete = len(part_map) == total and all(s in part_map for s in range(1, total + 1))
                expired = (now - g["first_seen"]) > expire_sec
                if not (complete or expired):
                    continue
                if complete:
                    full_body = "".join(part_map[s] for s in range(1, total + 1))
                else:
                    seqs = sorted(part_map.keys())
                    full_body = "".join(part_map[s] for s in seqs) + f" [分片不完整 {len(seqs)}/{total}]"
                ready.append(
                    {
                        "sender": g["sender"],
                        "body": full_body,
                        "sms_time": g["sms_time"] or "",
                        "imsi": g["imsi"] or "",
                        "complete": complete,
                    }
                )
                self.db.execute(
                    "DELETE FROM concat_buf WHERE module_id=? AND sender=? AND ref=?",
                    (module_id, g["sender"], g["ref"]),
                )
            if ready:
                self.db.commit()
        return ready

    # ------------------------------------------------------------------
    # Forward queue (fixed dead-letter semantics)
    # ------------------------------------------------------------------
    def queue_forward(self, sms_id: int, channels: list[str]) -> None:
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            for ch in channels:
                self.db.execute(
                    "INSERT OR IGNORE INTO forward_queue (sms_id, channel, status, next_retry)"
                    " VALUES (?,?,'pending',?)",
                    (sms_id, ch, now),
                )
            self.db.commit()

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
        """Backoff 60s -> 300s -> 900s; after 3 attempts mark dead-letter 'failed'.
        Returns True if transitioned to final 'failed' state."""
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        backoff = [60, 300, 900]
        with self._lock:
            if attempts >= 3:
                self.db.execute(
                    "UPDATE forward_queue SET status='failed', attempts=?, last_error=?, updated_at=?"
                    " WHERE id=?",
                    (attempts, error_msg[:300], now, qid),
                )
                self.db.commit()
                return True
            nxt = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() + backoff[attempts]))
            self.db.execute(
                "UPDATE forward_queue SET status='pending', attempts=?, next_retry=?, last_error=?, updated_at=?"
                " WHERE id=?",
                (attempts, nxt, error_msg[:300], now, qid),
            )
            self.db.commit()
            return False

    def retry_forward(self, qid: int) -> None:
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            self.db.execute(
                "UPDATE forward_queue SET status='pending', attempts=0, next_retry=?, last_error='', updated_at=?"
                " WHERE id=?",
                (now, now, qid),
            )
            self.db.commit()

    def list_forward_queue(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self.db.execute(
                """SELECT q.*, s.sender, substr(s.body, 1, 80) AS body_preview, s.imsi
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
        qmi_dev: str = "",
        wwan_iface: str = "",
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
                        qmi_dev or existing["qmi_dev"],
                        wwan_iface or existing["wwan_iface"],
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
                       (imei, alias, port, by_path, usb_path, qmi_dev, wwan_iface, profile, model, enabled)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (
                        imei,
                        final_alias,
                        port,
                        by_path,
                        usb_path,
                        qmi_dev,
                        wwan_iface,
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

    def delete_sim_by_iccid(self, iccid: str) -> dict:
        """Delete sim_numbers row(s) matching an eSIM ICCID (handles 19/20-digit check-digit prefix)
        and clear stale current_imsi/current_iccid on modules, while keeping historical SMS intact."""
        iccid_s = (iccid or "").strip()
        if len(iccid_s) < 18 or not iccid_s.isdigit():
            return {"deleted_sims": 0, "imsis": []}
        with self._lock:
            rows = self.db.execute(
                """SELECT imsi, iccid FROM sim_numbers
                   WHERE LENGTH(COALESCE(iccid, '')) >= 18
                     AND (iccid = ? OR iccid LIKE ? || '%' OR ? LIKE iccid || '%')""",
                (iccid_s, iccid_s, iccid_s),
            ).fetchall()
            imsis = [r["imsi"] for r in rows if r["imsi"]]
            deleted = 0
            for imsi in imsis:
                cur = self.db.execute("DELETE FROM sim_numbers WHERE imsi=?", (imsi,))
                deleted += cur.rowcount
                self.db.execute(
                    "UPDATE modules SET current_imsi='', current_iccid='' WHERE current_imsi=?",
                    (imsi,),
                )
            self.db.execute(
                """UPDATE modules
                   SET current_imsi='', current_iccid=''
                   WHERE LENGTH(COALESCE(current_iccid, '')) >= 18
                     AND (current_iccid = ? OR current_iccid LIKE ? || '%' OR ? LIKE current_iccid || '%')""",
                (iccid_s, iccid_s, iccid_s),
            )
            self.db.commit()
            return {"deleted_sims": deleted, "imsis": imsis}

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
                "INSERT INTO cellular_traffic (imei, iface, month, rx_bytes, tx_bytes, active)"
                " VALUES (?,?,?,0,0,1)",
                (imei, iface, month),
            )
            self.db.commit()
            return cur.lastrowid

    def traffic_update_session(self, session_id: int, rx_bytes: int, tx_bytes: int) -> None:
        if not session_id:
            return
        with self._lock:
            self.db.execute(
                "UPDATE cellular_traffic SET rx_bytes=?, tx_bytes=? WHERE id=?",
                (max(0, int(rx_bytes)), max(0, int(tx_bytes)), session_id),
            )
            self.db.commit()

    def traffic_end_session(self, session_id: int, rx_bytes: int | None = None, tx_bytes: int | None = None) -> None:
        if not session_id:
            return
        with self._lock:
            if rx_bytes is not None and tx_bytes is not None:
                self.db.execute(
                    "UPDATE cellular_traffic SET rx_bytes=?, tx_bytes=?, active=0, ended_at=CURRENT_TIMESTAMP WHERE id=?",
                    (max(0, int(rx_bytes)), max(0, int(tx_bytes)), session_id),
                )
            else:
                self.db.execute(
                    "UPDATE cellular_traffic SET active=0, ended_at=CURRENT_TIMESTAMP WHERE id=?",
                    (session_id,),
                )
            self.db.commit()

    def traffic_summary(self, imei: str) -> dict:
        month = time.strftime("%Y-%m")
        with self._lock:
            mr = self.db.execute(
                "SELECT COALESCE(SUM(rx_bytes),0) AS rx, COALESCE(SUM(tx_bytes),0) AS tx"
                " FROM cellular_traffic WHERE imei=? AND month=?",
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
            self.db.execute("DELETE FROM cellular_traffic WHERE month < ?", (cutoff,))
            self.db.commit()

    def traffic_clear(self, imei: str) -> int:
        with self._lock:
            cur = self.db.execute("DELETE FROM cellular_traffic WHERE imei=?", (imei,))
            self.db.commit()
            return cur.rowcount

    def traffic_history(self, imei: str, limit: int = 400) -> dict:
        self.traffic_prune_old(12)
        cutoff = self._traffic_cutoff_month(12)
        with self._lock:
            sess_rows = self.db.execute(
                "SELECT id, iface, month, started_at, ended_at, rx_bytes, tx_bytes, active"
                " FROM cellular_traffic WHERE imei=? AND month>=? ORDER BY id DESC LIMIT ?",
                (imei, cutoff, limit),
            ).fetchall()
            sessions = []
            for r in sess_rows:
                d = dict(r)
                d["started_at"] = _format_local_time(d.get("started_at"))
                d["ended_at"] = _format_local_time(d.get("ended_at"))
                d["total_bytes"] = int(d.get("rx_bytes") or 0) + int(d.get("tx_bytes") or 0)
                d["active"] = bool(d.get("active"))
                sessions.append(d)

            # Daily aggregation (local date YYYY-MM-DD derived from formatted started_at)
            day_map: dict[str, dict] = {}
            all_rows = self.db.execute(
                "SELECT started_at, rx_bytes, tx_bytes FROM cellular_traffic WHERE imei=? AND month>=?",
                (imei, cutoff),
            ).fetchall()
            for r in all_rows:
                local_ts = _format_local_time(r["started_at"])
                day_key = (local_ts or "")[:10] or "未知日期"
                ent = day_map.setdefault(day_key, {"date": day_key, "sessions": 0, "rx_bytes": 0, "tx_bytes": 0})
                ent["sessions"] += 1
                ent["rx_bytes"] += int(r["rx_bytes"] or 0)
                ent["tx_bytes"] += int(r["tx_bytes"] or 0)
            daily = sorted(day_map.values(), key=lambda x: x["date"], reverse=True)
            for d in daily:
                d["total_bytes"] = d["rx_bytes"] + d["tx_bytes"]

            mon_rows = self.db.execute(
                "SELECT month, COUNT(*) AS sessions, COALESCE(SUM(rx_bytes),0) AS rx_bytes,"
                " COALESCE(SUM(tx_bytes),0) AS tx_bytes"
                " FROM cellular_traffic WHERE imei=? AND month>=? GROUP BY month ORDER BY month DESC LIMIT 12",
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
