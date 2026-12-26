#!/usr/bin/env python3
"""SCC-plus unified single-process entrypoint.

Runs multi-module SMS polling, eSIM management, QMI data control + diagnostics,
notification forwarding, health alerting, and Web UI (:7578) in ONE process.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from collections import deque

from config import VERSION, ConfigManager
from core.pool import ModemPool
from storage import Store
from web.app import create_app

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))


class RingBufferHandler(logging.Handler):
    """Stores recent log lines in memory for cross-platform Web UI log viewing."""

    def __init__(self, maxlen: int = 500):
        super().__init__()
        self.ring: deque[str] = deque(maxlen=maxlen)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.ring.append(self.format(record))
        except Exception:
            pass


def _resolve_db_path(data_dir: str) -> str:
    """Use scc-plus.db; if only legacy scc-lite.db exists in data_dir, open and migrate it in-place."""
    plus_db = os.path.join(data_dir, "scc-plus.db")
    legacy_db = os.path.join(data_dir, "scc-lite.db")
    if not os.path.exists(plus_db) and os.path.exists(legacy_db):
        return legacy_db
    return plus_db


def main() -> None:
    ap = argparse.ArgumentParser(description="SCC-plus Multi-Modem SMS / eSIM / QMI Gateway")
    ap.add_argument("--config", default=os.path.join(PROJECT_ROOT, "config.yaml"), help="Path to config.yaml")
    ap.add_argument("--debug", action="store_true", help="Enable debug logging")
    args = ap.parse_args()

    ring_handler = RingBufferHandler(maxlen=600)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    ring_handler.setFormatter(fmt)

    root_log = logging.getLogger()
    root_log.setLevel(logging.DEBUG if args.debug else logging.INFO)
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(fmt)
    root_log.addHandler(stream_handler)
    root_log.addHandler(ring_handler)

    log = logging.getLogger("scc-plus")
    cfg_mgr = ConfigManager(args.config)
    data_dir = cfg_mgr.get("data_dir")
    os.makedirs(data_dir, exist_ok=True)

    db_path = _resolve_db_path(data_dir)
    log.info("SCC-plus v%s starting | config=%s | db=%s", VERSION, cfg_mgr.path, db_path)

    from core.esim import EsimManager
    from core.failover import CellularFailoverManager
    import threading

    store = Store(db_path)
    esim_mgr = EsimManager(cfg_mgr, PROJECT_ROOT)
    pool = ModemPool(cfg_mgr, store, esim_mgr=esim_mgr, project_root=PROJECT_ROOT)
    failover_mgr = CellularFailoverManager(cfg_mgr, pool)

    host = cfg_mgr.get("web", "host", default="0.0.0.0")
    port = int(cfg_mgr.get("web", "port", default=7578))

    app = create_app(
        cfg_mgr,
        store,
        pool,
        PROJECT_ROOT,
        log_ring=ring_handler.ring,
        esim_mgr=esim_mgr,
        failover_mgr=failover_mgr,
        listen_host=host,
        listen_port=port,
    )

    # Start ModemPool & Failover in background so Web UI binds & responds in < 1s on restart!
    bootstrap = threading.Thread(target=pool.start, name="pool-bootstrap", daemon=True)
    bootstrap.start()
    failover_mgr.start()

    def _shutdown(signum, frame):
        import time
        log.info("Received signal %s, shutting down...", signum)
        with esim_mgr.journal.lock:
            esim_mgr.journal.stopping = True
        while esim_mgr.journal.active:
            time.sleep(0.25)
        failover_mgr.stop()
        pool.stop()
        bootstrap.join(timeout=5)
        store.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        from waitress import serve
        log.info("Serving Web UI via waitress on http://%s:%d", host, port)
        serve(app, host=host, port=port, threads=8)
    except ImportError:
        log.info("Serving Web UI via Flask threaded server on http://%s:%d", host, port)
        app.run(host=host, port=port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
