"""Notifications, Alerts, Logs, and Health API routes."""

from __future__ import annotations

import platform

from flask import Blueprint, current_app, jsonify, request

from config import VERSION
from web.auth import login_required

settings_bp = Blueprint("settings", __name__)


@settings_bp.route("/healthz", methods=["GET"])
def healthz():
    pool = current_app.config["SCC_POOL"]
    online = sum(1 for w in pool.workers.values() if w.get_snapshot().get("online"))
    return jsonify(
        {
            "ok": True,
            "version": VERSION,
            "arch": platform.machine(),
            "modules_active": len(pool.workers),
            "modules_online": online,
        }
    )


@settings_bp.route("/api/notify", methods=["GET"])
@login_required
def api_notify_get():
    cfg = current_app.config["SCC_CFG"]
    return jsonify({"ok": True, "notifications": cfg.get("notifications", default={})})


@settings_bp.route("/api/notify", methods=["POST"])
@login_required
def api_notify_set():
    cfg = current_app.config["SCC_CFG"]
    pool = current_app.config["SCC_POOL"]
    data = request.get_json(force=True, silent=True) or {}

    allowed = {
        "qq": ("enabled", "app_id", "app_secret", "openid"),
        "telegram": ("enabled", "bot_token", "chat_id"),
        "webhook": ("enabled", "url", "headers", "secret"),
        "bark": ("enabled", "key", "server"),
    }
    patch: dict = {}
    for ch, keys in allowed.items():
        if ch in data and isinstance(data[ch], dict):
            patch[ch] = {k: data[ch][k] for k in keys if k in data[ch]}

    cfg.update({"notifications": patch})
    pool.reload_notifications()
    return jsonify({"ok": True, "msg": "通知配置已保存并立即生效"})


@settings_bp.route("/api/notify/test", methods=["POST"])
@login_required
def api_notify_test():
    pool = current_app.config["SCC_POOL"]
    ch = ((request.get_json(force=True, silent=True) or {}).get("channel") or "").strip()
    ok, err = pool.notifier.test(ch)
    return jsonify({"ok": ok, "error": err})


@settings_bp.route("/api/notify/queue", methods=["GET"])
@login_required
def api_notify_queue():
    store = current_app.config["SCC_STORE"]
    return jsonify({"ok": True, "queue": store.list_forward_queue(60)})


@settings_bp.route("/api/notify/queue/<int:qid>/retry", methods=["POST"])
@login_required
def api_notify_queue_retry(qid: int):
    store = current_app.config["SCC_STORE"]
    store.retry_forward(qid)
    return jsonify({"ok": True})


@settings_bp.route("/api/qq/openids", methods=["GET"])
@login_required
def api_qq_openids():
    pool = current_app.config["SCC_POOL"]
    return jsonify({"ok": True, "openids": pool.qq_store.load()})


@settings_bp.route("/api/alerts", methods=["GET"])
@login_required
def api_alerts_get():
    cfg = current_app.config["SCC_CFG"]
    store = current_app.config["SCC_STORE"]
    return jsonify({"ok": True, "alerts": cfg.get("alerts", default={}), "logs": store.list_alerts(50)})


@settings_bp.route("/api/alerts", methods=["POST"])
@login_required
def api_alerts_set():
    cfg = current_app.config["SCC_CFG"]
    data = request.get_json(force=True, silent=True) or {}
    allowed = ("enabled", "cooldown_sec", "module_offline", "sim_drop", "no_signal")
    patch = {k: data[k] for k in allowed if k in data}
    cfg.update({"alerts": patch})
    return jsonify({"ok": True, "msg": "告警配置已保存"})


@settings_bp.route("/api/logs", methods=["GET"])
@login_required
def api_logs():
    ring = current_app.config.get("SCC_LOG_RING")
    lines = list(ring) if ring is not None else []
    return jsonify({"ok": True, "logs": "\n".join(lines[-300:]) or "(暂无日志)"})
