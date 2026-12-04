"""Multi-bot Notifications, Alerts, Logs, and Health API routes."""

from __future__ import annotations

import platform
import secrets

from flask import Blueprint, current_app, jsonify, request

from config import VERSION
from core.notify import SUPPORTED_TYPES
from web.auth import login_required

settings_bp = Blueprint("settings", __name__)


def _get_channels(cfg) -> list[dict]:
    notif = cfg.get("notifications", default={}) or {}
    ch = notif.get("channels")
    return list(ch) if isinstance(ch, list) else []


def _save_channels(cfg, pool, channels: list[dict]) -> None:
    # Replace channels list cleanly
    with cfg._lock:
        cfg._data.setdefault("notifications", {})["channels"] = channels
        cfg.save()
    pool.reload_notifications()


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


@settings_bp.route("/api/notify/channels", methods=["GET"])
@login_required
def api_notify_channels_list():
    cfg = current_app.config["SCC_CFG"]
    return jsonify({"ok": True, "channels": _get_channels(cfg)})


@settings_bp.route("/api/notify/channels", methods=["POST"])
@login_required
def api_notify_channels_upsert():
    """Create or update a notification bot/channel instance (hot reload immediately)."""
    cfg = current_app.config["SCC_CFG"]
    pool = current_app.config["SCC_POOL"]
    data = request.get_json(force=True, silent=True) or {}

    ctype = (data.get("type") or "").strip().lower()
    if ctype not in SUPPORTED_TYPES:
        return jsonify({"ok": False, "error": f"不支持的推送类型: {ctype}"})

    cid = (data.get("id") or "").strip() or f"{ctype}-{secrets.token_hex(4)}"
    name = (data.get("name") or "").strip() or f"{ctype.upper()} 机器人"
    enabled = bool(data.get("enabled", True))
    allow_commands = bool(data.get("allow_commands", False)) if ctype in ("qq", "telegram") else False
    scope = data.get("scope") if isinstance(data.get("scope"), list) else []
    scope = [str(x).strip() for x in scope if str(x).strip()]

    allowed_keys = {
        "qq": ("app_id", "app_secret", "openid"),
        "telegram": ("bot_token", "chat_id"),
        "bark": ("key", "server"),
        "webhook": ("url", "headers", "secret"),
    }[ctype]
    raw_cfg = data.get("config") if isinstance(data.get("config"), dict) else {}
    clean_cfg = {k: raw_cfg.get(k, {} if k == "headers" else "") for k in allowed_keys}

    item = {
        "id": cid,
        "type": ctype,
        "name": name,
        "enabled": enabled,
        "allow_commands": allow_commands,
        "scope": scope,
        "config": clean_cfg,
    }

    channels = _get_channels(cfg)
    replaced = False
    for idx, ch in enumerate(channels):
        if ch.get("id") == cid:
            channels[idx] = item
            replaced = True
            break
    if not replaced:
        channels.append(item)

    _save_channels(cfg, pool, channels)
    return jsonify({"ok": True, "channel": item, "msg": "已保存并立即生效"})


@settings_bp.route("/api/notify/channels/<cid>/toggle", methods=["POST"])
@login_required
def api_notify_channel_toggle(cid: str):
    cfg = current_app.config["SCC_CFG"]
    pool = current_app.config["SCC_POOL"]
    data = request.get_json(force=True, silent=True) or {}
    channels = _get_channels(cfg)
    found = False
    for ch in channels:
        if ch.get("id") == cid:
            if "enabled" in data:
                ch["enabled"] = bool(data["enabled"])
            if "allow_commands" in data and ch.get("type") in ("qq", "telegram"):
                ch["allow_commands"] = bool(data["allow_commands"])
            found = True
            break
    if not found:
        return jsonify({"ok": False, "error": "渠道不存在"})
    _save_channels(cfg, pool, channels)
    return jsonify({"ok": True})


@settings_bp.route("/api/notify/channels/<cid>", methods=["DELETE"])
@login_required
def api_notify_channel_delete(cid: str):
    cfg = current_app.config["SCC_CFG"]
    pool = current_app.config["SCC_POOL"]
    channels = [ch for ch in _get_channels(cfg) if ch.get("id") != cid]
    _save_channels(cfg, pool, channels)
    return jsonify({"ok": True})


@settings_bp.route("/api/notify/channels/<cid>/test", methods=["POST"])
@login_required
def api_notify_channel_test(cid: str):
    pool = current_app.config["SCC_POOL"]
    ok, err = pool.notifier.test(cid)
    return jsonify({"ok": ok, "error": err})


# Keep /api/notify alias for backward compatibility
@settings_bp.route("/api/notify", methods=["GET"])
@login_required
def api_notify_get():
    cfg = current_app.config["SCC_CFG"]
    return jsonify({"ok": True, "channels": _get_channels(cfg)})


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
