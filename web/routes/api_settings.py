"""Multi-bot Notifications, Alerts, Logs, and Health API routes."""

from __future__ import annotations

import errno
import ipaddress
import logging
import os
import platform
import re
import secrets
import signal
import socket
import subprocess
import threading
import time

from flask import Blueprint, current_app, jsonify, request, session

from config import VERSION
from core.notify import SUPPORTED_TYPES
from web.auth import login_required

log = logging.getLogger("scc-plus.settings")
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
    with pool._lock:
        workers = list(pool.workers.values())
    online = sum(1 for w in workers if w.get_snapshot().get("online"))
    return jsonify(
        {
            "ok": True,
            "version": VERSION,
            "arch": platform.machine(),
            "modules_active": len(workers),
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
    channels = _get_channels(cfg)
    old = next((ch for ch in channels if ch.get("id") == cid), {})
    if old and old.get("type") != ctype:
        return jsonify({"ok": False, "error": "已有渠道不能更改推送类型"})
    name = (data.get("name", old.get("name")) or "").strip() or f"{ctype.upper()} 机器人"
    enabled = bool(data.get("enabled", old.get("enabled", True)))
    allow_commands = bool(data.get("allow_commands", old.get("allow_commands"))) if ctype in ("qq", "telegram") else False
    scope = data.get("scope", old.get("scope", []))
    if not isinstance(scope, list) or any(not isinstance(x, str) or not x.strip() for x in scope):
        return jsonify({"ok": False, "error": "推送范围格式错误"})
    scope = [x.strip() for x in scope]

    allowed_keys = {
        "qq": ("app_id", "app_secret", "openid"),
        "telegram": ("bot_token", "chat_id"),
        "bark": ("key", "server"),
        "wecom": ("url",),
        "dingtalk": ("url", "secret"),
        "feishu": ("url", "secret"),
        "webhook": ("url", "headers", "secret"),
    }[ctype]
    raw_cfg = data.get("config") if isinstance(data.get("config"), dict) else {}
    merged = {**(old.get("config") or {}), **raw_cfg}
    clean_cfg = {k: merged.get(k, {} if k == "headers" else "") for k in allowed_keys}

    item = {
        "id": cid,
        "type": ctype,
        "name": name,
        "enabled": enabled,
        "allow_commands": allow_commands,
        "scope": scope,
        "config": clean_cfg,
    }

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
            if "scope" in data:
                scope = data["scope"]
                if not isinstance(scope, list) or any(not isinstance(x, str) or not x.strip() for x in scope):
                    return jsonify({"ok": False, "error": "推送范围格式错误"})
                ch["scope"] = [x.strip() for x in scope]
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


@settings_bp.route("/api/notify/test_draft", methods=["POST"])
@login_required
def api_notify_test_draft():
    """Test unsaved bot/channel configuration directly from the Add/Edit modal."""
    from core.notify import Notifier

    data = request.get_json(force=True, silent=True) or {}
    ctype = (data.get("type") or "").strip().lower()
    if ctype not in SUPPORTED_TYPES:
        return jsonify({"ok": False, "error": f"不支持的渠道类型: {ctype}"})
    ok, err = Notifier.test_draft(
        {
            "type": ctype,
            "name": (data.get("name") or "").strip(),
            "config": data.get("config") if isinstance(data.get("config"), dict) else {},
        }
    )
    return jsonify({"ok": ok, "error": err})


@settings_bp.route("/api/notify/tg_chats", methods=["POST"])
@login_required
def api_notify_tg_chats():
    """Discover recent Telegram Chat IDs that interacted with the given Bot Token."""
    import json as _json
    from core.bot_commands import TelegramPoller
    from core.notify import http_get_egress

    pool = current_app.config["SCC_POOL"]
    data = request.get_json(force=True, silent=True) or {}
    token = (data.get("bot_token") or "").strip()
    if not token or not re.fullmatch(r"\d{5,16}:[A-Za-z0-9_-]{20,80}", token):
        return jsonify({"ok": False, "error": "请先填写格式正确的 Telegram Bot Token (如 123456:ABC-...)"})

    # Only call getUpdates directly if no active background TelegramPoller is already consuming updates for this token
    poller_busy = any(p.is_alive() and p.bot_token == token for p in pool._tg_pollers.values())
    if not poller_busy:
        try:
            url = f"https://api.telegram.org/bot{token}/getUpdates?limit=20&timeout=1"
            st, raw = http_get_egress(url, timeout=10)
            if st != 200:
                return jsonify({"ok": False, "error": f"请求 Telegram 失败 (HTTP {st})，请检查 Token 或网络连通性"})
            payload = _json.loads(raw)
            if not payload.get("ok"):
                return jsonify({"ok": False, "error": payload.get("description") or "Telegram 返回错误"})
            for upd in payload.get("result") or []:
                msg = upd.get("message") or upd.get("channel_post") or {}
                chat_obj = msg.get("chat") or (upd.get("my_chat_member") or {}).get("chat") or {}
                if chat_obj.get("id") is not None:
                    TelegramPoller.record_seen_chat(token, chat_obj, (msg.get("text") or "").strip())
        except Exception as e:
            return jsonify({"ok": False, "error": f"连接 api.telegram.org 失败: {e}（国内网络需开启海外 eSIM 推送出口或代理）"})

    chats = TelegramPoller.get_seen_chats(token)
    return jsonify({"ok": True, "chats": chats})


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
    if not store.retry_forward(qid, current_app.config["SCC_POOL"].notifier.sms_targets):
        return jsonify({"ok": False, "error": "任务不可重试，请检查原卡身份和渠道授权范围"})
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


# ----------------------------------------------------------------------
# Web Listen Network Settings (IP / Port with conflict validation)
# ----------------------------------------------------------------------
def _discover_local_ips() -> list[dict]:
    """Return quick-pick listen IP options including real local interface IPv4s."""
    items = [
        {"ip": "127.0.0.1", "label": "127.0.0.1 (仅本机 · 推荐 Cloudflare Tunnel / 反代)"},
        {"ip": "0.0.0.0", "label": "0.0.0.0 (监听所有网卡 · 局域网直连)"},
    ]
    seen = {"127.0.0.1", "0.0.0.0"}
    # Try `ip -4 -o addr show` on Linux
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show"], text=True, timeout=3)
        for line in out.splitlines():
            m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/", line)
            if m:
                iface, ip = m.group(1), m.group(2)
                if ip not in seen:
                    seen.add(ip)
                    items.append({"ip": ip, "label": f"{ip} ({iface})"})
    except Exception:
        # Cross-platform fallback
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
                if ip and ip not in seen:
                    seen.add(ip)
                    items.append({"ip": ip, "label": f"{ip} (本机局域网)"})
            finally:
                s.close()
        except Exception:
            pass
    return items


def _check_listen_bind(host: str, port: int, running_host: str, running_port: int) -> tuple[bool, str]:
    """Validate IP format, port range, local interface ownership, and port conflict."""
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False, f"无效的 IP 地址格式：{host}（例如 127.0.0.1、0.0.0.0 或本机局域网 IP）"

    if not (1 <= port <= 65535):
        return False, f"端口号必须在 1 ~ 65535 之间（当前：{port}）"

    if host == running_host and port == running_port:
        return True, ""

    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    wildcards = ("0.0.0.0", "::")

    # If port is unchanged and either old or new host is wildcard, our own server
    # currently holds that port; test binding (host, 0) to verify the IP exists locally.
    test_port = port
    if port == running_port and (running_host in wildcards or host in wildcards):
        test_port = 0

    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.bind((host, test_port))
        return True, ""
    except OSError as e:
        err = e.errno
        if err == errno.EADDRINUSE or err == 10048:
            return False, f"地址 {host}:{port} 已被其他程序占用，请更换端口或 IP"
        if err == errno.EADDRNOTAVAIL or err == 10049:
            return False, f"本机网卡不存在 IP 地址 {host}，请从本机可用 IP 中选择"
        if err == errno.EACCES or err == 10013:
            return False, f"端口 {port} 权限不足（1024 以下端口需要 root 权限）"
        return False, f"监听地址校验失败 ({host}:{port}): {e}"
    finally:
        try:
            sock.close()
        except Exception:
            pass


@settings_bp.route("/api/settings/network", methods=["GET"])
@login_required
def api_network_get():
    cfg = current_app.config["SCC_CFG"]
    running = current_app.config.get("SCC_LISTEN") or {
        "host": str(cfg.get("web", "host", default="0.0.0.0")),
        "port": int(cfg.get("web", "port", default=7578)),
    }
    saved_host = str(cfg.get("web", "host", default="0.0.0.0"))
    saved_port = int(cfg.get("web", "port", default=7578))
    pending = (saved_host != running["host"]) or (saved_port != int(running["port"]))
    return jsonify(
        {
            "ok": True,
            "running": {"host": running["host"], "port": int(running["port"])},
            "saved": {"host": saved_host, "port": saved_port},
            "pending_restart": pending,
            "local_ips": _discover_local_ips(),
        }
    )


@settings_bp.route("/api/settings/network", methods=["POST"])
@login_required
def api_network_save():
    cfg = current_app.config["SCC_CFG"]
    running = current_app.config.get("SCC_LISTEN") or {
        "host": str(cfg.get("web", "host", default="0.0.0.0")),
        "port": int(cfg.get("web", "port", default=7578)),
    }
    data = request.get_json(force=True, silent=True) or {}
    host = (data.get("host") or "").strip()
    raw_port = data.get("port")
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "端口必须是 1 ~ 65535 的整数"})

    ok, err = _check_listen_bind(host, port, running["host"], int(running["port"]))
    if not ok:
        return jsonify({"ok": False, "error": err})

    cfg.update({"web": {"host": host, "port": port}})
    pending = (host != running["host"]) or (port != int(running["port"]))
    msg = "监听配置已保存，请点击「重启服务生效」" if pending else "配置与当前运行一致，无需重启"
    return jsonify(
        {
            "ok": True,
            "saved": {"host": host, "port": port},
            "running": running,
            "pending_restart": pending,
            "msg": msg,
        }
    )


@settings_bp.route("/api/settings/network/restart", methods=["POST"])
@login_required
def api_network_restart():
    cfg = current_app.config["SCC_CFG"]
    saved_host = str(cfg.get("web", "host", default="0.0.0.0"))
    saved_port = int(cfg.get("web", "port", default=7578))

    if not current_app.config["SCC_ESIM"].journal.begin_maintenance():
        return jsonify({"ok": False, "error": "eSIM 任务或维护正在进行，请稍后再试"}), 409
    # Clear login session so the browser must re-authenticate on the new address
    session.clear()
    log.info("Restarting SCC-plus service to apply web listen %s:%d", saved_host, saved_port)

    def _do_restart():
        time.sleep(0.45)
        try:
            if os.path.exists("/run/systemd/system"):
                subprocess.run(
                    ["systemctl", "restart", "scc-plus"], check=True, timeout=60,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return
        except Exception as e:
            log.warning("systemctl restart failed (%s), falling back to SIGTERM", e)
        os.kill(os.getpid(), signal.SIGTERM)

    threading.Thread(target=_do_restart, daemon=True).start()
    return jsonify(
        {
            "ok": True,
            "target_host": saved_host,
            "target_port": saved_port,
            "msg": f"服务正在重启并切换至 {saved_host}:{saved_port}，请重新登录",
        }
    )
