"""SCC-plus multi-instance notification channels & alert engine.

Supports arbitrary multiple instances per platform (e.g. multiple QQ bots,
multiple Telegram bots, multiple Bark devices, multiple Webhooks), each with:
  - independent enabled switch
  - independent allow_commands switch (for QQ / Telegram bot interaction)
  - optional SIM/module scope filter (empty = push all)
"""

from __future__ import annotations

import html
import json
import logging
import threading
import time
import urllib.error
import urllib.request

log = logging.getLogger("scc-plus.notify")

SUPPORTED_TYPES = ("qq", "telegram", "bark", "webhook")


def _http_post(url: str, data: dict, headers: dict | None = None, timeout: int = 12) -> tuple[int, str]:
    body = json.dumps(data, ensure_ascii=False).encode("utf-8")
    hdrs = {
        "Content-Type": "application/json",
        "User-Agent": "SCC-plus/1.0",
    }
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode(errors="replace")[:240]
        except Exception:
            pass
        return e.code, err_body or str(e)
    except Exception as e:
        return 0, str(e)


class QQBot:
    TOKEN_URL = "https://bots.qq.com/app/getAppAccessToken"

    def __init__(self, app_id: str = "", app_secret: str = "", openid: str = ""):
        self.app_id = (app_id or "").strip()
        self.app_secret = (app_secret or "").strip()
        self.openid = (openid or "").strip()
        self._token: str | None = None
        self._expires_at: float = 0.0
        self._lock = threading.Lock()

    def get_token(self, force: bool = False) -> str | None:
        with self._lock:
            if not force and self._token and time.time() < self._expires_at:
                return self._token
            status, text = _http_post(
                self.TOKEN_URL,
                {"appId": self.app_id, "clientSecret": self.app_secret},
            )
            if status == 200:
                try:
                    data = json.loads(text)
                    tok = data.get("access_token")
                    exp = int(data.get("expires_in", 7200))
                    if tok:
                        self._token = tok
                        self._expires_at = time.time() + max(exp - 120, 60)
                        return tok
                except Exception:
                    pass
            log.warning("QQ getAppAccessToken failed: %s %s", status, text[:200])
            self._token = None
            self._expires_at = 0.0
            return None

    def send(self, title: str, body: str, extra: dict | None = None, msg_id: str = "", to_openid: str = "") -> tuple[bool, str]:
        target = (to_openid or self.openid).strip()
        if not (self.app_id and self.app_secret and target):
            return False, "QQ Bot 未配置完整 (需要 AppID / AppSecret / OpenID)"
        token = self.get_token()
        if not token:
            return False, "获取 QQ access_token 失败，请检查 AppID/AppSecret"
        url = f"https://api.sgroup.qq.com/v2/users/{target}/messages"
        content = f"{title}\n{body}" if title else body
        payload: dict = {"msg_type": 0, "content": content}
        if msg_id:
            payload["msg_id"] = msg_id
            payload["msg_seq"] = int(time.time() * 10) % 10000
        status, text = _http_post(
            url,
            payload,
            headers={"Authorization": f"QQBot {token}", "X-Union-Appid": self.app_id},
        )
        if status == 200:
            return True, ""
        if status == 401:
            token = self.get_token(force=True)
            if token:
                status, text = _http_post(
                    url,
                    payload,
                    headers={"Authorization": f"QQBot {token}", "X-Union-Appid": self.app_id},
                )
                if status == 200:
                    return True, ""
        return False, f"HTTP {status}: {text[:200]}"


class TelegramBot:
    def __init__(self, bot_token: str = "", chat_id: str = ""):
        self.bot_token = (bot_token or "").strip()
        self.chat_id = str(chat_id or "").strip()

    def send(self, title: str, body: str, extra: dict | None = None, to_chat_id: str = "") -> tuple[bool, str]:
        target = str(to_chat_id or self.chat_id).strip()
        if not (self.bot_token and target):
            return False, "Telegram 未配置完整 (需要 Bot Token / Chat ID)"
        safe_title = html.escape(title) if title else ""
        safe_body = html.escape(body)
        text = f"<b>{safe_title}</b>\n{safe_body}" if safe_title else safe_body
        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        status, resp = _http_post(url, {"chat_id": target, "text": text, "parse_mode": "HTML"})
        if status == 200:
            return True, ""
        return False, f"HTTP {status}: {resp[:200]}"


class Webhook:
    def __init__(self, url: str = "", headers: dict | None = None, secret: str = ""):
        self.url = (url or "").strip()
        self.headers = headers if isinstance(headers, dict) else {}
        self.secret = (secret or "").strip()

    def send(self, title: str, body: str, extra: dict | None = None) -> tuple[bool, str]:
        if not self.url:
            return False, "Webhook URL 未配置"
        payload = {"title": title, "body": body, "source": "scc-plus"}
        if extra:
            payload.update(extra)
        hdrs = dict(self.headers)
        if self.secret:
            hdrs["X-SCC-Secret"] = self.secret
        status, resp = _http_post(self.url, payload, headers=hdrs)
        if 200 <= status < 300:
            return True, ""
        return False, f"HTTP {status}: {resp[:200]}"


class Bark:
    def __init__(self, key: str = "", server: str = "https://api.day.app"):
        self.key = (key or "").strip()
        self.server = (server or "https://api.day.app").strip().rstrip("/")

    def send(self, title: str, body: str, extra: dict | None = None) -> tuple[bool, str]:
        if not self.key:
            return False, "Bark Key 未配置"
        url = f"{self.server}/push"
        payload = {
            "device_key": self.key,
            "title": title or "SCC-plus",
            "body": body or "",
            "group": "SCC-plus",
        }
        status, resp = _http_post(url, payload)
        if status == 200:
            return True, ""
        return False, f"HTTP {status}: {resp[:200]}"


def _build_client(ch_cfg: dict):
    ctype = ch_cfg.get("type", "")
    c = ch_cfg.get("config") or {}
    if ctype == "qq":
        return QQBot(c.get("app_id", ""), c.get("app_secret", ""), c.get("openid", ""))
    if ctype == "telegram":
        return TelegramBot(c.get("bot_token", ""), c.get("chat_id", ""))
    if ctype == "bark":
        return Bark(c.get("key", ""), c.get("server", "https://api.day.app"))
    if ctype == "webhook":
        return Webhook(c.get("url", ""), c.get("headers", {}), c.get("secret", ""))
    return None


class Notifier:
    """Thread-safe multi-instance notification dispatcher."""

    def __init__(self, notif_cfg: dict | None = None):
        self._lock = threading.RLock()
        self._items: dict[str, dict] = {}
        self._clients: dict[str, object] = {}
        self.reload(notif_cfg)

    def reload(self, notif_cfg: dict | None) -> None:
        channels = (notif_cfg or {}).get("channels") or []
        with self._lock:
            self._items = {}
            self._clients = {}
            for ch in channels:
                cid = str(ch.get("id") or "").strip()
                if not cid or ch.get("type") not in SUPPORTED_TYPES:
                    continue
                self._items[cid] = ch

    def list_channels(self) -> list[dict]:
        with self._lock:
            return list(self._items.values())

    def enabled_channels(self, imsi: str = "", module_id: str = "") -> list[str]:
        """Return enabled channel IDs matching optional SIM/module scope."""
        out: list[str] = []
        with self._lock:
            for cid, ch in self._items.items():
                if not ch.get("enabled"):
                    continue
                scope = ch.get("scope") or []
                if scope:
                    if not ((imsi and imsi in scope) or (module_id and module_id in scope)):
                        continue
                out.append(cid)
        return out

    def _get_client(self, channel_id: str):
        if channel_id in self._clients:
            return self._clients[channel_id]
        ch = self._items.get(channel_id)
        if not ch:
            # Backward compatibility: match by type name if legacy queue row exists
            for item in self._items.values():
                if item.get("type") == channel_id and item.get("enabled"):
                    ch = item
                    break
        if not ch:
            return None
        client = _build_client(ch)
        if client is not None:
            self._clients[channel_id] = client
        return client

    def send_sms_to_channel(
        self,
        channel_id: str,
        sender: str,
        body: str,
        sms_time: str = "",
        sim_label: str = "",
        imsi: str = "",
        module_id: str = "",
    ) -> tuple[bool, str]:
        with self._lock:
            client = self._get_client(channel_id)
        if client is None:
            return False, f"渠道 {channel_id} 不存在或未启用"
        title = f"📩 短信 [{sim_label}]" if sim_label else "📩 新短信"
        lines = [
            f"发件人：{sender}",
            f"接收卡：{sim_label or '未知'}",
            f"时间：{sms_time or '未知'}",
            f"内容：{body}",
        ]
        return client.send(
            title,
            "\n".join(lines),
            extra={
                "type": "sms",
                "sender": sender,
                "sim_label": sim_label,
                "imsi": imsi,
                "module_id": module_id,
                "time": sms_time,
            },
        )

    def send_alert_all(self, title: str, message: str, extra: dict | None = None) -> dict[str, tuple[bool, str]]:
        results: dict[str, tuple[bool, str]] = {}
        for cid in self.enabled_channels():
            with self._lock:
                client = self._get_client(cid)
            if client is None:
                continue
            try:
                results[cid] = client.send(title, message, extra={"type": "alert", **(extra or {})})
            except Exception as e:
                results[cid] = (False, str(e))
        return results

    def test(self, channel_id: str) -> tuple[bool, str]:
        with self._lock:
            ch = self._items.get(channel_id)
            if not ch:
                return False, f"未找到渠道 {channel_id}"
            client = _build_client(ch)
        if client is None:
            return False, "渠道类型不受支持"
        name = ch.get("name") or channel_id
        return client.send(f"SCC-plus 测试推送 ({name})", "这是一条测试通知，收到即表示配置正常。")


class AlertEngine:
    """Debounced multi-module health alerting."""

    def __init__(self, store, notifier: Notifier, cfg_mgr):
        self.store = store
        self.notifier = notifier
        self.cfg_mgr = cfg_mgr
        self._lock = threading.Lock()
        self._last_sent: dict[tuple[str, str], float] = {}

    def emit(self, module_id: str, event_type: str, title: str, message: str) -> bool:
        alerts_cfg = self.cfg_mgr.get("alerts", default={}) or {}
        if not alerts_cfg.get("enabled", True):
            return False
        if event_type in ("module_offline", "module_online") and not alerts_cfg.get("module_offline", True):
            return False
        if event_type == "sim_drop" and not alerts_cfg.get("sim_drop", True):
            return False
        if event_type == "no_signal" and not alerts_cfg.get("no_signal", False):
            return False

        cooldown = int(alerts_cfg.get("cooldown_sec", 600))
        key = (module_id, event_type)
        now = time.time()
        with self._lock:
            if event_type != "module_online" and (now - self._last_sent.get(key, 0.0)) < cooldown:
                return False
            self._last_sent[key] = now

        log.warning("ALERT [%s] %s: %s", module_id, event_type, message)
        self.store.record_alert(module_id, event_type, f"{title} - {message}")
        self.notifier.send_alert_all(title, message, extra={"module_id": module_id, "event_type": event_type})
        return True
