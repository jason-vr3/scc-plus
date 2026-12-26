"""SCC-plus multi-instance notification channels & alert engine.

Supports arbitrary multiple instances per platform (e.g. multiple QQ bots,
multiple Telegram bots, multiple Bark devices, multiple Webhooks), each with:
  - independent enabled switch
  - independent allow_commands switch (for QQ / Telegram bot interaction)
  - optional SIM/module scope filter (empty = push all)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import http.client
import json
import logging
import re
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("scc-plus.notify")

SUPPORTED_TYPES = ("qq", "telegram", "bark", "wecom", "dingtalk", "feishu", "webhook")


def _validate_http_url(url: str) -> tuple[bool, str]:
    """Ensure outbound URL strictly uses http or https (prevents file:// SSRF/LFI)."""
    u = (url or "").strip()
    if not u:
        return False, "URL 不能为空"
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, "URL 必须以 http:// 或 https:// 开头"
    return True, ""

# Thread-local / global egress resolver callback set by app/pool
_EGRESS_RESOLVER = None


def set_egress_resolver(fn) -> None:
    global _EGRESS_RESOLVER
    _EGRESS_RESOLVER = fn


def _resolve_ipv4_via_source(hostname: str, src_ip: str, dns_servers: list[str], timeout: float = 3.0) -> str | None:
    """Minimal stdlib UDP DNS A-record lookup bound to src_ip (works even when host LAN/DNS is down)."""
    try:
        socket.inet_aton(hostname)
        return hostname
    except OSError:
        pass
    tid = int(time.time() * 1000) & 0xFFFF
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in hostname.strip(".").split(".")) + b"\x00"
    pkt = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    for dns_ip in (dns_servers or ["223.5.5.5", "1.1.1.1"]):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(timeout)
            s.bind((src_ip, 0))
            s.sendto(pkt, (dns_ip, 53))
            resp, _ = s.recvfrom(512)
            if len(resp) < 12:
                continue
            ancount = struct.unpack("!H", resp[6:8])[0]
            if ancount == 0:
                continue
            # Skip question section
            pos = 12
            while pos < len(resp) and resp[pos] != 0:
                if (resp[pos] & 0xC0) == 0xC0:
                    pos += 2
                    break
                pos += 1 + resp[pos]
            else:
                pos += 1
            pos += 4  # QTYPE + QCLASS
            for _ in range(ancount):
                if pos + 12 > len(resp):
                    break
                if (resp[pos] & 0xC0) == 0xC0:
                    pos += 2
                else:
                    while pos < len(resp) and resp[pos] != 0:
                        pos += 1 + resp[pos]
                    pos += 1
                rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[pos : pos + 10])
                pos += 10
                if rtype == 1 and rdlen == 4 and pos + 4 <= len(resp):
                    return socket.inet_ntoa(resp[pos : pos + 4])
                pos += rdlen
        except Exception:
            continue
        finally:
            try:
                s.close()
            except Exception:
                pass
    return None


def get_active_egress() -> dict | None:
    if _EGRESS_RESOLVER is None:
        return None
    try:
        eg = _EGRESS_RESOLVER()
        if eg and eg.get("src_ip"):
            return eg
    except Exception:
        pass
    return None


def _http_request_via_source(
    method: str,
    url: str,
    body: bytes | None,
    hdrs: dict,
    src_ip: str,
    dns_servers: list[str],
    timeout: int,
) -> tuple[int, str]:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    target_ip = _resolve_ipv4_via_source(host, src_ip, dns_servers) or host
    req_hdrs = {"Host": parsed.netloc, **hdrs}

    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        raw_sock = socket.create_connection((target_ip, port), timeout=timeout, source_address=(src_ip, 0))
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)
        conn.sock = tls_sock
    else:
        conn = http.client.HTTPConnection(target_ip, port=port, timeout=timeout, source_address=(src_ip, 0))

    try:
        conn.request(method, path, body=body, headers=req_hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _http_post_via_source(url: str, body: bytes, hdrs: dict, src_ip: str, dns_servers: list[str], timeout: int) -> tuple[int, str]:
    return _http_request_via_source("POST", url, body, hdrs, src_ip, dns_servers, timeout)


def http_get_egress(url: str, headers: dict | None = None, timeout: int = 15, force_egress: bool | None = None) -> tuple[int, str]:
    """HTTP GET that respects cellular bot egress (used by TelegramPoller, QQReceiver, and public IP check)."""
    ok_url, url_err = _validate_http_url(url)
    if not ok_url:
        raise ValueError(url_err)
    hdrs = {"User-Agent": "SCC-plus/1.13"}
    if headers:
        hdrs.update(headers)
    egress = get_active_egress() if force_egress is not False else None
    if egress and egress.get("src_ip"):
        try:
            st, txt = _http_request_via_source(
                "GET", url, None, hdrs, egress["src_ip"], egress.get("dns") or [], timeout=timeout
            )
            if st > 0:
                return st, txt
        except Exception as e:
            if force_egress is True:
                raise
            log.debug("Cellular egress GET failed (%s), falling back to default route", e)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read().decode(errors="replace")


def query_public_ip(via_egress: bool = False, timeout: int = 5) -> dict:
    """On-demand public IPv4 lookup (never called in background polling to save 4G data)."""
    endpoints = [
        "https://api.ip.sb/ip",
        "https://4.ipw.cn",
        "https://ifconfig.me/ip",
    ]
    last_err = "不可达"
    for url in endpoints:
        try:
            st, txt = http_get_egress(url, timeout=timeout, force_egress=via_egress)
            ip = (txt or "").strip().splitlines()[0].strip()
            if st == 200 and ip and len(ip) <= 45:
                return {"ok": True, "ip": ip}
        except Exception as e:
            last_err = str(e)
    return {"ok": False, "ip": "", "error": last_err}


def _http_post(url: str, data: dict, headers: dict | None = None, timeout: int = 12) -> tuple[int, str]:
    ok_url, url_err = _validate_http_url(url)
    if not ok_url:
        return 0, url_err
    body = json.dumps(data, ensure_ascii=False).encode("utf-8")
    hdrs = {
        "Content-Type": "application/json",
        "User-Agent": "SCC-plus/1.6",
    }
    if headers:
        hdrs.update(headers)

    # Optional cellular policy-routing egress for bot notifications
    egress = None
    if _EGRESS_RESOLVER is not None:
        try:
            egress = _EGRESS_RESOLVER()
        except Exception:
            egress = None
    if egress and egress.get("src_ip"):
        try:
            st, txt = _http_post_via_source(
                url, body, hdrs, egress["src_ip"], egress.get("dns") or [], timeout=timeout
            )
            if st > 0:
                return st, txt
        except Exception as e:
            log.warning("Cellular egress (%s/%s) post failed (%s), falling back to default route", egress.get("iface"), egress.get("src_ip"), e)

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
        ok_url, url_err = _validate_http_url(self.server)
        if not ok_url:
            return False, f"Bark 服务器地址无效: {url_err}"
        url = f"{self.server}/push"
        payload = {
            "device_key": self.key,
            "title": title or "SCC-plus",
            "body": body or "",
            "group": "SCC-plus",
        }
        status, resp = _http_post(url, payload)
        if status == 200:
            try:
                j = json.loads(resp)
                if isinstance(j, dict) and j.get("code") not in (None, 200):
                    return False, f"Bark 返回错误: {j.get('message') or resp[:160]}"
            except Exception:
                pass
            return True, ""
        return False, f"HTTP {status}: {resp[:200]}"


class WeComBot:
    """Enterprise WeChat (企业微信) Group Webhook Bot."""

    def __init__(self, url: str = ""):
        raw = (url or "").strip()
        # Allow pasting either full webhook URL or bare key
        if raw and not raw.startswith(("http://", "https://")) and re.match(r"^[A-Za-z0-9-]{16,64}$", raw):
            raw = f"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={raw}"
        self.url = raw

    def send(self, title: str, body: str, extra: dict | None = None) -> tuple[bool, str]:
        ok_url, url_err = _validate_http_url(self.url)
        if not ok_url:
            return False, f"企业微信 Webhook 地址无效: {url_err}"
        content = f"{title}\n{body}" if title else body
        status, resp = _http_post(self.url, {"msgtype": "text", "text": {"content": content}})
        if status == 200:
            try:
                j = json.loads(resp)
                if j.get("errcode", 0) != 0:
                    return False, f"企微错误 ({j.get('errcode')}): {j.get('errmsg', '')[:160]}"
            except Exception:
                pass
            return True, ""
        return False, f"HTTP {status}: {resp[:200]}"


class DingTalkBot:
    """DingTalk (钉钉) Group Custom Robot with optional SEC... HMAC-SHA256 signing."""

    def __init__(self, url: str = "", secret: str = ""):
        self.url = (url or "").strip()
        self.secret = (secret or "").strip()

    def _signed_url(self) -> str:
        if not self.secret:
            return self.url
        ts = str(int(round(time.time() * 1000)))
        str_to_sign = f"{ts}\n{self.secret}".encode("utf-8")
        mac = hmac.new(self.secret.encode("utf-8"), str_to_sign, digestmod=hashlib.sha256).digest()
        sign = urllib.parse.quote_plus(base64.b64encode(mac))
        sep = "&" if "?" in self.url else "?"
        return f"{self.url}{sep}timestamp={ts}&sign={sign}"

    def send(self, title: str, body: str, extra: dict | None = None) -> tuple[bool, str]:
        ok_url, url_err = _validate_http_url(self.url)
        if not ok_url:
            return False, f"钉钉 Webhook 地址无效: {url_err}"
        content = f"{title}\n{body}" if title else body
        status, resp = _http_post(self._signed_url(), {"msgtype": "text", "text": {"content": content}})
        if status == 200:
            try:
                j = json.loads(resp)
                if j.get("errcode", 0) != 0:
                    return False, f"钉钉错误 ({j.get('errcode')}): {j.get('errmsg', '')[:160]}"
            except Exception:
                pass
            return True, ""
        return False, f"HTTP {status}: {resp[:200]}"


class FeishuBot:
    """Feishu / Lark (飞书) Group Custom Bot v2 with optional HMAC-SHA256 signing."""

    def __init__(self, url: str = "", secret: str = ""):
        self.url = (url or "").strip()
        self.secret = (secret or "").strip()

    def send(self, title: str, body: str, extra: dict | None = None) -> tuple[bool, str]:
        ok_url, url_err = _validate_http_url(self.url)
        if not ok_url:
            return False, f"飞书 Webhook 地址无效: {url_err}"
        content = f"{title}\n{body}" if title else body
        payload: dict = {"msg_type": "text", "content": {"text": content}}
        if self.secret:
            ts = str(int(time.time()))
            key = f"{ts}\n{self.secret}".encode("utf-8")
            mac = hmac.new(key, b"", digestmod=hashlib.sha256).digest()
            payload["timestamp"] = ts
            payload["sign"] = base64.b64encode(mac).decode("utf-8")
        status, resp = _http_post(self.url, payload)
        if status == 200:
            try:
                j = json.loads(resp)
                code = j.get("code", j.get("StatusCode", 0))
                if code != 0:
                    return False, f"飞书错误 ({code}): {j.get('msg') or j.get('StatusMessage') or resp[:160]}"
            except Exception:
                pass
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
    if ctype == "wecom":
        return WeComBot(c.get("url", ""))
    if ctype == "dingtalk":
        return DingTalkBot(c.get("url", ""), c.get("secret", ""))
    if ctype == "feishu":
        return FeishuBot(c.get("url", ""), c.get("secret", ""))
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

    def enabled_channels(self, imsi: str = "", module_id: str = "", ignore_scope: bool = False) -> list[str]:
        """Return enabled channel IDs matching optional SIM/module scope."""
        out: list[str] = []
        with self._lock:
            for cid, ch in self._items.items():
                if not ch.get("enabled"):
                    continue
                scope = ch.get("scope", [])
                if not isinstance(scope, list):
                    continue
                if scope and not ignore_scope:
                    if not ((imsi and imsi in scope) or (module_id and module_id in scope)):
                        continue
                out.append(cid)
        return out

    def sms_targets(self, imsi: str, module_id: str) -> dict[str, str]:
        """Bind each queued SMS to the destination and permissions at receipt."""
        if not imsi:
            return {}
        with self._lock:
            targets = {}
            for cid in self.enabled_channels(imsi, module_id):
                ch = self._items[cid]
                data = [ch["type"], ch.get("config"), ch.get("scope", [])]
                targets[cid] = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
            return targets

    def _get_client(self, channel_id: str):
        if channel_id in self._clients:
            return self._clients[channel_id]
        ch = self._items.get(channel_id)
        if not ch or not ch.get("enabled"):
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
        expected_target: str | None = None,
    ) -> tuple[bool, str]:
        with self._lock:
            target = self.sms_targets(imsi, module_id).get(channel_id)
            if not target or (expected_target is not None and target != expected_target):
                return False, "投递已暂停，渠道已变更、未授权或缺少原始目标。请核实后手动重试"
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
        for cid in self.enabled_channels(ignore_scope=True):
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

    @staticmethod
    def test_draft(ch_cfg: dict) -> tuple[bool, str]:
        client = _build_client(ch_cfg)
        if client is None:
            return False, "不支持的渠道类型"
        name = (ch_cfg.get("name") or ch_cfg.get("type") or "新渠道").strip()
        return client.send(
            f"SCC-plus 配置测试 ({name})",
            "恭喜！收到此消息说明推送配置无误，点击「保存并立即生效」即可完成添加。",
        )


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
