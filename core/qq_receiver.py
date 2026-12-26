"""SCC-plus QQ Bot WebSocket receiver (multi-bot capable: captures openids & handles /commands)."""

from __future__ import annotations

import json
import logging
import os
import socket
import ssl
import threading
import time
import urllib.parse

from core.notify import _resolve_ipv4_via_source, get_active_egress, http_get_egress

log = logging.getLogger("scc-plus.qq")

INTENTS_C2C_GROUP = 1 << 25

try:
    import websocket
    HAS_WS = True
except ImportError:
    HAS_WS = False


class QQOpenIDStore:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()

    def load(self) -> dict:
        with self._lock:
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except (FileNotFoundError, json.JSONDecodeError, OSError):
                return {"c2c": {}, "group": {}}

    def save(self, kind: str, openid: str, name: str = "", extra: dict | None = None) -> None:
        with self._lock:
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception:
                data = {"c2c": {}, "group": {}}
            entry = data.setdefault(kind, {}).get(openid, {})
            entry.update(
                {
                    "name": name or entry.get("name", ""),
                    "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "extra": extra or entry.get("extra", {}),
                }
            )
            data[kind][openid] = entry
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
            log.info("QQ openid captured [%s]: %s (%s)", kind, openid, name)


class QQReceiver(threading.Thread):
    """Outbound WebSocket to QQ Bot gateway: captures openids & optionally routes admin /commands."""

    def __init__(
        self,
        channel_id: str,
        bot,
        openid_store: QQOpenIDStore,
        allow_commands: bool = False,
        command_router=None,
    ):
        super().__init__(daemon=True, name=f"qq-ws-{channel_id[:8]}")
        self.channel_id = channel_id
        self.bot = bot
        self.app_id = bot.app_id
        self.app_secret = bot.app_secret
        self.allowed_openid = bot.openid
        self.allow_commands = allow_commands
        self.command_router = command_router
        self.openid_store = openid_store
        self._stop_evt = threading.Event()
        self._ws = None
        self._connection_closed = threading.Event()
        self._seq = None
        self._heartbeat_interval = 45.0

    def signature(self) -> tuple:
        return (self.app_id, self.app_secret, self.allowed_openid, self.allow_commands)

    def stop(self) -> None:
        self._stop_evt.set()
        self._connection_closed.set()
        try:
            if self._ws:
                self._ws.close()
        except Exception:
            pass

    def _get_gateway(self, token: str) -> str:
        st, raw = http_get_egress(
            "https://api.sgroup.qq.com/gateway/bot",
            headers={"Authorization": f"QQBot {token}", "X-Union-Appid": self.app_id},
            timeout=15,
        )
        data = json.loads(raw) if st == 200 else {}
        return data.get("url", "wss://api.sgroup.qq.com/websocket")

    def _on_message(self, ws, message: str) -> None:
        if self._stop_evt.is_set() or ws is not self._ws:
            return
        try:
            payload = json.loads(message)
        except json.JSONDecodeError:
            return
        op = payload.get("op")
        if op == 10:
            self._heartbeat_interval = payload.get("d", {}).get("heartbeat_interval", 45000) / 1000.0
            token = self.bot.get_token()
            if not token:
                return
            ws.send(
                json.dumps(
                    {
                        "op": 2,
                        "d": {
                            "token": f"QQBot {token}",
                            "intents": INTENTS_C2C_GROUP,
                            "shard": [0, 1],
                            "properties": {"$os": "linux", "$browser": "scc-plus", "$device": "scc-plus"},
                        },
                    }
                )
            )
        elif op == 0:
            if payload.get("s") is not None:
                self._seq = payload["s"]
            self._handle_event(payload.get("t", ""), payload.get("d", {}))
        elif op == 7:
            ws.close()

    def _handle_event(self, t: str, d: dict) -> None:
        if t == "C2C_MESSAGE_CREATE":
            author = d.get("author", {})
            openid = (author.get("user_openid") or "").strip()
            content = (d.get("content") or "").strip()
            msg_id = (d.get("id") or "").strip()
            if openid:
                self.openid_store.save(
                    "c2c",
                    openid,
                    author.get("username", ""),
                    {"app_id": self.app_id, "last_msg": content[:50]},
                )
            # Route slash commands ONLY from configured admin openid when allow_commands is enabled
            if (
                self.allow_commands
                and self.command_router is not None
                and self.allowed_openid
                and openid == self.allowed_openid
                and content.startswith("/")
            ):
                closed = self._connection_closed

                def _reply(text: str, _mid=msg_id, _oid=openid):
                    if not self._stop_evt.is_set():
                        self.bot.send("", text, msg_id=_mid, to_openid=_oid)

                def _dispatch():
                    if not closed.is_set() and not self._stop_evt.is_set():
                        self.command_router.dispatch(content, _reply)

                threading.Thread(target=_dispatch, daemon=True).start()
        elif t == "GROUP_AT_MESSAGE_CREATE":
            author = d.get("author", {})
            member_openid = author.get("member_openid", "")
            if member_openid:
                self.openid_store.save(
                    "group",
                    member_openid,
                    author.get("username", ""),
                    {"app_id": self.app_id, "group_openid": d.get("group_openid", ""), "last_msg": (d.get("content") or "")[:50]},
                )
        elif t == "FRIEND_ADD":
            author = d.get("author", {})
            openid = author.get("user_openid", "")
            if openid:
                self.openid_store.save("c2c", openid, author.get("username", ""), {"app_id": self.app_id})

    def _heartbeat_loop(self, ws, closed) -> None:
        while not closed.wait(self._heartbeat_interval):
            if self._stop_evt.is_set() or ws is not self._ws:
                break
            try:
                if getattr(ws, "sock", None) and ws.sock.connected:
                    ws.send(json.dumps({"op": 1, "d": self._seq}))
            except Exception:
                break

    def _open_egress_socket(self, url: str):
        """If cellular bot egress is active, pre-connect a source-bound TLS/TCP socket over 4G."""
        eg = get_active_egress()
        if not eg or not eg.get("src_ip"):
            return None
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        src_ip = eg["src_ip"]
        target_ip = _resolve_ipv4_via_source(host, src_ip, eg.get("dns") or []) or host
        raw_sock = socket.create_connection((target_ip, port), timeout=15, source_address=(src_ip, 0))
        if parsed.scheme == "wss":
            ctx = ssl.create_default_context()
            return ctx.wrap_socket(raw_sock, server_hostname=host)
        return raw_sock

    def run(self) -> None:
        if not HAS_WS:
            log.warning("websocket-client not installed; QQ receiver disabled")
            return
        while not self._stop_evt.is_set():
            pre_sock = None
            try:
                token = self.bot.get_token()
                if not token:
                    self._stop_evt.wait(60)
                    continue
                url = self._get_gateway(token)
                try:
                    pre_sock = self._open_egress_socket(url)
                except Exception as e:
                    log.warning("QQ WS [%s] 4G egress socket failed (%s), falling back to default", self.channel_id, e)
                    pre_sock = None
                self._ws = websocket.WebSocketApp(
                    url,
                    socket=pre_sock,
                    on_message=self._on_message,
                    on_error=lambda ws, e: log.warning("QQ WS [%s] error: %s", self.channel_id, e),
                    on_close=lambda ws, *a: log.info("QQ WS [%s] closed", self.channel_id),
                )
                self._connection_closed = threading.Event()
                self._seq = None
                if self._stop_evt.is_set():
                    break
                threading.Thread(
                    target=self._heartbeat_loop, args=(self._ws, self._connection_closed), daemon=True,
                ).start()
                self._ws.run_forever(ping_interval=20, ping_timeout=10)
            except Exception as e:
                log.warning("QQ WS [%s] loop error: %s", self.channel_id, e)
            finally:
                self._connection_closed.set()
                self._ws = None
                if pre_sock is not None:
                    try:
                        pre_sock.close()
                    except Exception:
                        pass
            if not self._stop_evt.is_set():
                self._stop_evt.wait(10)
