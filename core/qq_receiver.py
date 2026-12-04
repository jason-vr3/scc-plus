"""SCC-plus QQ Bot WebSocket receiver (multi-bot capable: captures openids & handles /commands)."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.request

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
        self._stop = threading.Event()
        self._ws = None
        self._seq = None
        self._heartbeat_interval = 45.0

    def signature(self) -> tuple:
        return (self.app_id, self.app_secret, self.allowed_openid, self.allow_commands)

    def stop(self) -> None:
        self._stop.set()
        try:
            if self._ws:
                self._ws.close()
        except Exception:
            pass

    def _get_gateway(self, token: str) -> str:
        req = urllib.request.Request(
            "https://api.sgroup.qq.com/gateway/bot",
            headers={"Authorization": f"QQBot {token}", "X-Union-Appid": self.app_id},
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode())
            return data.get("url", "wss://api.sgroup.qq.com/websocket")

    def _on_message(self, ws, message: str) -> None:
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
                def _reply(text: str, _mid=msg_id, _oid=openid):
                    self.bot.send("", text, msg_id=_mid, to_openid=_oid)

                threading.Thread(
                    target=self.command_router.dispatch,
                    args=(content, _reply),
                    daemon=True,
                ).start()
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

    def _heartbeat_loop(self) -> None:
        while not self._stop.wait(self._heartbeat_interval):
            try:
                if self._ws and getattr(self._ws, "sock", None) and self._ws.sock.connected:
                    self._ws.send(json.dumps({"op": 1, "d": self._seq}))
            except Exception:
                break

    def run(self) -> None:
        if not HAS_WS:
            log.warning("websocket-client not installed; QQ receiver disabled")
            return
        while not self._stop.is_set():
            try:
                token = self.bot.get_token()
                if not token:
                    self._stop.wait(60)
                    continue
                url = self._get_gateway(token)
                self._ws = websocket.WebSocketApp(
                    url,
                    on_message=self._on_message,
                    on_error=lambda ws, e: log.warning("QQ WS [%s] error: %s", self.channel_id, e),
                    on_close=lambda ws, *a: log.info("QQ WS [%s] closed", self.channel_id),
                )
                threading.Thread(target=self._heartbeat_loop, daemon=True).start()
                self._ws.run_forever(ping_interval=20, ping_timeout=10)
            except Exception as e:
                log.warning("QQ WS [%s] loop error: %s", self.channel_id, e)
            if not self._stop.is_set():
                self._stop.wait(10)
