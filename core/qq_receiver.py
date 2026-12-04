"""SCC-plus QQ Bot WebSocket receiver (hot-start/stop capable, captures openids)."""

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
    """Outbound WebSocket to QQ Bot gateway to capture C2C/Group openids."""

    def __init__(self, app_id: str, app_secret: str, get_token_fn, openid_store: QQOpenIDStore):
        super().__init__(daemon=True, name="qq-receiver")
        self.app_id = app_id
        self.app_secret = app_secret
        self.get_token_fn = get_token_fn
        self.openid_store = openid_store
        self._stop = threading.Event()
        self._ws = None
        self._seq = None
        self._heartbeat_interval = 45.0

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
            token = self.get_token_fn()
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
            openid = author.get("user_openid", "")
            if openid:
                self.openid_store.save("c2c", openid, author.get("username", ""), {"last_msg": d.get("content", "")[:50]})
        elif t == "GROUP_AT_MESSAGE_CREATE":
            author = d.get("author", {})
            member_openid = author.get("member_openid", "")
            if member_openid:
                self.openid_store.save(
                    "group",
                    member_openid,
                    author.get("username", ""),
                    {"group_openid": d.get("group_openid", ""), "last_msg": d.get("content", "")[:50]},
                )
        elif t == "FRIEND_ADD":
            author = d.get("author", {})
            openid = author.get("user_openid", "")
            if openid:
                self.openid_store.save("c2c", openid, author.get("username", ""))

    def _heartbeat_loop(self) -> None:
        while not self._stop.wait(self._heartbeat_interval):
            try:
                if self._ws and getattr(self._ws, "sock", None) and self._ws.sock.connected:
                    self._ws.send(json.dumps({"op": 1, "d": self._seq}))
            except Exception:
                break

    def run(self) -> None:
        if not HAS_WS:
            log.warning("websocket-client not installed; QQ openid capture disabled")
            return
        while not self._stop.is_set():
            try:
                token = self.get_token_fn()
                if not token:
                    self._stop.wait(60)
                    continue
                url = self._get_gateway(token)
                self._ws = websocket.WebSocketApp(
                    url,
                    on_message=self._on_message,
                    on_error=lambda ws, e: log.warning("QQ WS error: %s", e),
                    on_close=lambda ws, *a: log.info("QQ WS closed"),
                )
                threading.Thread(target=self._heartbeat_loop, daemon=True).start()
                self._ws.run_forever(ping_interval=20, ping_timeout=10)
            except Exception as e:
                log.warning("QQ WS loop error: %s", e)
            if not self._stop.is_set():
                self._stop.wait(10)
