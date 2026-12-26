"""SCC-plus unified interactive Bot Command Engine (shared by Telegram & QQ bots).

Supported commands (admin chat_id / openid only):
  /help                         - Show help
  /list                         - List all modules (index, alias, signal, number, unread)
  /status [module]              - Detailed module status
  /sms [module] [count]         - Recent incoming SMS (default 5)
  /send <module> <to> <text>    - Send SMS remotely
  /esim [module]                - List eSIM profiles on module (numbered 1..N)
  /switch <module> <idx|iccid>  - Switch active eSIM profile remotely
"""

from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request

from core.esim import EsimError
from core.notify import http_get_egress
from core.sms_submission import submit_sms

log = logging.getLogger("scc-plus.botcmd")


class BotCommandRouter:
    """Stateless command parser & executor shared across all bot channels."""

    def __init__(self, pool, store, esim_mgr):
        self.pool = pool
        self.store = store
        self.esim_mgr = esim_mgr
        self._profile_lists: dict[str, tuple] = {}

    def _ordered_workers(self) -> list:
        return list(self.pool.workers.values())

    def _resolve_worker(self, token: str | None):
        workers = self._ordered_workers()
        if not workers:
            return None, "当前没有在线启用的模块"
        if not token:
            if len(workers) == 1:
                return workers[0], ""
            return None, "当前有多个模块，请指定模块编号（如 1）或别名，先用 /list 查看"
        t = token.strip()
        if t.isdigit():
            idx = int(t)
            if 1 <= idx <= len(workers):
                return workers[idx - 1], ""
        exact = [w for w in workers if t in (w.imei, w.alias)]
        matches = exact or [
            w for w in workers if w.imei.endswith(t)
            or ((imsi := w.get_snapshot().get("imsi")) and self.store.get_sim_label(imsi).startswith(t))
        ]
        if len(matches) == 1:
            return matches[0], ""
        if matches:
            return None, "模块匹配不唯一，请先用 /list 查看编号"
        return None, f"未找到模块「{t}」，请先用 /list 查看编号"

    def dispatch(self, raw_text: str, reply_fn) -> str:
        """Parse command text, execute (synchronously or async), send reply via reply_fn."""
        text = (raw_text or "").strip()
        if not text.startswith("/"):
            return ""
        parts = text.split()
        cmd = parts[0].split("@")[0].lower()
        args = parts[1:]

        try:
            if cmd in ("/help", "/start"):
                msg = self._cmd_help()
            elif cmd == "/list":
                msg = self._cmd_list()
            elif cmd == "/status":
                msg = self._cmd_status(args)
            elif cmd == "/sms":
                msg = self._cmd_sms(args)
            elif cmd == "/send":
                msg = self._cmd_send(args, reply_fn)
            elif cmd == "/esim":
                msg = self._cmd_esim(args)
            elif cmd == "/switch":
                msg = self._cmd_switch(args, reply_fn)
            else:
                msg = f"未知指令 {cmd}\n发送 /help 查看全部可用指令。"
        except Exception as e:
            log.warning("bot command %s error: %s", cmd, e)
            msg = f"指令执行异常: {e}"

        if msg:
            try:
                reply_fn(msg)
            except Exception as e:
                log.warning("bot reply failed: %s", e)
        return msg

    def _cmd_help(self) -> str:
        return (
            "📡 SCC-plus 机器人指令\n"
            "/list - 查看所有模块总览\n"
            "/status [模块] - 查看模块详情\n"
            "/sms [模块] [条数] - 查看最近短信(默认5条)\n"
            "/send <模块> <号码> <内容> - 远程发短信\n"
            "/esim [模块] - 查看卡槽 eSIM 列表\n"
            "/switch <模块> <序号或ICCID> - 远程切 eSIM 卡\n"
            "提示：模块可填 /list 里的序号(如 1)或别名"
        )

    def _cmd_list(self) -> str:
        workers = self._ordered_workers()
        if not workers:
            return "当前没有已启用的模块。"
        counts = self.store.sms_counts_by_imsi()
        lines = ["📱 模块列表"]
        for i, w in enumerate(workers, start=1):
            snap = w.get_snapshot()
            st = "🟢在线" if snap.get("online") else "🔴离线"
            imsi = snap.get("imsi", "")
            sim_lbl = self.store.get_sim_label(imsi) if imsi else "无卡"
            sig = snap.get("signal") or {}
            sig_txt = f"{sig['dbm']}dBm" if sig.get("dbm") is not None else "无信号"
            unread = counts.get(imsi, {}).get("unread", 0) if imsi else 0
            un_txt = f" · {unread}未读" if unread else ""
            lines.append(f"{i}. {w.alias} [{st}]\n   卡: {sim_lbl} | {snap.get('carrier') or '-'} | {sig_txt}{un_txt}")
        return "\n".join(lines)

    def _cmd_status(self, args: list[str]) -> str:
        w, err = self._resolve_worker(args[0] if args else None)
        if not w:
            return err
        snap = w.get_snapshot()
        imsi = snap.get("imsi", "")
        sim_lbl = self.store.get_sim_label(imsi) if imsi else "无卡"
        sig = snap.get("signal") or {}
        sig_txt = f"RSSI {sig.get('rssi')} ({sig.get('dbm')}dBm)" if sig.get("dbm") is not None else "无信号"
        return (
            f"📱 模块详情: {w.alias}\n"
            f"状态: {'在线' if snap.get('online') else '离线'}\n"
            f"号码: {sim_lbl}\n"
            f"运营商: {snap.get('carrier') or '-'}\n"
            f"信号: {sig_txt}\n"
            f"IMEI: {w.imei}\n"
            f"IMSI: {imsi or '-'}\n"
            f"串口: {w.port}"
        )

    def _cmd_sms(self, args: list[str]) -> str:
        limit = 5
        imsi = ""
        title = "全部号码"
        if args:
            w, err = self._resolve_worker(args[0])
            if not w:
                return err
            imsi = w.get_snapshot().get("imsi", "")
            if not imsi:
                return f"{w.alias} 的 SIM 身份未确认，无法查询短信"
            title = f"{w.alias} ({self.store.get_sim_label(imsi)})"
            if len(args) >= 2 and args[1].isdigit():
                limit = min(max(int(args[1]), 1), 15)

        msgs = self.store.query_sms(imsi=imsi, limit=limit)
        if not msgs:
            return f"💬 {title} 暂无短信记录。"
        lines = [f"💬 最近 {len(msgs)} 条短信 ({title})"]
        for m in msgs:
            arrow = "⬅️" if m["direction"] == "in" else "➡️"
            t = m.get("sms_time") or m.get("created_at") or ""
            lines.append(f"{arrow} {m.get('sender')} ({t})\n{(m.get('body') or '')[:120]}")
        return "\n\n".join(lines)

    def _cmd_send(self, args: list[str], reply_fn) -> str:
        if len(args) < 3:
            return "用法: /send <模块序号/别名> <对方号码> <短信内容>\n示例: /send 1 10086 CXLL"
        w, err = self._resolve_worker(args[0])
        if not w:
            return err
        to = args[1].strip()
        body = " ".join(args[2:]).strip()
        imsi = w.get_snapshot().get("imsi", "")
        if not imsi:
            return "SIM 身份未确认，无法发送短信"
        digits = to[1:] if to.startswith("+") else to
        if not digits.isascii() or not digits.isdigit() or len(digits) > 20 or not body:
            return "请检查收件人号码和短信内容"

        def _do():
            res = submit_sms(w, self.store, to, body, imsi, op_name="bot_sms_send")
            if res["ok"]:
                title = "⚠️ " + res["warning"] if res.get("warning") else "✅ 短信已提交"
                message = f"{title}\n模块: {w.alias}\n收件人: {to}\n分段: {res['segments']}\n内容: {body}"
            else:
                message = f"⚠️ {res['error']}\n模块: {w.alias}\n收件人: {to}"
            try:
                reply_fn(message)
            except Exception as exc:
                log.warning("SMS bot reply failed (%s)", type(exc).__name__)

        threading.Thread(target=_do, daemon=True).start()
        return f"⏳ 已受理发信请求 ({w.alias} -> {to})，发送完成后回执…"

    def _cmd_esim(self, args: list[str]) -> str:
        w, err = self._resolve_worker(args[0] if args else None)
        if not w:
            return err
        try:
            ov = self.esim_mgr.get_overview(w, force_probe=True)
        except EsimError as e:
            return f"❌ 读取 eSIM 失败: {e}"
        if not ov.get("ok"):
            return f"❌ {ov.get('error') or '读取 eSIM 失败'}"
        profs = ov.get("profiles") or []
        self._profile_lists[w.imei] = (ov.get("eid"), ov.get("aid"), tuple(p.get("iccid") for p in profs))
        if not profs:
            return f"💳 {w.alias} ({ov.get('card_brand')}) 内暂无 eSIM Profile。"
        lines = [f"💳 {w.alias} eSIM 列表 ({ov.get('card_brand')})"]
        for i, p in enumerate(profs, start=1):
            is_en = str(p.get("profileState") or p.get("state") or "").lower() == "enabled"
            st = "✅已启用" if is_en else "○ 停用"
            name = p.get("profileNickname") or p.get("profileName") or p.get("serviceProviderName") or "未命名"
            lines.append(f"{i}. {name} [{st}]\n   ICCID: {p.get('iccid')}")
        lines.append("\n切卡用法: /switch <模块> <序号或ICCID>")
        return "\n".join(lines)

    def _cmd_switch(self, args: list[str], reply_fn) -> str:
        if len(args) < 2:
            return "用法: /switch <模块序号/别名> <eSIM序号或ICCID>\n示例: /switch 1 2"
        w, err = self._resolve_worker(args[0])
        if not w:
            return err
        target = args[1].strip()

        def _do():
            try:
                ov = self.esim_mgr.get_overview(w, force_probe=True)
                eid, aid = ov.get("eid"), ov.get("aid")
                if not ov.get("ok") or not eid or not aid:
                    reply_fn("❌ 无法核实 eSIM 身份，未切卡")
                    return
                ids = tuple(p.get("iccid") for p in ov.get("profiles") or [])
                iccid = target
                if len(target) <= 3 and target.isdigit():
                    if self._profile_lists.get(w.imei) != (eid, aid, ids):
                        reply_fn("❌ 请先用 /esim 获取当前卡的最新序号，未切卡")
                        return
                    idx = int(target)
                    if not 1 <= idx <= len(ids):
                        reply_fn(f"❌ 序号超出范围 (1~{len(ids)})")
                        return
                    iccid = ids[idx - 1]
                if not iccid or ids.count(iccid) != 1:
                    reply_fn("❌ ICCID 未唯一匹配，未切卡")
                    return
                res = self.esim_mgr.switch_profile(
                    w, iccid=iccid, action="enable", soft_reset=True, expected_eid=eid, expected_aid=aid,
                )
                if not res.get("ok"):
                    reply_fn(f"❌ 切卡失败，{res.get('error') or '请核对卡内状态'}")
                elif not res.get("modem_iccid_verified") or res.get("warning"):
                    reply_fn(f"⚠️ 卡内已启用，模组仍待核验。{res.get('warning') or '请刷新状态'}")
                else:
                    reply_fn(f"✅ {w.alias} 卡内已启用，模组已核实 ICCID {iccid}。入网状态待刷新。")
            except (EsimError, Exception) as e:
                reply_fn(f"❌ eSIM 切卡失败 ({w.alias}): {e}")

        threading.Thread(target=_do, daemon=True).start()
        return f"⏳ 正在为 {w.alias} 切换 eSIM ({target}) 并重载 SIM，约需 15~30 秒…"


class TelegramPoller(threading.Thread):
    """Lightweight stdlib Telegram Bot long-poller (no public IP or webhook required)."""

    # Cache of recently seen chats per bot_id prefix -> {chat_id: {"name": ..., "username": ..., "last_seen": ...}}
    SEEN_CHATS: dict[str, dict[str, dict]] = {}
    _SEEN_LOCK = threading.Lock()

    @classmethod
    def record_seen_chat(cls, bot_token: str, chat: dict | None, text: str = "") -> None:
        if not bot_token or not isinstance(chat, dict):
            return
        cid = str(chat.get("id", "")).strip()
        if not cid:
            return
        bot_id = bot_token.split(":", 1)[0].strip()
        name_parts = [str(chat.get("title") or "").strip(), str(chat.get("first_name") or "").strip(), str(chat.get("last_name") or "").strip()]
        name = " ".join(p for p in name_parts if p).strip()
        uname = str(chat.get("username") or "").strip()
        with cls._SEEN_LOCK:
            bucket = cls.SEEN_CHATS.setdefault(bot_id, {})
            bucket[cid] = {
                "chat_id": cid,
                "name": name,
                "username": uname,
                "type": str(chat.get("type") or "private"),
                "last_msg": (text or "")[:30],
                "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
            }

    @classmethod
    def get_seen_chats(cls, bot_token: str) -> list[dict]:
        bot_id = (bot_token or "").split(":", 1)[0].strip()
        with cls._SEEN_LOCK:
            return list((cls.SEEN_CHATS.get(bot_id) or {}).values())

    def __init__(self, channel_id: str, bot, router: BotCommandRouter):
        super().__init__(daemon=True, name=f"tg-poll-{channel_id[:8]}")
        self.channel_id = channel_id
        self.bot = bot
        self.bot_token = bot.bot_token
        self.allowed_chat_id = str(bot.chat_id).strip()
        self.router = router
        self._stop_evt = threading.Event()
        self._offset = 0

    def signature(self) -> tuple:
        return (self.bot_token, self.allowed_chat_id)

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:
        log.info("Telegram poller started for channel %s", self.channel_id)
        while not self._stop_evt.is_set():
            try:
                url = f"https://api.telegram.org/bot{self.bot_token}/getUpdates?timeout=25&offset={self._offset}"
                st, raw = http_get_egress(url, headers={"User-Agent": "SCC-plus/1.8"}, timeout=35)
                if self._stop_evt.is_set():
                    break
                if st != 200:
                    self._stop_evt.wait(10)
                    continue
                data = json.loads(raw)
                if not data.get("ok"):
                    self._stop_evt.wait(10)
                    continue
                for upd in data.get("result") or []:
                    uid = upd.get("update_id")
                    if type(uid) is not int or not 0 <= uid < 2**63:
                        continue
                    if uid >= self._offset:
                        self._offset = uid + 1
                    msg = upd.get("message") or upd.get("channel_post") or {}
                    chat_obj = msg.get("chat") or (upd.get("my_chat_member") or {}).get("chat") or {}
                    chat_id = str(chat_obj.get("id", "")).strip()
                    text = (msg.get("text") or "").strip()
                    is_send = text.startswith("/") and text.split(maxsplit=1)[0].split("@", 1)[0].lower() == "/send"
                    if chat_id:
                        self.record_seen_chat(self.bot_token, chat_obj, "/send" if is_send else text)
                    if not text.startswith("/"):
                        continue
                    if not self.allowed_chat_id or chat_id != self.allowed_chat_id:
                        log.debug("TG [%s] ignored command from unauthorized chat_id=%s", self.channel_id, chat_id)
                        continue
                    if self._stop_evt.is_set():
                        break
                    if is_send:
                        # Restarted or overlapping pollers can see the same update.
                        # The public bot ID is stable across channel and token changes.
                        bot_id = self.bot_token.partition(":")[0].strip()
                        try:
                            if not bot_id or not self.router.store.claim_telegram_send(bot_id, uid):
                                continue
                        except Exception as exc:
                            log.warning("TG [%s] SMS command skipped, cannot record update (%s)",
                                        self.channel_id, type(exc).__name__)
                            self.bot.send("", "无法登记这条短信指令，已停止处理。请核对以往提交记录，勿重复发送。",
                                          to_chat_id=chat_id)
                            continue
                    self.router.dispatch(
                        text, lambda reply, _cid=chat_id: not self._stop_evt.is_set()
                        and self.bot.send("", reply, to_chat_id=_cid),
                    )
            except Exception as e:
                log.debug("TG poller [%s] error: %s", self.channel_id, e)
                self._stop_evt.wait(5)
        log.info("Telegram poller stopped for channel %s", self.channel_id)
