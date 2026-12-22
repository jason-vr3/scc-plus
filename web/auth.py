"""SCC-plus Cookie Session authentication with PBKDF2 verification & simple rate limiting."""

from __future__ import annotations

import functools
import logging
import threading
import time
from collections import deque

from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for

from config import hash_password, is_default_password, verify_password

log = logging.getLogger("scc-plus.auth")
auth_bp = Blueprint("auth", __name__)

_RATE_LOCK = threading.Lock()
_FAILURES_IP: dict[str, deque[float]] = {}
_FAILURES_USER: dict[str, deque[float]] = {}
_LOCKED_UNTIL_IP: dict[str, float] = {}
_LOCKED_UNTIL_USER: dict[str, float] = {}
MAX_FAILURES = 5
WINDOW_SEC = 600      # 10 min sliding failure window
LOCKOUT_SEC = 900     # 15 min lockout after 5 consecutive failures


_TRUSTED_PROXY_PEERS = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}


def _client_ip() -> str:
    remote = (request.remote_addr or "unknown").strip()
    # Only trust forwarded IP headers when request arrives via local reverse proxy / cloudflared
    # (Prevents remote brute-forcers from spoofing X-Forwarded-For on direct 0.0.0.0:7578 exposure)
    if remote in _TRUSTED_PROXY_PEERS:
        for hdr in ("CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"):
            val = (request.headers.get(hdr) or "").strip()
            if val:
                return val.split(",")[0].strip()
    return remote


def _prune_rate_maps(now: float) -> None:
    if len(_FAILURES_IP) > 512:
        stale = [k for k, dq in _FAILURES_IP.items() if not dq or (now - dq[-1]) > WINDOW_SEC]
        for k in stale:
            _FAILURES_IP.pop(k, None)
    if len(_LOCKED_UNTIL_IP) > 512:
        stale_l = [k for k, exp in _LOCKED_UNTIL_IP.items() if exp <= now]
        for k in stale_l:
            _LOCKED_UNTIL_IP.pop(k, None)


def _lock_remaining(ip: str, username: str = "") -> int:
    now = time.time()
    with _RATE_LOCK:
        rem_ip = max(0.0, _LOCKED_UNTIL_IP.get(ip, 0.0) - now)
        rem_u = max(0.0, _LOCKED_UNTIL_USER.get(username.lower(), 0.0) - now) if username else 0.0
        rem = max(rem_ip, rem_u)
        return int(rem + 0.999) if rem > 0 else 0


def _record_failure(ip: str, username: str = "") -> tuple[int, int]:
    """Record login failure for both IP and username. Returns (remaining_attempts, locked_seconds)."""
    now = time.time()
    u_key = username.lower()
    with _RATE_LOCK:
        _prune_rate_maps(now)
        def _bump(bucket: dict[str, deque[float]], lock_map: dict[str, float], key: str) -> int:
            dq = bucket.setdefault(key, deque())
            while dq and (now - dq[0]) > WINDOW_SEC:
                dq.popleft()
            dq.append(now)
            if len(dq) >= MAX_FAILURES:
                lock_map[key] = now + LOCKOUT_SEC
                dq.clear()
                return LOCKOUT_SEC
            return 0

        lock_ip = _bump(_FAILURES_IP, _LOCKED_UNTIL_IP, ip)
        lock_u = _bump(_FAILURES_USER, _LOCKED_UNTIL_USER, u_key) if u_key else 0
        locked = max(lock_ip, lock_u)
        if locked > 0:
            log.warning("Login locked for %ds due to repeated failures: ip=%s user=%s", locked, ip, username)
            return 0, locked
        used_ip = len(_FAILURES_IP.get(ip, ()))
        used_u = len(_FAILURES_USER.get(u_key, ())) if u_key else 0
        rem = max(0, MAX_FAILURES - max(used_ip, used_u))
        return rem, 0


def _clear_failures(ip: str, username: str = "") -> None:
    u_key = username.lower()
    with _RATE_LOCK:
        _FAILURES_IP.pop(ip, None)
        _LOCKED_UNTIL_IP.pop(ip, None)
        if u_key:
            _FAILURES_USER.pop(u_key, None)
            _LOCKED_UNTIL_USER.pop(u_key, None)


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "未登录或会话已过期"}), 401
            return redirect(url_for("auth.login_page"))

        # Idle auto-logout enforcement (background poll requests do not extend idle timer)
        cfg = current_app.config.get("SCC_CFG")
        idle_min = int(cfg.get("web", "idle_timeout_min", default=30) or 0) if cfg else 0
        now = time.time()
        last_act = float(session.get("last_active") or now)
        if idle_min > 0 and (now - last_act) > (idle_min * 60):
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "长时间无操作，已自动安全退出", "reason": "idle"}), 401
            return redirect(url_for("auth.login_page", reason="idle"))
        if request.headers.get("X-SCC-Poll") != "1":
            session["last_active"] = now

        # If viewer was disabled or deleted after login, kick them out immediately
        if session.get("role") == "viewer":
            store = current_app.config.get("SCC_STORE")
            u = store.get_user_by_username(session.get("username", "")) if store else None
            if not u or not u.get("enabled"):
                session.clear()
                if request.path.startswith("/api/"):
                    return jsonify({"ok": False, "error": "账户已被停用或删除，请重新登录"}), 401
                return redirect(url_for("auth.login_page"))
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @functools.wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get("role", "admin") != "admin":
            return jsonify({"ok": False, "error": "权限不足：仅系统管理员可执行此操作"}), 403
        return fn(*args, **kwargs)
    return wrapper


@auth_bp.route("/login", methods=["GET"])
def login_page():
    if session.get("logged_in"):
        return redirect("/")
    cfg = current_app.config["SCC_CFG"]
    default_pw = is_default_password(cfg.get("web", "password", default="admin"))
    return render_template("login.html", default_pw=default_pw)


@auth_bp.route("/api/login", methods=["POST"])
def api_login():
    ip = _client_ip()
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    remember = bool(data.get("remember", True))

    rem_lock = _lock_remaining(ip, username)
    if rem_lock > 0:
        mins, secs = divmod(rem_lock, 60)
        wait_txt = f"{mins} 分 {secs} 秒" if mins else f"{secs} 秒"
        return jsonify({"ok": False, "error": f"登录错误次数过多，账户已锁定，请 {wait_txt} 后再试"}), 429

    cfg = current_app.config["SCC_CFG"]
    expected_user = cfg.get("web", "username", default="admin")
    expected_pw = cfg.get("web", "password", default="admin")

    # 1. Super-admin login (from config.yaml)
    if username == expected_user and verify_password(expected_pw, password):
        _clear_failures(ip, username)
        session.clear()
        session["logged_in"] = True
        session["username"] = username
        session["role"] = "admin"
        session["last_active"] = time.time()
        session.permanent = remember
        return jsonify(
            {
                "ok": True,
                "username": username,
                "role": "admin",
                "default_pw": is_default_password(expected_pw),
            }
        )

    # 2. Ordinary read-only user login (from SQLite users table)
    store = current_app.config.get("SCC_STORE")
    if store and username:
        u = store.get_user_by_username(username)
        if u and verify_password(u["password"], password):
            if not u.get("enabled"):
                return jsonify({"ok": False, "error": "该普通账户已被管理员停用"}), 403
            _clear_failures(ip, username)
            store.touch_user_login(username)
            session.clear()
            session["logged_in"] = True
            session["username"] = username
            session["role"] = u.get("role") or "viewer"
            session["last_active"] = time.time()
            session.permanent = remember
            return jsonify({"ok": True, "username": username, "role": session["role"], "default_pw": False})

    rem_tries, locked_sec = _record_failure(ip, username)
    if locked_sec > 0:
        return jsonify({"ok": False, "error": f"连续错误 {MAX_FAILURES} 次，已锁定 {LOCKOUT_SEC // 60} 分钟"}), 429
    return jsonify({"ok": False, "error": f"用户名或密码错误（还可尝试 {rem_tries} 次，超限将锁定 {LOCKOUT_SEC // 60} 分钟）"}), 401


@auth_bp.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    if request.method == "POST" or request.path.startswith("/api/"):
        return jsonify({"ok": True})
    return redirect(url_for("auth.login_page"))


@auth_bp.route("/api/account", methods=["GET"])
@login_required
def api_account():
    cfg = current_app.config["SCC_CFG"]
    role = session.get("role", "admin")
    uname = session.get("username") or cfg.get("web", "username", default="admin")
    return jsonify(
        {
            "ok": True,
            "username": uname,
            "role": role,
            "idle_timeout_min": int(cfg.get("web", "idle_timeout_min", default=30) or 0),
            "default_pw": (role == "admin") and is_default_password(cfg.get("web", "password", default="admin")),
        }
    )


@auth_bp.route("/api/account/idle_timeout", methods=["POST"])
@admin_required
def api_set_idle_timeout():
    cfg = current_app.config["SCC_CFG"]
    data = request.get_json(force=True, silent=True) or {}
    try:
        mins = int(data.get("idle_timeout_min", 30))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "超时分钟数必须是整数"})
    if mins < 0 or mins > 1440:
        return jsonify({"ok": False, "error": "范围需在 0 ~ 1440 分钟之间（0 表示关闭）"})
    cfg.update({"web": {"idle_timeout_min": mins}})
    return jsonify(
        {
            "ok": True,
            "idle_timeout_min": mins,
            "msg": f"已设置为 {mins} 分钟无操作自动退出" if mins > 0 else "已关闭无操作自动退出",
        }
    )


@auth_bp.route("/api/account/change", methods=["POST"])
@login_required
def api_account_change():
    data = request.get_json(force=True, silent=True) or {}
    old_pw = data.get("old_password") or ""
    new_user = (data.get("username") or "").strip()
    new_pw = data.get("new_password") or ""
    role = session.get("role", "admin")

    if len(new_pw) < 6:
        return jsonify({"ok": False, "error": "新密码至少 6 位"})

    if role == "admin":
        cfg = current_app.config["SCC_CFG"]
        if not verify_password(cfg.get("web", "password", default="admin"), old_pw):
            return jsonify({"ok": False, "error": "旧密码不正确"})
        if not new_user:
            return jsonify({"ok": False, "error": "用户名不能为空"})
        store = current_app.config.get("SCC_STORE")
        if store and store.get_user_by_username(new_user):
            return jsonify({"ok": False, "error": "该用户名已被普通用户占用"})
        cfg.set_credentials(new_user, new_pw)
        session.clear()
        return jsonify({"ok": True, "msg": "管理员账户与密码已更新（已加密保存），请重新登录"})

    # Ordinary viewer changing own password
    store = current_app.config["SCC_STORE"]
    cur_user = session.get("username", "")
    u = store.get_user_by_username(cur_user)
    if not u or not verify_password(u["password"], old_pw):
        return jsonify({"ok": False, "error": "旧密码不正确"})
    store.update_user_password(cur_user, hash_password(new_pw))
    session.clear()
    return jsonify({"ok": True, "msg": "密码已修改，请重新登录"})


# ----------------------------------------------------------------------
# Admin-only Ordinary User Management (RBAC)
# ----------------------------------------------------------------------
@auth_bp.route("/api/users", methods=["GET"])
@admin_required
def api_users_list():
    store = current_app.config["SCC_STORE"]
    return jsonify({"ok": True, "users": store.list_users()})


@auth_bp.route("/api/users", methods=["POST"])
@admin_required
def api_users_create():
    import re
    import sqlite3

    cfg = current_app.config["SCC_CFG"]
    store = current_app.config["SCC_STORE"]
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    note = (data.get("note") or "").strip()

    if not re.fullmatch(r"[A-Za-z0-9_.-]{2,32}", username):
        return jsonify({"ok": False, "error": "用户名需为 2~32 位字母/数字/下划线"})
    if username == cfg.get("web", "username", default="admin"):
        return jsonify({"ok": False, "error": "不能与系统管理员用户名重复"})
    if len(password) < 6:
        return jsonify({"ok": False, "error": "密码至少 6 位"})

    try:
        uid = store.create_user(username, hash_password(password), role="viewer", note=note)
    except sqlite3.IntegrityError:
        return jsonify({"ok": False, "error": f"用户 {username} 已存在"})
    return jsonify({"ok": True, "id": uid, "msg": f"已创建普通只读用户 {username}"})


@auth_bp.route("/api/users/<int:uid>/toggle", methods=["POST"])
@admin_required
def api_users_toggle(uid: int):
    store = current_app.config["SCC_STORE"]
    data = request.get_json(force=True, silent=True) or {}
    enabled = bool(data.get("enabled", True))
    store.set_user_enabled(uid, enabled)
    return jsonify({"ok": True})


@auth_bp.route("/api/users/<int:uid>/reset", methods=["POST"])
@admin_required
def api_users_reset(uid: int):
    store = current_app.config["SCC_STORE"]
    data = request.get_json(force=True, silent=True) or {}
    pw = data.get("password")
    note = data.get("note")
    pw_hash = None
    if pw is not None and pw != "":
        if len(pw) < 6:
            return jsonify({"ok": False, "error": "新密码至少 6 位"})
        pw_hash = hash_password(pw)
    store.update_user_by_id(uid, password_hash=pw_hash, note=note)
    return jsonify({"ok": True, "msg": "已更新用户信息"})


@auth_bp.route("/api/users/<int:uid>", methods=["DELETE"])
@admin_required
def api_users_delete(uid: int):
    store = current_app.config["SCC_STORE"]
    store.delete_user(uid)
    return jsonify({"ok": True})
