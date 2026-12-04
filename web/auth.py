"""SCC-plus Cookie Session authentication with PBKDF2 verification & simple rate limiting."""

from __future__ import annotations

import functools
import threading
import time
from collections import deque

from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for

from config import is_default_password, verify_password

auth_bp = Blueprint("auth", __name__)

_RATE_LOCK = threading.Lock()
_FAILURES: dict[str, deque[float]] = {}
MAX_FAILURES = 10
WINDOW_SEC = 300


def _client_ip() -> str:
    return (request.headers.get("X-Forwarded-For") or request.remote_addr or "unknown").split(",")[0].strip()


def _is_rate_limited(ip: str) -> bool:
    now = time.time()
    with _RATE_LOCK:
        dq = _FAILURES.get(ip)
        if not dq:
            return False
        while dq and (now - dq[0]) > WINDOW_SEC:
            dq.popleft()
        return len(dq) >= MAX_FAILURES


def _record_failure(ip: str) -> None:
    now = time.time()
    with _RATE_LOCK:
        dq = _FAILURES.setdefault(ip, deque())
        dq.append(now)


def _clear_failures(ip: str) -> None:
    with _RATE_LOCK:
        _FAILURES.pop(ip, None)


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "未登录或会话已过期"}), 401
            return redirect(url_for("auth.login_page"))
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
    if _is_rate_limited(ip):
        return jsonify({"ok": False, "error": "登录尝试过于频繁，请 5 分钟后再试"}), 429
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    remember = bool(data.get("remember", True))

    cfg = current_app.config["SCC_CFG"]
    expected_user = cfg.get("web", "username", default="admin")
    expected_pw = cfg.get("web", "password", default="admin")

    if username == expected_user and verify_password(expected_pw, password):
        _clear_failures(ip)
        session.clear()
        session["logged_in"] = True
        session["username"] = username
        session.permanent = remember
        return jsonify({"ok": True, "username": username, "default_pw": is_default_password(expected_pw)})

    _record_failure(ip)
    return jsonify({"ok": False, "error": "用户名或密码错误"}), 401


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
    return jsonify(
        {
            "ok": True,
            "username": cfg.get("web", "username", default="admin"),
            "default_pw": is_default_password(cfg.get("web", "password", default="admin")),
        }
    )


@auth_bp.route("/api/account/change", methods=["POST"])
@login_required
def api_account_change():
    data = request.get_json(force=True, silent=True) or {}
    old_pw = data.get("old_password") or ""
    new_user = (data.get("username") or "").strip()
    new_pw = data.get("new_password") or ""

    cfg = current_app.config["SCC_CFG"]
    if not verify_password(cfg.get("web", "password", default="admin"), old_pw):
        return jsonify({"ok": False, "error": "旧密码不正确"})
    if not new_user:
        return jsonify({"ok": False, "error": "用户名不能为空"})
    if len(new_pw) < 6:
        return jsonify({"ok": False, "error": "新密码至少 6 位"})

    cfg.set_credentials(new_user, new_pw)
    session.clear()
    return jsonify({"ok": True, "msg": "账户与密码已更新（已加密保存），请重新登录"})
