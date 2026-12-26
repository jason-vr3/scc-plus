"""SCC-plus Flask application factory."""

from __future__ import annotations

import os
import time
import urllib.parse
from datetime import timedelta

from flask import Flask, jsonify, render_template, request, send_from_directory, session

from config import AUTHOR, REPO_URL, VERSION
from core.esim import EsimManager
from core.notify import set_egress_resolver
from web.auth import auth_bp, login_required
from web.routes.api_device import device_bp
from web.routes.api_settings import settings_bp
from web.routes.api_sms import sms_bp


def create_app(
    cfg_mgr,
    store,
    pool,
    project_root: str,
    log_ring=None,
    esim_mgr=None,
    failover_mgr=None,
    listen_host: str | None = None,
    listen_port: int | None = None,
) -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(project_root, "web", "templates"),
        static_folder=os.path.join(project_root, "web", "static"),
    )
    app.secret_key = cfg_mgr.get("web", "secret_key") or "scc-plus-dev-key"
    app.permanent_session_lifetime = timedelta(days=30)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB upload cap

    if esim_mgr is None:
        esim_mgr = EsimManager(cfg_mgr, project_root)
    if getattr(pool, "esim_mgr", None) is None:
        pool.set_esim_manager(esim_mgr)
    if failover_mgr is None:
        from core.failover import CellularFailoverManager
        failover_mgr = CellularFailoverManager(cfg_mgr, pool)

    app.config["SCC_CFG"] = cfg_mgr
    app.config["SCC_STORE"] = store
    app.config["SCC_POOL"] = pool
    app.config["SCC_ROOT"] = project_root
    app.config["SCC_ESIM"] = esim_mgr
    app.config["SCC_FAILOVER"] = failover_mgr
    app.config["SCC_DATA_CTLS"] = getattr(pool, "qmi_controllers", {})
    app.config["SCC_LOG_RING"] = log_ring
    app.config["SCC_STARTED_AT"] = time.time()
    app.config["SCC_LISTEN"] = {
        "host": listen_host if listen_host is not None else str(cfg_mgr.get("web", "host", default="0.0.0.0")),
        "port": int(listen_port if listen_port is not None else cfg_mgr.get("web", "port", default=7578)),
    }

    # Register cellular egress resolver for bot notification split-routing
    def _resolve_cellular_egress():
        if not cfg_mgr.get("data", "notify_via_cellular", default=False):
            return None
        target_imei = (cfg_mgr.get("data", "notify_module", default="") or "").strip()
        ctls = app.config["SCC_DATA_CTLS"]
        # Pick target module's controller, or first connected controller if unspecified
        candidates = []
        if target_imei and target_imei in ctls:
            candidates.append((target_imei, ctls[target_imei]))
        elif not target_imei:
            candidates.extend(ctls.items())
        for imei, ctl in candidates:
            v4 = ctl.get_ipv4()
            if v4:
                w = pool.get_worker(imei)
                return {
                    "imei": imei,
                    "alias": w.alias if w else imei[-4:],
                    "iface": ctl.iface,
                    "src_ip": v4,
                    "dns": ctl.get_dns_servers(),
                }
        return None

    set_egress_resolver(_resolve_cellular_egress)

    app.register_blueprint(auth_bp)
    app.register_blueprint(sms_bp)
    app.register_blueprint(device_bp)
    app.register_blueprint(settings_bp)

    # Central RBAC guard: enforce strict read-only permissions for 'viewer' accounts
    _VIEWER_POST_ALLOW = {"/api/login", "/api/logout", "/api/account/change"}
    _VIEWER_GET_DENY_PREFIXES = (
        "/api/notify",
        "/api/alerts",
        "/api/logs",
        "/api/settings/",
        "/api/users",
        "/api/qq/",
        "/api/modules/udev",
        "/api/atdoc",
        "/api/system/backup",
        "/api/failover",
        "/api/data/egress",
        "/api/data/oplog",
        "/api/esim/download/task/",
    )

    @app.before_request
    def _enforce_rbac():
        path = request.path or ""
        # Same-origin CSRF defense for state-changing API mutations when browser sends Origin
        if path.startswith("/api/") and request.method in ("POST", "PUT", "DELETE", "PATCH"):
            origin = (request.headers.get("Origin") or "").strip()
            if origin:
                orig_host = urllib.parse.urlparse(origin).netloc
                if orig_host and orig_host != request.host:
                    return jsonify({"ok": False, "error": "跨站请求已被安全策略拦截 (Origin mismatch)"}), 403

        if not session.get("logged_in"):
            return None
        if session.get("role", "admin") == "admin":
            return None
        if not path.startswith("/api/"):
            return None
        if request.method != "GET" and path not in _VIEWER_POST_ALLOW:
            return jsonify({"ok": False, "error": "权限不足：普通用户仅允许查看信息，无法发短信或修改配置"}), 403
        if request.method == "GET" and any(path.startswith(p) for p in _VIEWER_GET_DENY_PREFIXES):
            return jsonify({"ok": False, "error": "权限不足：该配置仅系统管理员可见"}), 403
        return None

    @app.after_request
    def _security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp

    @app.route("/favicon.ico")
    def favicon():
        return send_from_directory(
            os.path.join(project_root, "web", "static"),
            "favicon.svg",
            mimetype="image/svg+xml",
        )

    @app.route("/")
    @login_required
    def index():
        return render_template("index.html", version=VERSION, author=AUTHOR, repo_url=REPO_URL)

    return app
