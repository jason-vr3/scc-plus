"""SCC-plus Flask application factory."""

from __future__ import annotations

import os
from datetime import timedelta

from flask import Flask, render_template

from config import VERSION
from core.esim import EsimManager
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

    if esim_mgr is None:
        esim_mgr = EsimManager(cfg_mgr, project_root)
    if getattr(pool, "esim_mgr", None) is None:
        pool.set_esim_manager(esim_mgr)

    app.config["SCC_CFG"] = cfg_mgr
    app.config["SCC_STORE"] = store
    app.config["SCC_POOL"] = pool
    app.config["SCC_ROOT"] = project_root
    app.config["SCC_ESIM"] = esim_mgr
    app.config["SCC_DATA_CTLS"] = {}
    app.config["SCC_LOG_RING"] = log_ring
    app.config["SCC_LISTEN"] = {
        "host": listen_host if listen_host is not None else str(cfg_mgr.get("web", "host", default="0.0.0.0")),
        "port": int(listen_port if listen_port is not None else cfg_mgr.get("web", "port", default=7578)),
    }

    app.register_blueprint(auth_bp)
    app.register_blueprint(sms_bp)
    app.register_blueprint(device_bp)
    app.register_blueprint(settings_bp)

    @app.route("/")
    @login_required
    def index():
        return render_template("index.html", version=VERSION)

    return app
