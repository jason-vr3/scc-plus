"""Device management, Dashboard, eSIM, QMI Data + Diagnostics, and AT/USSD API routes."""

from __future__ import annotations

import os
import re
import time

from flask import Blueprint, current_app, jsonify, request

from core.at_cheatsheet import CATEGORIES as AT_CATEGORIES, by_category as at_by_cat, search as at_search
from core.data_qmi import QmiDataController
from core.discovery import generate_udev_and_asterisk_config
from core.esim import EsimError, parse_lpa_string
from core.modem import ModemError
from web.auth import login_required

device_bp = Blueprint("device", __name__)


def _get_qmi_ctl(imei: str) -> QmiDataController:
    ctls: dict = current_app.config["SCC_DATA_CTLS"]
    pool = current_app.config["SCC_POOL"]
    cfg = current_app.config["SCC_CFG"]
    root = current_app.config["SCC_ROOT"]

    w = pool.get_worker(imei)
    store = current_app.config["SCC_STORE"]
    mod = store.get_module(imei) if imei else None
    key = imei or "_default"
    qmi_dev = (w.qmi_dev if w else "") or (mod.get("qmi_dev") if mod else "") or "/dev/cdc-wdm0"
    iface = (w.wwan_iface if w else "") or (mod.get("wwan_iface") if mod else "") or "wwan0"

    ctl = ctls.get(key)
    if ctl is None or ctl.qmi_dev != qmi_dev or ctl.iface != iface:
        ctl = QmiDataController(
            qmi_dev=qmi_dev,
            iface=iface,
            state_dir=cfg.get("data_dir"),
            script_dir=os.path.join(root, "scripts"),
            apn=cfg.get("data", "apn", default=""),
            store=store,
            imei=imei,
        )
        ctls[key] = ctl
    return ctl


def _req_imei() -> str:
    imei = request.args.get("module", "").strip()
    if not imei and request.is_json:
        j = request.get_json(force=True, silent=True) or {}
        imei = (j.get("module") or "").strip()
    return imei


# ----------------------------------------------------------------------
# Dashboard & Modules
# ----------------------------------------------------------------------
@device_bp.route("/api/dashboard", methods=["GET"])
@login_required
def api_dashboard():
    store = current_app.config["SCC_STORE"]
    pool = current_app.config["SCC_POOL"]
    esim_mgr = current_app.config["SCC_ESIM"]

    mods = store.get_modules(only_enabled=False)
    counts = store.sms_counts_by_imsi()
    sim_map = {s["imsi"]: s for s in store.get_sim_numbers()}
    sms_stats = store.sms_stats()

    cfg = current_app.config["SCC_CFG"]
    egress_on = bool(cfg.get("data", "notify_via_cellular", default=False))
    egress_mod = (cfg.get("data", "notify_module", default="") or "").strip()

    out = []
    data_connected_count = 0
    for m in mods:
        imei = m["imei"]
        w = pool.get_worker(imei)
        snap = w.get_snapshot() if w else {
            "online": False,
            "imsi": m.get("current_imsi", ""),
            "iccid": m.get("current_iccid", ""),
            "signal": {"rssi": None, "ber": None, "dbm": None},
            "reg": {"n": 0, "stat": 0},
            "operator": {},
            "carrier": "",
            "flight_mode": False,
            "sim_state": "",
            "last_error": "已停用" if not m.get("enabled") else "",
            "busy_op": "",
        }
        cur_imsi = snap.get("imsi") or m.get("current_imsi") or ""
        sim_info = sim_map.get(cur_imsi, {})
        c = counts.get(cur_imsi, {"total": 0, "unread": 0}) if cur_imsi else {"total": 0, "unread": 0}

        # Lightweight IP read (no qmicli call!)
        data_st = {"connected": False, "ipv4": "", "ipv6": [], "iface": m.get("wwan_iface") or "wwan0", "dialing": False}
        if m.get("wwan_iface") or m.get("qmi_dev"):
            try:
                data_st = _get_qmi_ctl(imei).get_status()
            except Exception:
                pass
        if data_st.get("connected"):
            data_connected_count += 1

        out.append(
            {
                "imei": imei,
                "alias": m.get("alias") or imei[-4:],
                "model": m.get("model") or "",
                "port": snap.get("port") or m.get("port") or "",
                "by_path": m.get("by_path") or "",
                "usb_path": m.get("usb_path") or "",
                "qmi_dev": m.get("qmi_dev") or "",
                "wwan_iface": m.get("wwan_iface") or "",
                "enabled": bool(m.get("enabled", 1)),
                "online": bool(snap.get("online")),
                "conn_state": snap.get("conn_state") or ("online" if snap.get("online") else "offline"),
                "sim_state": snap.get("sim_state") or "",
                "imsi": cur_imsi,
                "iccid": snap.get("iccid") or m.get("current_iccid") or "",
                "sim_number": sim_info.get("number") or "",
                "sim_alias": sim_info.get("alias") or sim_info.get("profile_name") or "",
                "signal": snap.get("signal") or {},
                "reg": snap.get("reg") or {},
                "operator": snap.get("operator") or {},
                "carrier": snap.get("carrier") or "",
                "flight_mode": bool(snap.get("flight_mode")),
                "compat_warn": snap.get("compat_warn"),
                "last_error": snap.get("last_error") or "",
                "busy_op": snap.get("busy_op") or "",
                "sms_count": c["total"],
                "unread": c["unread"],
                "data": data_st,
                "is_egress": bool(egress_on and data_st.get("connected") and (egress_mod == imei or (not egress_mod and data_st.get("ipv4")))),
                "esim": esim_mgr.get_cached_summary(imei),
            }
        )

    service_uptime = int(max(0, time.time() - float(current_app.config.get("SCC_STARTED_AT") or time.time())))
    host_uptime = None
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            host_uptime = int(float(f.read().split()[0]))
    except OSError:
        host_uptime = None

    return jsonify(
        {
            "ok": True,
            "modules": out,
            "stats": {
                "modules_online": sum(1 for x in out if x["online"]),
                "modules_total": len(out),
                "data_connected": data_connected_count,
                "sms_total": sms_stats["total"],
                "sms_unread": sms_stats["unread"],
                "sms_unassigned": sms_stats["unassigned"],
            },
            "uptime": {
                "service_sec": service_uptime,
                "host_sec": host_uptime,
            },
            "esim_available": esim_mgr.availability()["available"],
        }
    )


@device_bp.route("/api/modules/scan", methods=["POST"])
@login_required
def api_modules_scan():
    pool = current_app.config["SCC_POOL"]
    data = request.get_json(force=True, silent=True) or {}
    register_new = bool(data.get("register_new", True))
    results = pool.scan_and_bind(register_new=register_new)
    return jsonify({"ok": True, "modems": results})


@device_bp.route("/api/modules/udev", methods=["GET"])
@login_required
def api_modules_udev():
    pool = current_app.config["SCC_POOL"]
    if not pool.last_topology:
        pool.scan_and_bind(register_new=False)
    gen = generate_udev_and_asterisk_config(pool.last_topology)
    return jsonify({"ok": True, **gen, "count": len(pool.last_topology)})


@device_bp.route("/api/modules/<imei>/alias", methods=["POST"])
@login_required
def api_module_alias(imei: str):
    store = current_app.config["SCC_STORE"]
    pool = current_app.config["SCC_POOL"]
    alias = ((request.get_json(force=True, silent=True) or {}).get("alias") or "").strip()
    if not alias:
        return jsonify({"ok": False, "error": "别名不能为空"})
    store.set_module_alias(imei, alias)
    pool._sync_workers_from_db()
    return jsonify({"ok": True})


@device_bp.route("/api/modules/<imei>/enable", methods=["POST"])
@login_required
def api_module_enable(imei: str):
    store = current_app.config["SCC_STORE"]
    pool = current_app.config["SCC_POOL"]
    enable = bool((request.get_json(force=True, silent=True) or {}).get("enable", True))
    store.set_module_enabled(imei, enable)
    pool._sync_workers_from_db()
    return jsonify({"ok": True, "msg": "已立即生效（无需重启服务）"})


@device_bp.route("/api/modules/<imei>", methods=["DELETE"])
@login_required
def api_module_delete(imei: str):
    store = current_app.config["SCC_STORE"]
    pool = current_app.config["SCC_POOL"]
    store.delete_module(imei)
    pool._sync_workers_from_db()
    current_app.config["SCC_DATA_CTLS"].pop(imei, None)
    return jsonify({"ok": True})


@device_bp.route("/api/device/refresh", methods=["POST"])
@login_required
def api_device_refresh():
    pool = current_app.config["SCC_POOL"]
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    w.poll_once(force_full=True)
    return jsonify({"ok": True, "snapshot": w.get_snapshot()})


@device_bp.route("/api/device/flight", methods=["POST"])
@login_required
def api_device_flight():
    pool = current_app.config["SCC_POOL"]
    data = request.get_json(force=True, silent=True) or {}
    enable = bool(data.get("enable", False))
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    try:
        w.run_with_modem(lambda m: m.set_flight_mode(enable), op_name="flight")
        w.poll_once(force_full=True)
        return jsonify({"ok": True, "flight_mode": enable})
    except ModemError as e:
        return jsonify({"ok": False, "error": str(e)})


# ----------------------------------------------------------------------
# AT & USSD Terminal
# ----------------------------------------------------------------------
@device_bp.route("/api/at", methods=["POST"])
@login_required
def api_at():
    pool = current_app.config["SCC_POOL"]
    data = request.get_json(force=True, silent=True) or {}
    cmd = (data.get("cmd") or "").strip()
    if not cmd.upper().startswith("AT"):
        return jsonify({"ok": False, "error": "指令必须以 AT 开头"})
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    try:
        lines, ok = w.run_with_modem(lambda m: m.raw_verbose(cmd), op_name="at")
        return jsonify({"ok": ok, "lines": lines})
    except ModemError as e:
        return jsonify({"ok": False, "error": str(e), "lines": [str(e)]})


@device_bp.route("/api/ussd", methods=["POST"])
@login_required
def api_ussd():
    pool = current_app.config["SCC_POOL"]
    data = request.get_json(force=True, silent=True) or {}
    code = (data.get("code") or "").strip()
    if not code:
        return jsonify({"ok": False, "error": "USSD 码必填"})
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    try:
        resp = w.run_with_modem(lambda m: m.ussd_send(code), op_name="ussd")
        return jsonify({"ok": True, "response": resp or "(无返回)"})
    except ModemError as e:
        return jsonify({"ok": False, "error": str(e)})


@device_bp.route("/api/ussd/cancel", methods=["POST"])
@login_required
def api_ussd_cancel():
    pool = current_app.config["SCC_POOL"]
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    try:
        w.run_with_modem(lambda m: m.ussd_cancel(), op_name="ussd")
        return jsonify({"ok": True})
    except ModemError as e:
        return jsonify({"ok": False, "error": str(e)})


@device_bp.route("/api/atdoc", methods=["GET"])
@login_required
def api_atdoc():
    q = request.args.get("q", "")
    cat = request.args.get("cat", "")
    if cat:
        cmds = [{"cmd": c, "desc": d, "src": s, "example": e} for c, d, s, e in at_by_cat(cat)]
    else:
        cmds = [{"cmd": c, "desc": d, "src": s, "example": e, "cat": ct} for c, d, s, e, ct in at_search(q)]
    return jsonify({"ok": True, "commands": cmds, "categories": AT_CATEGORIES})


# ----------------------------------------------------------------------
# eSIM Management (lpac)
# ----------------------------------------------------------------------
@device_bp.route("/api/esim/status", methods=["GET"])
@login_required
def api_esim_status():
    return jsonify({"ok": True, **current_app.config["SCC_ESIM"].availability()})


@device_bp.route("/api/esim/lpac/install", methods=["POST"])
@login_required
def api_esim_lpac_install():
    data = request.get_json(force=True, silent=True) or {}
    mirror = (data.get("mirror") or "").strip()
    return jsonify(current_app.config["SCC_ESIM"].download_lpac(mirror_prefix=mirror))


@device_bp.route("/api/esim/lpac/upload", methods=["POST"])
@login_required
def api_esim_lpac_upload():
    f = request.files.get("file")
    if not f:
        return jsonify({"ok": False, "error": "未选择文件"})
    raw = f.read()
    if not raw:
        return jsonify({"ok": False, "error": "文件为空"})
    return jsonify(current_app.config["SCC_ESIM"].install_lpac_bytes(f.filename or "lpac.zip", raw))


@device_bp.route("/api/esim/overview", methods=["GET"])
@login_required
def api_esim_overview():
    pool = current_app.config["SCC_POOL"]
    esim_mgr = current_app.config["SCC_ESIM"]
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    force = request.args.get("force") == "1"
    try:
        return jsonify(esim_mgr.get_overview(w, force_probe=force))
    except (EsimError, ModemError) as e:
        return jsonify({"ok": False, "available": True, "error": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "available": True, "error": f"eSIM 读取异常: {e}"})


@device_bp.route("/api/esim/switch", methods=["POST"])
@login_required
def api_esim_switch():
    pool = current_app.config["SCC_POOL"]
    esim_mgr = current_app.config["SCC_ESIM"]
    data = request.get_json(force=True, silent=True) or {}
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    try:
        res = esim_mgr.switch_profile(
            w,
            iccid=(data.get("iccid") or "").strip(),
            action=(data.get("action") or "enable").strip(),
            soft_reset=bool(data.get("soft_reset", True)),
        )
        return jsonify(res)
    except (EsimError, ModemError) as e:
        return jsonify({"ok": False, "error": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "error": f"切卡异常: {e}"})


@device_bp.route("/api/esim/nickname", methods=["POST"])
@login_required
def api_esim_nickname():
    pool = current_app.config["SCC_POOL"]
    esim_mgr = current_app.config["SCC_ESIM"]
    data = request.get_json(force=True, silent=True) or {}
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    try:
        return jsonify(esim_mgr.set_nickname(w, (data.get("iccid") or "").strip(), (data.get("nickname") or "").strip()))
    except (EsimError, ModemError) as e:
        return jsonify({"ok": False, "error": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "error": f"改备注异常: {e}"})


@device_bp.route("/api/esim/delete", methods=["POST"])
@login_required
def api_esim_delete():
    pool = current_app.config["SCC_POOL"]
    esim_mgr = current_app.config["SCC_ESIM"]
    data = request.get_json(force=True, silent=True) or {}
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    try:
        return jsonify(esim_mgr.delete_profile(w, (data.get("iccid") or "").strip()))
    except (EsimError, ModemError) as e:
        return jsonify({"ok": False, "error": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "error": f"删除异常: {e}"})


@device_bp.route("/api/esim/download", methods=["POST"])
@login_required
def api_esim_download():
    pool = current_app.config["SCC_POOL"]
    esim_mgr = current_app.config["SCC_ESIM"]
    data = request.get_json(force=True, silent=True) or {}
    w = pool.get_worker(_req_imei() or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    smdp = (data.get("smdp") or "").strip()
    matching_id = (data.get("matching_id") or "").strip()
    confirm_code = (data.get("confirm_code") or "").strip()
    if data.get("lpa") and not (smdp and matching_id):
        parsed = parse_lpa_string(data["lpa"])
        if not parsed["ok"]:
            return jsonify(parsed)
        smdp, matching_id = parsed["smdp"], parsed["matching_id"]
    try:
        return jsonify(esim_mgr.download_profile(w, smdp, matching_id, confirm_code))
    except (EsimError, ModemError) as e:
        return jsonify({"ok": False, "error": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "error": f"下载写入异常: {e}"})


@device_bp.route("/api/esim/parse_lpa", methods=["POST"])
@login_required
def api_esim_parse_lpa():
    data = request.get_json(force=True, silent=True) or {}
    return jsonify(parse_lpa_string(data.get("lpa") or ""))


# ----------------------------------------------------------------------
# QMI Cellular Data & 7-Layer Diagnostics
# ----------------------------------------------------------------------
@device_bp.route("/api/data", methods=["GET"])
@login_required
def api_data_status():
    imei = _req_imei()
    ctl = _get_qmi_ctl(imei)
    return jsonify({"ok": True, **ctl.get_status(), "logs": ctl.get_op_log(80)})


@device_bp.route("/api/data/on", methods=["POST"])
@login_required
def api_data_on():
    imei = _req_imei()
    ctl = _get_qmi_ctl(imei)
    pool = current_app.config["SCC_POOL"]
    w = pool.get_worker(imei or None)
    detected_apn = ""
    if w:
        snap = w.get_snapshot()
        from core.apn_db import detect_carrier
        oper = (snap.get("operator") or {}).get("oper", "")
        hit = detect_carrier(imsi=snap.get("imsi", ""), cops_name=oper)
        if hit:
            detected_apn = hit.get("apn", "")
    ok, msg = ctl.start_async(detected_apn=detected_apn)
    return jsonify({"ok": ok, "msg": msg, **ctl.get_status()})


@device_bp.route("/api/data/off", methods=["POST"])
@login_required
def api_data_off():
    imei = _req_imei()
    ctl = _get_qmi_ctl(imei)
    ok, msg = ctl.stop_async()
    # Automatically disable bot cellular egress if this module was the active egress
    cfg = current_app.config["SCC_CFG"]
    if cfg.get("data", "notify_via_cellular", default=False):
        cur_mod = (cfg.get("data", "notify_module", default="") or "").strip()
        if not cur_mod or cur_mod == imei:
            cfg.update({"data": {"notify_via_cellular": False, "notify_module": ""}})
    return jsonify({"ok": ok, "msg": msg})


@device_bp.route("/api/data/apn", methods=["POST"])
@login_required
def api_data_apn():
    data = request.get_json(force=True, silent=True) or {}
    apn = (data.get("apn") or "").strip()
    if apn and not re.fullmatch(r"[A-Za-z0-9._-]+", apn):
        return jsonify({"ok": False, "error": "APN 包含非法字符"})
    imei = _req_imei()
    ctl = _get_qmi_ctl(imei)
    ctl.apn = apn
    current_app.config["SCC_CFG"].update({"data": {"apn": apn}})
    pool = current_app.config["SCC_POOL"]
    w = pool.get_worker(imei or None)
    if w and apn:
        try:
            w.run_with_modem(lambda m: m.raw(f'AT+CGDCONT=1,"IPV4V6","{apn}"'), op_name="apn")
        except ModemError:
            pass
    return jsonify({"ok": True, "apn": apn})


@device_bp.route("/api/data/ping", methods=["POST"])
@login_required
def api_data_ping():
    ctl = _get_qmi_ctl(_req_imei())
    st = ctl.get_status()
    default_target = "223.5.5.5" if st.get("ipv4") else "2400:3200::1"
    target = ((request.get_json(force=True, silent=True) or {}).get("target") or default_target).strip()
    return jsonify({"ok": True, "target": target, **ctl.ping_test(target, count=3)})


@device_bp.route("/api/data/oplog", methods=["GET"])
@login_required
def api_data_oplog():
    ctl = _get_qmi_ctl(_req_imei())
    return jsonify({"ok": True, "logs": ctl.get_op_log(120)})


@device_bp.route("/api/data/oplog/clear", methods=["POST"])
@login_required
def api_data_oplog_clear():
    ctl = _get_qmi_ctl(_req_imei())
    ctl.clear_op_log()
    return jsonify({"ok": True})


@device_bp.route("/api/data/egress", methods=["GET", "POST"])
@login_required
def api_data_egress():
    cfg = current_app.config["SCC_CFG"]
    pool = current_app.config["SCC_POOL"]
    store = current_app.config["SCC_STORE"]

    if request.method == "POST":
        data = request.get_json(force=True, silent=True) or {}
        enabled = bool(data.get("notify_via_cellular", False))
        mod_imei = (data.get("notify_module") or "").strip()
        if enabled:
            if not mod_imei:
                return jsonify({"ok": False, "error": "请先选择已开启蜂窝数据的模块"})
            ctl = _get_qmi_ctl(mod_imei)
            v4 = ctl.get_ipv4()
            if not v4:
                return jsonify({"ok": False, "error": "请先开启该模块的「蜂窝数据」并等待获取到 IPv4 地址后再启用推送出口"})
            ctl._setup_policy_route(v4)
            cfg.update({"data": {"notify_via_cellular": True, "notify_module": mod_imei}})
        else:
            cfg.update({"data": {"notify_via_cellular": False, "notify_module": ""}})

    enabled = bool(cfg.get("data", "notify_via_cellular", default=False))
    mod_imei = (cfg.get("data", "notify_module", default="") or "").strip()

    active = None
    if enabled and mod_imei:
        ctl = _get_qmi_ctl(mod_imei)
        v4 = ctl.get_ipv4()
        if v4:
            w = pool.get_worker(mod_imei)
            mod_row = store.get_module(mod_imei) or {}
            active = {
                "imei": mod_imei,
                "alias": w.alias if w else mod_row.get("alias") or mod_imei[-4:],
                "iface": ctl.iface,
                "ipv4": v4,
            }

    return jsonify(
        {
            "ok": True,
            "notify_via_cellular": enabled,
            "notify_module": mod_imei,
            "active_egress": active,
            "msg": "已设为机器人推送出口" if enabled else "已关闭蜂窝推送出口",
        }
    )


@device_bp.route("/api/data/egress/test", methods=["POST"])
@login_required
def api_data_egress_test():
    imei = _req_imei()
    if not imei:
        return jsonify({"ok": False, "error": "请指定模块"})
    ctl = _get_qmi_ctl(imei)
    return jsonify(ctl.test_egress())


@device_bp.route("/api/data/traffic", methods=["GET"])
@login_required
def api_data_traffic():
    imei = _req_imei()
    store = current_app.config["SCC_STORE"]
    if not imei:
        return jsonify({"ok": False, "error": "请指定模块"})
    ctl = _get_qmi_ctl(imei)
    ctl.sync_traffic(bool(ctl.get_ipv4() or ctl.get_ipv6()))
    return jsonify(
        {
            "ok": True,
            "summary": store.traffic_summary(imei),
            **store.traffic_history(imei),
        }
    )


@device_bp.route("/api/data/diagnose", methods=["POST"])
@login_required
def api_data_diagnose():
    imei = _req_imei()
    pool = current_app.config["SCC_POOL"]
    w = pool.get_worker(imei or None)
    if not w:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    ctl = _get_qmi_ctl(imei)
    return jsonify(ctl.diagnose(w))
