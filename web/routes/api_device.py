"""Device management, Dashboard, eSIM, QMI Data + Diagnostics, and AT/USSD API routes."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time

from flask import Blueprint, current_app, jsonify, request

from core.at_cheatsheet import CATEGORIES as AT_CATEGORIES, by_category as at_by_cat, search as at_search
from core.data_qmi import QmiDataController
from core.discovery import generate_udev_and_asterisk_config
from core.esim import EsimError, normalize_smdp_host, parse_lpa_string
from core.failover import is_docker, is_openwrt
from core.modem import ModemError
from core.notify import get_active_egress, query_public_ip
from web.auth import admin_required, login_required

device_bp = Blueprint("device", __name__)

_CPU_PREV: tuple[int, int] | None = None


def _read_cpu_pct() -> float | None:
    global _CPU_PREV
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            parts = f.readline().split()
        if parts[0] != "cpu":
            return None
        nums = [int(x) for x in parts[1:]]
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
        total = sum(nums)
        prev = _CPU_PREV
        _CPU_PREV = (idle, total)
        if prev is None:
            return 0.0
        dt = total - prev[1]
        di = idle - prev[0]
        if dt <= 0:
            return 0.0
        return round(max(0.0, min(100.0, (1.0 - di / dt) * 100.0)), 1)
    except Exception:
        return None


def _read_mem_info() -> dict:
    try:
        info = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("MemTotal", "MemAvailable"):
                    info[k] = int(v.strip().split()[0])
        total_mb = round(info.get("MemTotal", 0) / 1024)
        avail_mb = round(info.get("MemAvailable", 0) / 1024)
        used_mb = max(0, total_mb - avail_mb)
        pct = round(used_mb / total_mb * 100, 1) if total_mb else 0.0
        return {"used_mb": used_mb, "total_mb": total_mb, "pct": pct}
    except Exception:
        return {"used_mb": 0, "total_mb": 0, "pct": 0.0}


def _read_os_pretty() -> str:
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except Exception:
        pass
    return f"{platform.system()} {platform.release()}"


def _read_lan_ip() -> tuple[str, str]:
    """Return (ip, iface) for the primary non-wwan LAN interface."""
    try:
        p = subprocess.run(["ip", "-4", "route", "show", "table", "main"], capture_output=True, text=True, timeout=3)
        if p.returncode == 0:
            # Prefer default route dev
            for line in p.stdout.splitlines():
                if line.startswith("default "):
                    m_dev = re.search(r"\bdev\s+(\S+)", line)
                    if m_dev and not m_dev.group(1).startswith(("wwan", "lo", "docker")):
                        dev = m_dev.group(1)
                        p2 = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", dev], capture_output=True, text=True, timeout=3)
                        m_ip = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", p2.stdout)
                        if m_ip:
                            return m_ip.group(1), dev
            # Fallback: any non-wwan, non-lo, non-docker IPv4
            p3 = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True, timeout=3)
            for line in p3.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4 and not parts[1].startswith(("wwan", "lo", "docker", "br-", "veth")):
                    return parts[3].split("/")[0], parts[1]
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("223.5.5.5", 53))
        ip = s.getsockname()[0]
        s.close()
        return ip, ""
    except Exception:
        return "", ""


def _collect_host_info(pool, failover_mgr) -> dict:
    lan_ip, lan_iface = _read_lan_ip()
    fo = failover_mgr.get_status() if failover_mgr else {}
    if fo.get("active"):
        w = pool.get_worker(fo.get("active_imei"))
        sys_egress = {
            "mode": "failover_4g",
            "iface": fo.get("active_iface", ""),
            "ip": fo.get("active_ipv4", ""),
            "alias": w.alias if w else fo.get("active_iface", ""),
        }
    else:
        sys_egress = {
            "mode": "primary",
            "iface": fo.get("primary_iface") or lan_iface or "default",
            "ip": lan_ip,
            "alias": fo.get("primary_iface") or lan_iface or "主网",
        }

    eg = get_active_egress()
    if eg and eg.get("src_ip"):
        bot_egress = {
            "mode": "cellular_4g",
            "iface": eg.get("iface", ""),
            "ip": eg.get("src_ip", ""),
            "alias": eg.get("alias", ""),
        }
    else:
        bot_egress = {
            "mode": "follow_system",
            "iface": sys_egress["iface"],
            "ip": sys_egress["ip"],
            "alias": "跟随系统出口",
        }

    return {
        "arch": platform.machine() or "",
        "os": _read_os_pretty(),
        "cpu_pct": _read_cpu_pct(),
        "mem": _read_mem_info(),
        "lan_ip": lan_ip,
        "lan_iface": lan_iface,
        "sys_egress": sys_egress,
        "bot_egress": bot_egress,
        "is_docker": is_docker(),
        "is_openwrt": is_openwrt(),
    }


def _get_qmi_ctl(imei: str) -> QmiDataController | None:
    pool = current_app.config["SCC_POOL"]
    if not imei and len(pool.workers) != 1:
        return None
    return pool.get_qmi_ctrl(pool.get_worker(imei))


def _req_imei() -> str:
    imei = request.args.get("module", "").strip()
    if not imei and request.is_json:
        j = request.get_json(force=True, silent=True) or {}
        imei = (j.get("module") or "").strip()
    return imei


def _resolve_esim_worker(pool, require_explicit: bool = False):
    """Resolve target ModuleWorker with strict query/body conflict detection and optional explicit-module requirement."""
    q_mod = (request.args.get("module") or "").strip()
    b_mod = ""
    if request.is_json:
        j = request.get_json(force=True, silent=True) or {}
        if not isinstance(j, dict) or any(not isinstance(j.get(k, ""), str) for k in (
            "module", "eid", "aid", "iccid", "action", "nickname", "task_id", "lpa",
            "smdp", "matching_id", "confirm_code", "imei", "oid"
        )):
            return None, "请求字段格式非法"
        b_mod = j.get("module", "").strip()
    if q_mod and b_mod and q_mod != b_mod:
        return None, "请求参数冲突：URL 参数 module 与请求体 module 不一致"
    imei = b_mod or q_mod
    if require_explicit and not imei:
        return None, "必须显式指定目标模块 (module)"
    if require_explicit:
        if not request.is_json or not j.get("eid", "").strip() or not j.get("aid", "").strip():
            return None, "必须指定当前卡槽的 EID 和 AID，请刷新卡槽"
    if imei:
        with pool._lock:
            w = pool.workers.get(imei)
        if not w:
            return None, "未找到指定的在线模块"
        return w, None
    w = pool.get_worker(None)
    if not w:
        return None, "未找到在线模块"
    return w, None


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
        has_port = bool(snap.get("port") or m.get("port"))
        cur_imsi = (snap.get("imsi") or m.get("current_imsi") or "") if has_port else ""
        sim_info = sim_map.get(cur_imsi, {})
        c = counts.get(cur_imsi, {"total": 0, "unread": 0}) if cur_imsi else {"total": 0, "unread": 0}

        # Lightweight IP read (no qmicli call! Never falls back to wwan0 if module is unplugged)
        data_st = {"connected": False, "ipv4": "", "ipv6": [], "iface": m.get("wwan_iface") or "", "dialing": False}
        if m.get("wwan_iface") or m.get("qmi_dev"):
            try:
                ctl = _get_qmi_ctl(imei)
                if ctl is not None:
                    data_st = ctl.get_status()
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

    failover_mgr = current_app.config.get("SCC_FAILOVER")
    host_info = _collect_host_info(pool, failover_mgr)
    bot_channels = pool.notifier.list_channels()
    bots_total = len(bot_channels)
    bots_enabled = sum(1 for ch in bot_channels if ch.get("enabled"))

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
                "bots_enabled": bots_enabled,
                "bots_total": bots_total,
            },
            "uptime": {
                "service_sec": service_uptime,
                "host_sec": host_uptime,
            },
            "host": host_info,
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
    journal = current_app.config["SCC_ESIM"].journal
    if not current_app.config["SCC_ESIM"].journal.begin_maintenance():
        return jsonify({"ok": False, "error": "eSIM 任务或维护正在进行，请稍后再试"}), 409
    try:
        store.set_module_enabled(imei, enable)
        pool._sync_workers_from_db()
    finally:
        journal.end_maintenance()
    return jsonify({"ok": True, "msg": "已立即生效（无需重启服务）"})


@device_bp.route("/api/modules/<imei>", methods=["DELETE"])
@login_required
def api_module_delete(imei: str):
    store = current_app.config["SCC_STORE"]
    pool = current_app.config["SCC_POOL"]
    cfg = current_app.config["SCC_CFG"]
    journal = current_app.config["SCC_ESIM"].journal
    if not current_app.config["SCC_ESIM"].journal.begin_maintenance():
        return jsonify({"ok": False, "error": "eSIM 任务或维护正在进行，请稍后再试"}), 409
    try:
        store.delete_module(imei)
        pool._sync_workers_from_db()
    finally:
        journal.end_maintenance()
    current_app.config["SCC_DATA_CTLS"].pop(imei, None)

    # Clean up stale cellular / egress / failover references to the deleted module
    auto_map = dict(cfg.get("data", "auto_connect", default={}) or {})
    if imei in auto_map:
        auto_map.pop(imei, None)
        cfg.set("data", "auto_connect", value=auto_map)
    if (cfg.get("data", "notify_module", default="") or "").strip() == imei:
        cfg.update({"data": {"notify_via_cellular": False, "notify_module": ""}})
        pool.restart_bot_listeners()
    fo = current_app.config.get("SCC_FAILOVER")
    if fo:
        fo_cfg = fo.get_config()
        if fo_cfg.get("module") == imei:
            fo.save_config({"module": "", "enabled": False})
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
    w, err = _resolve_esim_worker(pool, require_explicit=False)
    if not w:
        return jsonify({"ok": False, "error": err or "未找到在线模块"})
    force = request.args.get("force") == "1"
    pref_aid = (request.args.get("aid") or "").strip()
    try:
        return jsonify(esim_mgr.get_overview(w, force_probe=force, preferred_aid=pref_aid))
    except (EsimError, ModemError) as e:
        return jsonify({"ok": False, "available": True, "error": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "available": True, "error": f"eSIM 读取异常: {e}"})


@device_bp.route("/api/esim/compare", methods=["POST"])
@admin_required
def api_esim_compare():
    body = request.get_json(silent=True)
    if (not isinstance(body, dict) or set(body) != {"module"} or request.args
            or not isinstance(body["module"], str) or not re.fullmatch("[0-9]{15}", body["module"])):
        return jsonify(ok=False, error="请明确指定唯一模块"), 400
    worker, err = _resolve_esim_worker(current_app.config["SCC_POOL"], require_explicit=False)
    if not worker:
        return jsonify(ok=False, error=err), 409
    try:
        result = current_app.config["SCC_ESIM"].compare_readonly(worker)
    except (EsimError, ModemError):
        return jsonify(ok=False, error="无法完成双引擎只读核对，请检查卡片、模块与引擎自检"), 409
    return jsonify(ok=True, data=result), 200, {"Cache-Control": "no-store"}


@device_bp.route("/api/esim/switch", methods=["POST"])
@login_required
def api_esim_switch():
    pool = current_app.config["SCC_POOL"]
    esim_mgr = current_app.config["SCC_ESIM"]
    data = request.get_json(force=True, silent=True) or {}
    w, err = _resolve_esim_worker(pool, require_explicit=True)
    if not w:
        return jsonify({"ok": False, "error": err}), 400
    try:
        res = esim_mgr.switch_profile(
            w,
            iccid=(data.get("iccid") or "").strip(),
            action=(data.get("action") or "enable").strip(),
            soft_reset=bool(data.get("soft_reset", True)),
            expected_eid=(data.get("eid") or "").strip(),
            expected_aid=(data.get("aid") or "").strip(),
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
    w, err = _resolve_esim_worker(pool, require_explicit=True)
    if not w:
        return jsonify({"ok": False, "error": err}), 400
    try:
        return jsonify(
            esim_mgr.set_nickname(
                w,
                (data.get("iccid") or "").strip(),
                (data.get("nickname") or "").strip(),
                expected_eid=(data.get("eid") or "").strip(),
                expected_aid=(data.get("aid") or "").strip(),
            )
        )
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
    w, err = _resolve_esim_worker(pool, require_explicit=True)
    if not w:
        return jsonify({"ok": False, "error": err}), 400
    try:
        return jsonify(
            esim_mgr.delete_profile(
                w,
                (data.get("iccid") or "").strip(),
                task_id=data.get("task_id", ""),
                expected_eid=(data.get("eid") or "").strip(),
                expected_aid=(data.get("aid") or "").strip(),
            )
        )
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
    w, err = _resolve_esim_worker(pool, require_explicit=True)
    if not w:
        return jsonify({"ok": False, "error": err}), 400

    raw_lpa = (data.get("lpa") or "").strip()
    smdp_in = (data.get("smdp") or "").strip()
    mid_in = (data.get("matching_id") or "").strip()
    confirm_code = (data.get("confirm_code") or "").strip()
    download_imei = (data.get("imei") or "").strip()
    expected_eid = (data.get("eid") or "").strip()
    expected_aid = (data.get("aid") or "").strip()
    oid = (data.get("oid") or "").strip()
    confirm_required = bool(data.get("confirm_required", False))
    allow_empty_mid = bool(data.get("allow_empty_mid", False))

    if raw_lpa:
        parsed = parse_lpa_string(raw_lpa)
        if not parsed["ok"]:
            return jsonify(parsed), 400
        if smdp_in:
            try:
                norm_in = normalize_smdp_host(smdp_in)
            except EsimError as e:
                return jsonify({"ok": False, "error": str(e)}), 400
            if norm_in != parsed["smdp"]:
                return jsonify({"ok": False, "error": "请求中的 LPA 激活码与 SM-DP+ 字段不一致，请重新核对"}), 400
        if "matching_id" in data and mid_in and mid_in != parsed["matching_id"]:
            return jsonify({"ok": False, "error": "请求中的 LPA 激活码与 Matching ID 字段不一致，请重新核对"}), 400
        smdp = parsed["smdp"]
        matching_id = parsed["matching_id"]
        oid = parsed["oid"] or oid
        confirm_required = bool(parsed["confirm_required"] or confirm_required)
        allow_empty_mid = True
    else:
        smdp = smdp_in
        matching_id = mid_in

    try:
        return jsonify(
            esim_mgr.download_profile(
                w,
                smdp=smdp,
                matching_id=matching_id,
                confirm_code=confirm_code,
                download_imei=download_imei,
                confirm_required=confirm_required,
                oid=oid,
                allow_empty_mid=allow_empty_mid,
                expected_eid=expected_eid,
                expected_aid=expected_aid,
                task_id=data.get("task_id", ""),
            )
        )
    except (EsimError, ModemError) as e:
        return jsonify({"ok": False, "error": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "error": f"下载写入异常: {e}"})


@device_bp.route("/api/esim/download/task/<task_id>", methods=["GET"])
@login_required
def api_esim_download_task(task_id: str):
    esim_mgr = current_app.config["SCC_ESIM"]
    t = esim_mgr.get_download_task(task_id)
    if not t:
        return jsonify({"ok": False, "error": "未找到对应的写入任务"}), 404
    return jsonify({"ok": True, "task": t})


@device_bp.route("/api/esim/download/task/<task_id>/resolve", methods=["POST"])
@login_required
def api_esim_task_resolve(task_id):
    from core.esim_tasks import fingerprint
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("verified") is not True:
        return jsonify(ok=False, error="请先核实卡内和运营商订单状态"), 400
    eid, aid = data.get("eid"), data.get("aid")
    if not isinstance(eid, str) or not isinstance(aid, str) or not eid or not aid:
        return jsonify(ok=False, error="必须提供 EID 和 AID"), 400
    try:
        current_app.config["SCC_ESIM"].journal.resolve(task_id, fingerprint(eid.strip(), aid.strip().upper()))
    except EsimError as exc:
        return jsonify(ok=False, error=str(exc)), 409
    return jsonify(ok=True, status="resolved")


@device_bp.route("/api/esim/notifications/sync", methods=["POST"])
@admin_required
def api_esim_notifications_sync():
    pool = current_app.config["SCC_POOL"]
    esim_mgr = current_app.config["SCC_ESIM"]
    data = request.get_json(force=True, silent=True) or {}
    w, err = _resolve_esim_worker(pool, require_explicit=True)
    if not w:
        return jsonify({"ok": False, "error": err}), 400
    seq = data.get("target_seq")
    if "target_seq" in data and (type(seq) is not int or not 0 <= seq <= 2147483647):
        return jsonify(ok=False, error="回执序号格式错误"), 400
    expected = data.get("expected_notification")
    if "expected_notification" in data and (seq is None or not isinstance(expected, dict)):
        return jsonify(ok=False, error="必须指定唯一回执序号和核对信息"), 400
    try:
        max_items = min(max(int(data.get("max_items") or 6), 1), 15)
    except (ValueError, TypeError, OverflowError):
        return jsonify(ok=False, error="回执批次数量格式错误"), 400
    try:
        return jsonify(esim_mgr.sync_notifications(w, max_items=max_items,
                                                   target_seq=seq, expected_notification=expected,
                                                   expected_eid=data["eid"], expected_aid=data["aid"]))
    except (EsimError, ModemError) as e:
        return jsonify({"ok": False, "error": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "error": f"同步回执异常: {e}"})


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
    if ctl is None:
        store = current_app.config["SCC_STORE"]
        return jsonify(
            {
                "ok": True,
                "connected": False,
                "dialing": False,
                "qmi_dev": "未插入",
                "iface": "-",
                "ipv4": "",
                "ipv6": [],
                "dns": [],
                "apn": current_app.config["SCC_POOL"].module_apn(imei),
                "traffic": store.traffic_summary(imei) if imei else None,
                "logs": ["(该模块当前未插入或无 QMI 网卡)"],
            }
        )
    return jsonify({"ok": True, **ctl.get_status(), "logs": ctl.get_op_log(80)})


@device_bp.route("/api/data/on", methods=["POST"])
@login_required
def api_data_on():
    imei = _req_imei()
    ctl = _get_qmi_ctl(imei)
    if ctl is None:
        return jsonify({"ok": False, "error": "该模块当前未插入或无 QMI 网卡，无法拨号"})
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
    with pool.qmi_action_lock:
        ok, msg = ctl.start_async(detected_apn=detected_apn)
        if ok:
            current_app.config["SCC_CFG"].set("data", "auto_connect", ctl.imei, value=True)
    return jsonify({"ok": ok, "msg": msg, **ctl.get_status()})


@device_bp.route("/api/data/off", methods=["POST"])
@login_required
def api_data_off():
    imei = _req_imei()
    ctl = _get_qmi_ctl(imei)
    cfg = current_app.config["SCC_CFG"]
    pool = current_app.config["SCC_POOL"]
    if not imei and ctl:
        imei = ctl.imei
    if not imei:
        return jsonify({"ok": False, "error": "请选择模块"})
    with pool.qmi_action_lock:
        cfg.set("data", "auto_connect", imei, value=False)
        ok, msg = ctl.stop_async() if ctl is not None else (True, "模块未插入，已清除自动拨号状态")
    # Automatically disable bot cellular egress if this module was the active egress
    if cfg.get("data", "notify_via_cellular", default=False):
        cur_mod = (cfg.get("data", "notify_module", default="") or "").strip()
        if not cur_mod or cur_mod == imei:
            cfg.update({"data": {"notify_via_cellular": False, "notify_module": ""}})
            pool.restart_bot_listeners()
    # Automatically disable cellular failover if this module was its sole/selected QMI provider
    fo = current_app.config.get("SCC_FAILOVER")
    if fo:
        fo_cfg = fo.get_config()
        if fo_cfg.get("enabled"):
            fo_mod = fo_cfg.get("module") or ""
            other_ready = any(
                w.imei != imei and (other := pool.get_qmi_ctrl(w)) and other.get_status().get("connected")
                for w in list(pool.workers.values())
            )
            if (fo_mod and fo_mod == imei) or (not fo_mod and not other_ready):
                fo.save_config({"enabled": False})
    return jsonify({"ok": ok, "msg": msg})


@device_bp.route("/api/data/apn", methods=["POST"])
@login_required
def api_data_apn():
    data = request.get_json(force=True, silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("apn"), str):
        return jsonify({"ok": False, "error": "请指定 APN"})
    apn = data["apn"].strip()
    if apn and not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", apn):
        return jsonify({"ok": False, "error": "APN 包含非法字符或过长"})
    pool = current_app.config["SCC_POOL"]
    imei = data.get("module") or request.args.get("module")
    if not isinstance(imei, str) or not imei.strip() or request.args.get("module", imei) != imei:
        return jsonify({"ok": False, "error": "请明确指定同一目标模块"})
    w = pool.get_worker(imei.strip())
    if not w:
        return jsonify({"ok": False, "error": "未找到指定模块", "saved": False, "applied": False})
    with pool.qmi_action_lock:
        current_app.config["SCC_CFG"].set("data", "apn_by_module", w.imei, value=apn)
        ctl = _get_qmi_ctl(w.imei)
        if ctl:
            ctl.apn = apn
    try:
        _, applied = w.run_with_modem(
            lambda m: m.raw(f'AT+CGDCONT=1,"IPV4V6","{apn}"'), op_name="apn"
        )
    except ModemError:
        applied = False
    return jsonify({"ok": applied, "apn": apn, "saved": True, "applied": applied,
                    "error": "" if applied else "APN 已按模块保存，模组未确认写入，请检查后重新拨号"})


@device_bp.route("/api/data/ping", methods=["POST"])
@login_required
def api_data_ping():
    ctl = _get_qmi_ctl(_req_imei())
    if ctl is None:
        return jsonify({"ok": False, "target": "-", "avg_ms": 0, "loss_pct": 100, "error": "模块未插入或无 QMI 网卡"})
    st = ctl.get_status()
    default_target = "223.5.5.5" if st.get("ipv4") else "2400:3200::1"
    target = ((request.get_json(force=True, silent=True) or {}).get("target") or default_target).strip()
    return jsonify({"ok": True, "target": target, **ctl.ping_test(target, count=3)})


@device_bp.route("/api/data/oplog", methods=["GET"])
@login_required
def api_data_oplog():
    ctl = _get_qmi_ctl(_req_imei())
    return jsonify({"ok": True, "logs": ctl.get_op_log(120) if ctl is not None else []})


@device_bp.route("/api/data/oplog/clear", methods=["POST"])
@login_required
def api_data_oplog_clear():
    ctl = _get_qmi_ctl(_req_imei())
    if ctl is not None:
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
            v4 = ctl.get_ipv4() if ctl is not None else ""
            if not v4:
                return jsonify({"ok": False, "error": "请先开启该模块的「蜂窝数据」并等待获取到 IPv4 地址后再启用推送出口"})
            if not ctl._setup_policy_route(v4):
                return jsonify(ok=False, error="未能确认该模块的策略路由，已保留原推送配置")
            cfg.update({"data": {"notify_via_cellular": True, "notify_module": mod_imei}})
            pool.restart_bot_listeners()
        else:
            cfg.update({"data": {"notify_via_cellular": False, "notify_module": ""}})
            pool.restart_bot_listeners()

    enabled = bool(cfg.get("data", "notify_via_cellular", default=False))
    mod_imei = (cfg.get("data", "notify_module", default="") or "").strip()

    active = None
    if enabled and mod_imei:
        ctl = _get_qmi_ctl(mod_imei)
        v4 = ctl.get_ipv4() if ctl is not None else ""
        if v4 and ctl is not None:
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
    if ctl is None:
        return jsonify({"ok": False, "error": "该模块当前未插入或无 QMI 网卡"})
    return jsonify(ctl.test_egress())


@device_bp.route("/api/data/traffic", methods=["GET"])
@login_required
def api_data_traffic():
    imei = _req_imei()
    store = current_app.config["SCC_STORE"]
    if not imei:
        return jsonify({"ok": False, "error": "请指定模块"})
    ctl = _get_qmi_ctl(imei)
    if ctl is not None:
        ctl.sync_traffic(bool(ctl.get_ipv4() or ctl.get_ipv6()))
    return jsonify(
        {
            "ok": True,
            "summary": store.traffic_summary(imei),
            **store.traffic_history(imei),
        }
    )


@device_bp.route("/api/data/traffic/clear", methods=["POST"])
@login_required
def api_data_traffic_clear():
    imei = _req_imei()
    store = current_app.config["SCC_STORE"]
    if not imei:
        return jsonify({"ok": False, "error": "请指定模块"})
    deleted = store.traffic_clear(imei)
    ctl = _get_qmi_ctl(imei)
    if ctl is not None:
        ctl.reset_traffic_tracking()
    return jsonify({"ok": True, "deleted": deleted, "summary": store.traffic_summary(imei)})


@device_bp.route("/api/data/diagnose", methods=["POST"])
@login_required
def api_data_diagnose():
    imei = _req_imei()
    pool = current_app.config["SCC_POOL"]
    w = pool.get_worker(imei or None)
    if not w or not w.port:
        return jsonify({"ok": False, "error": "未找到在线模块"})
    ctl = _get_qmi_ctl(imei)
    if ctl is None:
        return jsonify({"ok": False, "error": "该模块当前无 QMI 网卡"})
    return jsonify(ctl.diagnose(w))


# ----------------------------------------------------------------------
# On-Demand Public IP Lookup, Cellular Failover, and Dual Restart
# ----------------------------------------------------------------------
@device_bp.route("/api/system/public-ip", methods=["POST"])
@login_required
def api_system_public_ip():
    sys_res = query_public_ip(via_egress=False, timeout=5)
    eg = get_active_egress()
    if eg and eg.get("src_ip"):
        bot_res = query_public_ip(via_egress=True, timeout=6)
    else:
        bot_res = dict(sys_res)
    return jsonify({"ok": True, "system": sys_res, "bot": bot_res})


@device_bp.route("/api/failover", methods=["GET"])
@login_required
def api_failover_get():
    fo = current_app.config.get("SCC_FAILOVER")
    if not fo:
        return jsonify({"ok": False, "error": "备援引擎未初始化"})
    return jsonify({"ok": True, **fo.get_status()})


@device_bp.route("/api/failover/config", methods=["POST"])
@login_required
def api_failover_config():
    fo = current_app.config.get("SCC_FAILOVER")
    if not fo:
        return jsonify({"ok": False, "error": "备援引擎未初始化"})
    data = request.get_json(force=True, silent=True) or {}
    if data.get("enabled"):
        if not fo.supported:
            return jsonify({"ok": False, "error": fo.unsupported_reason or "当前环境不支持整机备援"})
        target_mod = data.get("module") if "module" in data else fo.get_config().get("module", "")
        qmi_ok, qmi_err = fo.has_ready_qmi(target_mod)
        if not qmi_ok:
            return jsonify({"ok": False, "error": qmi_err})
    fo.save_config(data)
    return jsonify({"ok": True, **fo.get_status(), "msg": "蜂窝备援配置已保存并立即生效"})


@device_bp.route("/api/failover/reset", methods=["POST"])
@login_required
def api_failover_reset():
    fo = current_app.config.get("SCC_FAILOVER")
    if not fo:
        return jsonify({"ok": False, "error": "备援引擎未初始化"})
    fo.reset_defaults()
    return jsonify({"ok": True, **fo.get_status(), "msg": "已恢复默认备援参数"})


@device_bp.route("/api/failover/check", methods=["POST"])
@login_required
def api_failover_check():
    fo = current_app.config.get("SCC_FAILOVER")
    if not fo:
        return jsonify({"ok": False, "error": "备援引擎未初始化"})
    st = fo.check_once()
    return jsonify({"ok": True, **st})


@device_bp.route("/api/failover/events/clear", methods=["POST"])
@login_required
def api_failover_events_clear():
    fo = current_app.config.get("SCC_FAILOVER")
    if fo:
        fo.clear_events()
    return jsonify({"ok": True})


@device_bp.route("/api/system/restart", methods=["POST"])
@login_required
def api_system_restart():
    data = request.get_json(force=True, silent=True) or {}
    mode = (data.get("mode") or "service").strip().lower()
    if mode not in ("service", "host"):
        return jsonify({"ok": False, "error": "无效的重启模式"})
    if mode == "host" and is_docker():
        return jsonify({"ok": False, "error": "当前运行在 Docker 容器中，无法直接重启宿主机设备，请使用「重启服务」"})

    cfg = current_app.config["SCC_CFG"]
    pool = current_app.config["SCC_POOL"]
    fo = current_app.config.get("SCC_FAILOVER")

    if not current_app.config["SCC_ESIM"].journal.begin_maintenance():
        return jsonify({"ok": False, "error": "eSIM 任务或维护正在进行，请稍后再试"}), 409
    # Write marker so post-boot thread sends "重启完毕" notification
    marker = os.path.join(cfg.get("data_dir"), "restart_pending.json")
    try:
        with open(marker, "w", encoding="utf-8") as f:
            json.dump({"mode": mode, "ts": time.time()}, f)
    except Exception:
        pass

    journal = current_app.config["SCC_ESIM"].journal

    def _do_restart():
        try:
            _request_restart()
        finally:
            # A failed reboot request must not permanently block future card operations.
            journal.end_maintenance()

    def _request_restart():
        # 1. Notify all enabled bots BEFORE restarting
        try:
            if mode == "host":
                pool.notifier.send_alert_all(
                    "⏻ [SCC-plus] 设备准备重启",
                    "宿主机设备即将重启，预计 30~60 秒后恢复运行。",
                )
            else:
                pool.notifier.send_alert_all(
                    "🔄 [SCC-plus] 服务准备重启",
                    "SCC-plus 服务正在重启，预计 5 秒后恢复运行。",
                )
        except Exception:
            pass

        time.sleep(1.2)
        if fo:
            try:
                fo.stop()
            except Exception:
                pass

        if mode == "host":
            for cmd in (["systemctl", "reboot"], ["reboot"]):
                if shutil.which(cmd[0]):
                    if subprocess.run(cmd, timeout=30).returncode == 0:
                        time.sleep(30)
                        return
        else:
            if not is_docker() and shutil.which("systemctl"):
                p = subprocess.run(["systemctl", "is-active", "scc-plus"], capture_output=True, text=True, timeout=3)
                if p.returncode == 0:
                    subprocess.run(["systemctl", "restart", "scc-plus"], check=True, timeout=60)
                    return
            # Docker / standalone fallback: exit cleanly so Docker restart policy restarts the container
            import signal
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(5)

    threading.Thread(target=_do_restart, daemon=True, name="sys-restart").start()
    msg = "正在重启宿主机设备，请稍候 30~60 秒…" if mode == "host" else "正在重启 SCC-plus 服务，约 5 秒后自动恢复…"
    return jsonify({"ok": True, "mode": mode, "msg": msg})


@device_bp.route("/api/system/backup", methods=["GET"])
@login_required
def api_system_backup():
    """Create a transaction-safe SQLite hot-backup + config.yaml ZIP archive and stream to admin."""
    import io
    import sqlite3
    import tempfile
    import zipfile
    from flask import Response

    cfg = current_app.config["SCC_CFG"]
    store = current_app.config["SCC_STORE"]
    data_dir = cfg.get("data_dir")
    ts = time.strftime("%Y%m%d-%H%M%S")
    buf = io.BytesIO()

    with tempfile.TemporaryDirectory() as td:
        snap_db = os.path.join(td, "scc-plus.db")
        with store._lock:
            dst = sqlite3.connect(snap_db)
            try:
                store.db.backup(dst)
            finally:
                dst.close()

        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            if os.path.isfile(cfg.path):
                zf.write(cfg.path, arcname="config.yaml")
            zf.write(snap_db, arcname="data/scc-plus.db")
            journal = current_app.config["SCC_ESIM"].journal
            snap_tasks = os.path.join(td, "esim-operations.sqlite3")
            journal.backup(snap_tasks)
            zf.write(snap_tasks, arcname="data/esim-operations.sqlite3")
            qq_oid = os.path.join(data_dir, "qq_openids.json")
            if os.path.isfile(qq_oid):
                zf.write(qq_oid, arcname="data/qq_openids.json")

    filename = f"scc-plus-backup-{ts}.zip"
    return Response(
        buf.getvalue(),
        mimetype="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
