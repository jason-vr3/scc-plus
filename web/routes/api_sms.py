"""SMS & SIM numbers API routes."""

from __future__ import annotations

import json
from datetime import datetime

from flask import Blueprint, Response, current_app, jsonify, request

from core.modem import ModemError
from web.auth import login_required

sms_bp = Blueprint("sms", __name__)


@sms_bp.route("/api/sms", methods=["GET"])
@login_required
def api_sms_list():
    store = current_app.config["SCC_STORE"]
    msgs = store.query_sms(
        number=request.args.get("number", "").strip(),
        imsi=request.args.get("imsi", "").strip(),
        sender=request.args.get("sender", "").strip(),
        keyword=request.args.get("q", "").strip(),
        after_id=int(request.args.get("after_id", 0) or 0),
        limit=int(request.args.get("limit", 200) or 200),
        offset=int(request.args.get("offset", 0) or 0),
    )
    return jsonify({"ok": True, "messages": msgs})


@sms_bp.route("/api/sms/contacts", methods=["GET"])
@login_required
def api_sms_contacts():
    store = current_app.config["SCC_STORE"]
    contacts = store.get_contacts_summary(
        number=request.args.get("number", "").strip(),
        imsi=request.args.get("imsi", "").strip(),
        keyword=request.args.get("q", "").strip(),
    )
    return jsonify({"ok": True, "contacts": contacts})


@sms_bp.route("/api/sms/send", methods=["POST"])
@login_required
def api_sms_send():
    pool = current_app.config["SCC_POOL"]
    store = current_app.config["SCC_STORE"]
    data = request.get_json(force=True, silent=True) or {}

    if not isinstance(data, dict) or any(not isinstance(data.get(k, ""), str)
                                         for k in ("to", "text", "number", "imsi", "module")):
        return jsonify({"ok": False, "error": "短信参数格式错误"})
    to = (data.get("to") or "").strip()
    text = data.get("text") or ""
    number = (data.get("number") or "").strip()
    imsi = (data.get("imsi") or "").strip()
    module_imei = (data.get("module") or "").strip()

    if not to or not text.strip():
        return jsonify({"ok": False, "error": "收件人号码和短信内容必填"})
    digits = to.replace(" ", "").replace("-", "")
    digits = digits[1:] if digits.startswith("+") else digits
    if not digits.isascii() or not digits.isdigit() or len(digits) > 20:
        return jsonify({"ok": False, "error": "收件人号码格式错误"})

    if number:
        candidates = store.imsis_for_number(number)
        if (imsi and imsi not in candidates) or (not imsi and len(candidates) != 1):
            return jsonify({"ok": False, "error": "发送号码无法唯一匹配目标 SIM，请重新选择"})
        imsi = imsi or candidates[0]
    if not imsi:
        return jsonify({"ok": False, "error": "请明确选择发送 SIM 卡"})
    if module_imei:
        worker = pool.get_worker(module_imei)
    else:
        worker, _ = pool.get_worker_for_sim(imsi=imsi)
    if not worker or worker.get_snapshot().get("imsi") != imsi:
        return jsonify({"ok": False, "error": "模块与目标 SIM 不匹配或身份未确认"})

    try:
        res = worker.run_with_modem(lambda m: m.sms_send(to, text), op_name="sms_send", expected_imsi=imsi)
        row_id = store.save_outgoing(to, text, module_id=worker.imei, imsi=imsi)
        return jsonify({"ok": True, "id": row_id, "mr": res["mr"], "segments": res["segments"], "module": worker.alias})
    except ModemError as e:
        return jsonify({"ok": False, "error": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "error": f"发送异常: {e}"})


@sms_bp.route("/api/sms/read", methods=["POST"])
@login_required
def api_sms_read():
    store = current_app.config["SCC_STORE"]
    data = request.get_json(force=True, silent=True) or {}
    count = store.mark_read(
        number=(data.get("number") or "").strip(),
        imsi=(data.get("imsi") or "").strip(),
        sender=(data.get("sender") or "").strip(),
    )
    return jsonify({"ok": True, "marked": count})


@sms_bp.route("/api/sms/<int:msg_id>", methods=["DELETE"])
@login_required
def api_sms_delete(msg_id: int):
    store = current_app.config["SCC_STORE"]
    store.delete_sms(msg_id)
    return jsonify({"ok": True})


@sms_bp.route("/api/sms/contact/<path:sender>", methods=["DELETE"])
@login_required
def api_sms_delete_contact(sender: str):
    store = current_app.config["SCC_STORE"]
    deleted = store.delete_contact(
        sender=sender,
        number=request.args.get("number", "").strip(),
        imsi=request.args.get("imsi", "").strip(),
    )
    return jsonify({"ok": True, "deleted": deleted})


@sms_bp.route("/api/sms/export", methods=["GET"])
@login_required
def api_sms_export():
    store = current_app.config["SCC_STORE"]
    sender = request.args.get("sender", "").strip()
    number = request.args.get("number", "").strip()
    imsi = request.args.get("imsi", "").strip()
    rows = store.export_sms(sender=sender, number=number, imsi=imsi)
    payload = {
        "version": "scc-plus-1.0",
        "exported_at": datetime.now().isoformat(),
        "messages": rows,
    }
    fname = f"scc-plus-{sender or number or 'backup'}.json"
    return Response(
        json.dumps(payload, ensure_ascii=False, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@sms_bp.route("/api/sms/import", methods=["POST"])
@login_required
def api_sms_import():
    store = current_app.config["SCC_STORE"]
    data = request.get_json(force=True, silent=True) or {}
    msgs = data.get("messages", [])
    if not isinstance(msgs, list):
        return jsonify({"ok": False, "error": "JSON 格式错误：缺少 messages 数组"})
    try:
        imported = store.import_sms(msgs)
    except (ValueError, TypeError):
        return jsonify({"ok": False, "error": "短信归档格式错误"})
    return jsonify({"ok": True, "imported": imported, "total": len(msgs)})


# ----------------------------------------------------------------------
# SIM numbers (IMSI-centric)
# ----------------------------------------------------------------------
@sms_bp.route("/api/sim_numbers", methods=["GET"])
@login_required
def api_sim_numbers():
    store = current_app.config["SCC_STORE"]
    pool = current_app.config["SCC_POOL"]
    esim_mgr = current_app.config.get("SCC_ESIM")
    sims = store.get_sim_numbers()
    counts = store.sms_counts_by_imsi()

    loc_by_imsi = {}
    for w in list(pool.workers.values()):
        snap = w.get_snapshot()
        ci = (snap.get("imsi") or "").strip()
        if not ci:
            continue
        is_online = bool(snap.get("online", False))
        # Online module strictly takes precedence over offline stale cache (handles SIM swaps!)
        if ci in loc_by_imsi and loc_by_imsi[ci].get("online") and not is_online:
            continue
        esim_sum = (esim_mgr.get_cached_summary(w.imei) if esim_mgr else None) or {}
        loc_by_imsi[ci] = {
            "imei": w.imei,
            "alias": w.alias,
            "port": w.port,
            "online": is_online,
            "carrier": snap.get("carrier") or (snap.get("operator") or {}).get("oper") or "",
            "has_esim": bool(esim_sum.get("has_esim")),
            "active_profile": esim_sum.get("active_profile") or "",
        }

    out = []
    for s in sims:
        c = counts.get(s["imsi"], {"total": 0, "unread": 0})
        cur = loc_by_imsi.get(s["imsi"])
        s["current"] = cur
        if cur:
            if cur.get("carrier") and not s.get("carrier"):
                s["carrier"] = cur["carrier"]
            if cur.get("has_esim"):
                s["is_esim"] = True
                if cur.get("active_profile") and not s.get("profile_name"):
                    s["profile_name"] = cur["active_profile"]
        s["sms_count"] = c["total"]
        s["unread"] = c["unread"]
        out.append(s)

    stats = store.sms_stats()
    return jsonify({"ok": True, "sim_numbers": out, "unassigned": stats["unassigned"], "stats": stats})


@sms_bp.route("/api/sim_numbers", methods=["POST"])
@login_required
def api_sim_numbers_upsert():
    store = current_app.config["SCC_STORE"]
    data = request.get_json(force=True, silent=True) or {}
    imsi = (data.get("imsi") or "").strip()
    if not imsi:
        return jsonify({"ok": False, "error": "IMSI 必填"})
    is_esim = data.get("is_esim") if "is_esim" in data else None
    profile_name = data.get("profile_name") if "profile_name" in data else None
    carrier = data.get("carrier") if "carrier" in data else None
    module_imei = data.get("module_imei") if "module_imei" in data else None
    store.upsert_sim_number(
        imsi,
        data.get("number", ""),
        data.get("alias", ""),
        is_esim=bool(is_esim) if is_esim is not None else None,
        profile_name=str(profile_name) if profile_name is not None else None,
        carrier=str(carrier) if carrier is not None else None,
        module_imei=str(module_imei) if module_imei is not None else None,
    )
    return jsonify({"ok": True})


@sms_bp.route("/api/sim_numbers/<imsi>", methods=["DELETE"])
@login_required
def api_sim_numbers_delete(imsi: str):
    store = current_app.config["SCC_STORE"]
    ok = store.delete_sim_number(imsi)
    if not ok:
        return jsonify({"ok": False, "error": "未找到该 IMSI 记录"})
    return jsonify({"ok": True})


@sms_bp.route("/api/sim_numbers/assign", methods=["POST"])
@login_required
def api_sim_numbers_assign():
    store = current_app.config["SCC_STORE"]
    data = request.get_json(force=True, silent=True) or {}
    imsi = (data.get("imsi") or "").strip()
    if not imsi:
        return jsonify({"ok": False, "error": "IMSI 必填"})
    cnt = store.assign_unassigned_sms(imsi)
    return jsonify({"ok": True, "count": cnt})
