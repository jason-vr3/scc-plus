"""Shared single-attempt SMS submission for the Web API and bot commands."""

from __future__ import annotations

import logging

from core.modem import ModemError, SmsSubmissionError

log = logging.getLogger("scc-plus.sms")


def submit_sms(worker, store, to: str, text: str, imsi: str, *, op_name: str = "sms_send") -> dict:
    submission_id = None

    def checkpoint(segments, refs):
        # Commit before the first PDU and between segments. An interrupted send
        # only proves the recorded prefix, so no restart or retry is automatic.
        nonlocal submission_id
        if submission_id is None:
            submission_id = store.begin_sms_submission(worker.imei, imsi, to, segments)
        else:
            store.update_sms_submission(submission_id, "partial", refs)

    try:
        sent = worker.run_with_modem(
            lambda m: m.sms_send(to, text, before_segment=checkpoint),
            op_name=op_name, expected_imsi=imsi,
        )
    except SmsSubmissionError as exc:
        result = dict(ok=False, status=exc.status, error=str(exc), segments=exc.segments, refs=exc.refs)
    except ModemError as exc:
        # Module/SIM identity checks, encoding limits and AT+CMGF precede submission.
        return dict(ok=False, status="failed", error=str(exc))
    except Exception:
        if submission_id is None:
            return dict(ok=False, status="failed", error="短信提交前发生异常，未发送。")
        return dict(ok=False, status="unconfirmed", submission_id=submission_id,
                    error="短信提交结果未知，请先核实，勿重复发送。")
    else:
        result = dict(ok=True, status="submitted", module=worker.alias, **sent)

    result.update(submission_id=submission_id, submitted=len(result["refs"]))
    try:
        if submission_id is not None:
            store.update_sms_submission(submission_id, result["status"], result["refs"])
        if result["ok"]:
            # Keep the confirmed modem result even if the conversation insert fails.
            result["id"] = store.save_outgoing(to, text, module_id=worker.imei, imsi=imsi,
                                               submission_id=submission_id)
    except Exception as exc:
        log.warning("SMS submission %s storage error (%s)", submission_id, type(exc).__name__)
        if result["ok"]:
            result.update(id=None, warning="短信已全部提交，本地记录保存异常，请勿重复发送。")
        else:
            result["error"] += "本地提交记录保存异常。"
    return result
