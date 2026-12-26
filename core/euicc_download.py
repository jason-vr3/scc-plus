"""One non-interactive download on an isolated, already connected libeuicc context."""

import ctypes as C
import re


class _InstallResult(C.Structure):
    # es10b_load_bound_profile_package_result at 2b8cfbcd2cd1. Keep the
    # original malloc address, including on a card-reported install failure.
    _fields_ = [
        ("seq", C.c_ulong),
        ("iccid", C.c_void_p),
        ("command", C.c_int),
        ("reason", C.c_int),
    ]


def _options(args):
    if args[:2] != ["profile", "download"] or len(args) % 2:
        raise ValueError("invalid download arguments")
    values = {}
    for key, value in zip(args[2::2], args[3::2]):
        if (key not in ("-s", "-m", "-i", "-c") or key in values
                or not isinstance(value, str) or not value or "\x00" in value):
            raise ValueError("invalid download arguments")
        values[key] = value
    host = values.pop("-s", "")
    if (".." in host or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?", host)
            or (":" in host and not 1 <= int(host.split(":")[1]) <= 65535)):
        raise ValueError("invalid SM-DP+ host")
    if "-i" in values and not re.fullmatch("[0-9]{15}", values["-i"]):
        raise ValueError("invalid IMEI")
    return host, {key: value.encode("utf-8") for key, value in values.items()}


def _http_error(api, stage):
    # Never echo provider-controlled text, subject identifiers, or credentials.
    status = api.status()
    subject, reason = status.get("subjectCode"), status.get("reasonCode")
    if stage == "es9p_authenticate_client" and (subject, reason) == ("8.2.6", "3.8"):
        return f"{stage}: MatchingID (AC_Token or EventID) is refused"
    if subject == "8.2.7":
        return f"{stage}: Confirmation Code error"
    if subject and subject != "0.0.0" and all(
            re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", code or "") for code in (subject, reason)):
        return f"{stage}: ES9+ {subject}/{reason}"
    detail = getattr(api, "http_detail", "") or "HTTP exchange or response validation failed"
    return f"{stage}: {detail}"


def _preview(api, progress):
    encoded = api.metadata()
    if not encoded:
        return
    # libeuicc owns the decoded struct. The only field read here is its first
    # member, a NUL-terminated 21-byte ICCID field in es8p.h.
    meta = C.c_void_p()
    try:
        if api.call("es8p_metadata_parse", (C.POINTER(C.c_void_p), C.c_char_p),
                    C.byref(meta), encoded) or not meta.value:
            raise ValueError("es8p_metadata_parse: invalid metadata")
        iccid = C.string_at(meta, 21).split(b"\0", 1)[0]
        if not re.fullmatch(rb"[0-9]{18,20}", iccid):
            raise ValueError("es8p_metadata_parse: invalid ICCID")
        progress("es8p_metadata_parse", {"iccid": iccid.decode("ascii")})
    finally:
        if meta.value:
            api.call("es8p_metadata_free", (C.POINTER(C.c_void_p),), C.byref(meta), restype=None)


def _install(api, progress):
    stage = "es10b_load_bound_profile_package"
    progress(stage)
    # An error before the first APDU may leave the output untouched. Do not
    # mistake zero initialization for command 0 (initialise_secure_channel).
    result = _InstallResult(0, None, 255, 255)
    try:
        rc = api.call(stage, (C.c_void_p, C.POINTER(_InstallResult)), api.ctx, C.byref(result))
        row = {}
        if result.iccid:
            iccid = C.string_at(result.iccid)
            if not re.fullmatch(rb"[0-9]{18,20}", iccid):
                raise ValueError(f"{stage}: invalid result ICCID")
            row["iccid"] = iccid.decode("ascii")
        if result.seq or result.iccid:
            row["seqNumber"] = result.seq
        if rc:
            for key, function, number in (
                    ("bppCommandId", "euicc_bppcommandid2str", result.command),
                    ("errorReason", "euicc_errorreason2str", result.reason)):
                label = api.call(function, (C.c_int,), number, restype=C.c_char_p)
                row[key] = (label.decode("ascii") if re.fullmatch(rb"[a-z0-9_]{2,80}", label or b"")
                            else "unknown")
            progress(stage + ":result", row)
            raise ValueError(f"{stage}: {row['bppCommandId']},{row['errorReason']}")
        if not row:
            # Some cards/transports return bare 9000 for every segment. This
            # cannot prove installation. SCC still performs the card readback.
            raise ValueError(f"{stage}: missing installation result")
        return row
    finally:
        if result.iccid:
            api.free(result.iccid)


def run_download(api, args, progress):
    """Never retry an order or infer user rejection from a technical error.

    The non-interactive caller has no explicit end-user cancel action. Stop
    before the next stage on failure. Once BPP retrieval begins, the parent
    reconciles the card and authentic notifications even if this process dies.
    The context owner releases the channel and HTTP state on every exit.
    """
    host, options = _options(args)
    api.set_server(host)

    def step(stage, *params):
        progress(stage)
        rc = api.call(stage, (C.c_void_p,) + (C.c_char_p,) * len(params), api.ctx, *params)
        if stage.startswith("es9p_"):
            try:
                api.check_http()
            except ValueError:
                raise ValueError(_http_error(api, stage)) from None
            if rc:
                raise ValueError(_http_error(api, stage))
        elif rc:
            raise ValueError(f"{stage}: card operation failed")

    step("es10b_get_euicc_challenge_and_info")
    step("es9p_initiate_authentication")
    step("es10b_authenticate_server", options.get("-m"), options.get("-i"))
    step("es9p_authenticate_client")
    _preview(api, progress)
    step("es10b_prepare_download", options.get("-c"))
    step("es9p_get_bound_profile_package")
    return _install(api, progress)
