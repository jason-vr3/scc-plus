"""Card commands for the isolated libeuicc worker (ABI 2b8cfbcd2cd1).

The ES10 getters free their partial output on error, sometimes leaving a
dangling head pointer. Only successful calls transfer ownership to us.
"""

import base64
import ctypes as c
import re


_Text = c.c_char_p
_Strings = c.POINTER(_Text)
_Ctx = c.c_void_p


class _Addresses(c.Structure):
    _fields_ = [("defaultDpAddress", _Text), ("rootDsAddress", _Text)]


class _Resources(c.Structure):
    _fields_ = [("installedApplication", c.c_uint32), ("freeNonVolatileMemory", c.c_uint32),
                ("freeVolatileMemory", c.c_uint32)]


class _Certification(c.Structure):
    _fields_ = [("platformLabel", _Text), ("discoveryBaseURL", _Text)]


class _Info(c.Structure):
    _fields_ = [
        ("profileVersion", _Text), ("svn", _Text), ("euiccFirmwareVer", _Text),
        ("extCardResource", _Resources), ("uiccCapability", _Strings),
        ("ts102241Version", _Text), ("globalplatformVersion", _Text),
        ("rspCapability", _Strings), ("euiccCiPKIdListForVerification", _Strings),
        ("euiccCiPKIdListForSigning", _Strings), ("euiccCategory", _Text),
        ("forbiddenProfilePolicyRules", _Strings), ("ppVersion", _Text),
        ("sasAcreditationNumber", _Text), ("certificationDataObject", _Certification),
    ]


class _Operator(c.Structure):
    pass


_Operator._fields_ = [("plmn", _Text), ("gid1", _Text), ("gid2", _Text), ("next", c.POINTER(_Operator))]


class _Rule(c.Structure):
    pass


_Rule._fields_ = [("pprIds", _Strings), ("allowedOperators", c.POINTER(_Operator)),
                  ("pprFlags", _Strings), ("next", c.POINTER(_Rule))]


class _Profile(c.Structure):
    pass


_Profile._fields_ = [
    ("iccid", c.c_char * 21), ("isdpAid", c.c_char * 33),
    ("profileState", c.c_int), ("profileClass", c.c_int),
    ("profileNickname", _Text), ("serviceProviderName", _Text),
    ("profileName", _Text), ("iconType", c.c_int), ("icon", _Text),
    # The API reserves two notification, three owner, one proprietary and
    # one policy pointer even though get_profiles_info does not set them.
    ("reserved", c.c_void_p * 7), ("next", c.POINTER(_Profile)),
]


class _Notification(c.Structure):
    pass


_Notification._fields_ = [
    ("seqNumber", c.c_ulong), ("profileManagementOperation", c.c_int),
    ("notificationAddress", _Text), ("iccid", _Text), ("next", c.POINTER(_Notification)),
]


class _Pending(c.Structure):
    _fields_ = [("address", _Text), ("payload", _Text)]


def _text(raw):
    return raw.decode("utf-8", errors="replace") if raw is not None else None


def _rows(head, convert):
    rows = []
    while head:
        row = head.contents
        rows.append(convert(row))
        head = row.next
    return rows


def _chip_fields(obj):
    """Copy nested structs and NULL-terminated arrays while still owned."""
    result = {}
    for name, typ in obj._fields_:
        if name == "next":
            continue
        value = getattr(obj, name)
        if typ is _Text:
            result[name] = _text(value)
        elif typ is _Strings:
            if value:
                items = []
                for item in value:
                    if item is None:
                        break
                    items.append(_text(item))
                result[name] = items
        elif typ is c.POINTER(_Operator):
            if value:
                result[name] = _rows(value, _chip_fields)
        elif isinstance(value, c.Structure):
            result[name] = _chip_fields(value)
        else:
            result[name] = value
    return result


def _read_list(api, typ, getter, release, convert, *, optional=False):
    head = c.POINTER(typ)()
    if api.call(getter, (_Ctx, c.POINTER(type(head))), api.ctx, c.byref(head)):
        if optional:
            return None
        raise ValueError(getter)
    try:
        return _rows(head, convert)
    finally:
        api.call(release, (type(head),), head, restype=None)


def _optional_info(api, typ, getter, release):
    value = typ()
    ptr = c.POINTER(typ)
    if api.call(getter, (_Ctx, ptr), api.ctx, c.byref(value)):
        return None
    try:
        return _chip_fields(value)
    finally:
        api.call(release, (ptr,), c.byref(value), restype=None)


def _chip(api):
    eid = c.c_void_p()
    if api.call("es10c_get_eid", (_Ctx, c.POINTER(c.c_void_p)), api.ctx, c.byref(eid)) or not eid.value:
        raise ValueError("es10c_get_eid")
    try:
        identity = c.string_at(eid)
        if not re.fullmatch(rb"[0-9]{32}", identity):
            raise ValueError("invalid EID")
        result = {"eidValue": identity.decode("ascii")}
    finally:
        api.free(eid)
    result["EuiccConfiguredAddresses"] = _optional_info(
        api, _Addresses, "es10a_get_euicc_configured_addresses", "es10a_euicc_configured_addresses_free")
    result["rulesAuthorisationTable"] = _read_list(
        api, _Rule, "es10b_get_rat", "es10b_rat_list_free_all", _chip_fields, optional=True)
    result["EUICCInfo2"] = _optional_info(
        api, _Info, "es10c_ex_get_euiccinfo2", "es10c_ex_euiccinfo2_free")
    return {name: value for name, value in result.items() if value is not None}


def _enum(api, name, number):
    return _text(api.call(name, (c.c_int,), number, restype=_Text))


def _profile(api, row):
    data = {name: _text(getattr(row, name)) for name in (
        "iccid", "isdpAid", "profileNickname", "serviceProviderName", "profileName", "icon")}
    data["profileState"] = _enum(api, "euicc_profilestate2str", row.profileState)
    data["profileClass"] = _enum(api, "euicc_profileclass2str", row.profileClass)
    data["iconType"] = _enum(api, "euicc_icontype2str", row.iconType)
    return data


def _notification(api, row):
    op = _enum(api, "euicc_profilemanagementoperation2str", row.profileManagementOperation)
    return {"seqNumber": row.seqNumber, "profileManagementOperation": op, "iccid": _text(row.iccid),
            "notificationAddress": _text(row.notificationAddress.strip() if row.notificationAddress else None)}


def _field(data, tag):
    """Extract exactly one definite-length TLV at the current depth."""
    found = None
    offset = 0
    while offset < len(data):
        start = offset
        offset += 1
        if data[start] & 31 == 31:
            while offset < len(data) and data[offset] & 128:
                offset += 1
            offset += 1
        if offset >= len(data):
            raise ValueError("truncated notification")
        key = data[start:offset]
        length = data[offset]
        offset += 1
        if length >= 128:
            size = length & 127
            if not 1 <= size <= 4 or offset + size > len(data):
                raise ValueError("invalid notification length")
            length = int.from_bytes(data[offset:offset + size], "big")
            offset += size
        end = offset + length
        if end > len(data):
            raise ValueError("truncated notification")
        if key == tag:
            if found is not None:
                raise ValueError("ambiguous notification")
            found = data[offset:end]
        offset = end
    if found is None:
        raise ValueError("missing notification field")
    return found


def _check_pending(payload, seq, address, expected=None):
    # The pinned library returns the first signed object and its destination
    # without checking that the card actually supplied the requested sequence.
    data = base64.b64decode(payload, validate=True)
    if data.startswith(b"\xbf\x37"):
        content = _field(_field(data, b"\xbf\x37"), b"\xbf\x27")
    else:
        content = _field(data, b"\x30")
    metadata = _field(content, b"\xbf\x2f")
    number = _field(metadata, b"\x80")
    if (not 1 <= len(number) <= 4 or int.from_bytes(number, "big") != seq
            or _field(metadata, b"\x0c") != address):
        raise ValueError("notification metadata mismatch")
    if expected is not None:
        from core.esim import normalize_smdp_host
        if normalize_smdp_host(address.decode("ascii")).lower() != expected["host"]:
            raise ValueError("notification host mismatch")
        # A list entry can become stale before the signed object is retrieved.
        # Compare verb, destination and complete semi-octet ICCID in that object.
        operation = _field(metadata, b"\x81")
        wanted = {"install": 0x80, "enable": 0x40, "disable": 0x20, "delete": 0x10}
        if (len(operation) != 2 or operation[0] > 7 or operation[1] & ((1 << operation[0]) - 1)
                or operation[1] != wanted[expected["operation"]]):
            raise ValueError("notification operation mismatch")
        if expected.get("iccid"):
            raw = _field(metadata, b"\x5a").hex()
            digits = "".join(raw[i + 1] + raw[i] for i in range(0, len(raw), 2))
            if digits.removesuffix("f") != expected["iccid"]:
                raise ValueError("notification ICCID mismatch")


def _send(api, seq):
    pending = _Pending()
    ptr = c.POINTER(_Pending)
    if api.call("es10b_retrieve_notifications_list", (_Ctx, ptr, c.c_ulong), api.ctx, c.byref(pending), seq):
        raise ValueError("es10b_retrieve_notifications_list")
    try:
        payload = pending.payload
        host = pending.address
        if not host or not host.strip() or not host.isascii() or not payload:
            raise ValueError("invalid pending notification")
        _check_pending(payload, seq, host, getattr(api, "expected_notification", None))
        api.set_server(host.strip().decode("ascii"))
        if api.call("es9p_handle_notification", (_Ctx, _Text), api.ctx, payload):
            detail = getattr(api, "http_detail", "") or "unconfirmed response"
            raise ValueError(f"es9p_handle_notification: {detail}")
        api.check_http()
        # The caller records delivery before issuing a separate remove command.
    finally:
        api.call("es10b_pending_notification_free", (ptr,), c.byref(pending), restype=None)


def _edit(api, action, fields):
    if len(fields) != (2 if action == "nickname" else 1) or not re.fullmatch("[0-9]{18,20}", fields[0]):
        raise ValueError("invalid profile arguments")
    iccid = fields[0].encode("ascii")
    if action == "nickname":
        fn = "es10c_set_nickname"
        rc = api.call(fn, (_Ctx, _Text, _Text), api.ctx, iccid, fields[1].encode("utf-8"))
    elif action == "delete":
        fn = "es10c_delete_profile"
        rc = api.call(fn, (_Ctx, _Text), api.ctx, iccid)
    else:
        fn = "es10c_" + action + "_profile"
        rc = api.call(fn, (_Ctx, _Text, c.c_uint8), api.ctx, iccid, 0)
    if rc:
        raise ValueError(f"{fn} ({rc})")


def run_card(api, args):
    """Only the card operations requested by SCC. No bulk actions or reset."""
    if len(args) < 2 or any(not isinstance(s, str) or "\0" in s for s in args):
        raise ValueError("invalid arguments")
    group, action, *fields = args
    if not fields:
        if (group, action) == ("chip", "info"):
            return _chip(api)
        if (group, action) == ("profile", "list"):
            return _read_list(api, _Profile, "es10c_get_profiles_info", "es10c_profile_info_list_free_all",
                              lambda row: _profile(api, row))
        if (group, action) == ("notification", "list"):
            return _read_list(api, _Notification, "es10b_list_notification",
                              "es10b_notification_metadata_list_free_all", lambda row: _notification(api, row))
    if group == "profile" and action in ("enable", "disable", "delete", "nickname"):
        return _edit(api, action, fields)
    if group == "notification" and action in ("process", "remove") and len(fields) == 1:
        if not re.fullmatch("[0-9]{1,10}", fields[0]) or int(fields[0]) > 2147483647:
            raise ValueError("invalid notification sequence")
        seq = int(fields[0])
        if action == "process":
            return _send(api, seq)
        if api.call("es10b_remove_notification_from_list", (_Ctx, c.c_ulong), api.ctx, seq):
            raise ValueError("es10b_remove_notification_from_list")
        return None
    raise ValueError("unsupported card command")
