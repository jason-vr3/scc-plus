"""Isolated libeuicc worker. Only the parent owns the physical modem.

The ABI (euicc.h, interface.h) is pinned to 2b8cfbcd2cd1. No CLI or driver
plugins are loaded here. Each process handles exactly one request.
"""
from __future__ import annotations

import ctypes as c
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(ROOT))

from core.esim import PINNED_LPAC_SHA256, _norm_arch, normalize_smdp_host
from core.esim_network import NetworkError, https_connection
from core.euicc_card import run_card
from core.euicc_download import run_download

Ptr, Byte, Size, Text = c.c_void_p, c.c_uint8, c.c_uint32, c.c_char_p
Out, Length = c.POINTER(Ptr), c.POINTER(Size)
Connect = c.CFUNCTYPE(c.c_int, Ptr)
Disconnect = c.CFUNCTYPE(None, Ptr)
OpenChannel = c.CFUNCTYPE(c.c_int, Ptr, Ptr, Byte)
CloseChannel = c.CFUNCTYPE(None, Ptr, Byte)
Transmit = c.CFUNCTYPE(c.c_int, Ptr, Out, Length, Ptr, Size)
Request = c.CFUNCTYPE(c.c_int, Ptr, Text, Length, Out, Length, Ptr, Size, c.POINTER(Text))


class _CardIO(c.Structure):
    _fields_ = [("connect", Connect), ("disconnect", Disconnect), ("open", OpenChannel),
                ("close", CloseChannel), ("transmit", Transmit), ("userdata", Ptr)]


class _HttpIO(c.Structure):
    _fields_ = [("transmit", Request), ("userdata", Ptr)]


class _APDU(c.Structure):
    _fields_ = [("io", c.POINTER(_CardIO)), ("channel", c.c_int),
                ("request", Byte * 260), ("log", Ptr)]


class _Status(c.Structure):
    _fields_ = [("subjectCode", c.c_char * 9), ("reasonCode", c.c_char * 9),
                ("subjectIdentifier", c.c_char * 129), ("message", c.c_char * 129)]


class _Session(c.Structure):
    _fields_ = [("transaction", Ptr), ("transaction_bin", Ptr), ("transaction_len", Size),
                ("challenge", Ptr), ("info", Ptr), ("auth", Ptr), ("auth_response", Ptr),
                ("prepare", Ptr), ("prepare_response", Ptr), ("package", Ptr), ("cancel", Ptr)]


class _HTTP(c.Structure):
    _fields_ = [("io", c.POINTER(_HttpIO)), ("server", Text), ("status", _Status),
                ("session", _Session), ("log", Ptr)]


class _Context(c.Structure):
    _fields_ = [("aid", Text), ("aid_len", Byte), ("mss", Byte),
                ("apdu", _APDU), ("http", _HTTP), ("userdata", Ptr)]


def emit(kind, **payload):
    print(json.dumps({"type": kind, "payload": payload}, ensure_ascii=True), flush=True)


def exchange(func, param):
    emit("apdu", func=func, param=param)
    reply = json.loads(sys.stdin.readline(131072))
    if reply.get("type") != "apdu":
        raise ValueError("APDU protocol error")
    return reply["payload"]


def post(url, body, headers):
    """One TLS-verified request only, no redirects, proxy or retry."""
    target = urlsplit(url)
    try:
        context = ssl.create_default_context(cafile=os.getenv("LPAC_HTTP_TRUST_STORE") or None)
    except OSError:
        raise NetworkError("TLS", "trust_store") from None
    conn = https_connection(target.hostname, target.port, context=context,
                            timeout=12 if target.path.endswith("/handleNotification") else 35,
                            fallback=os.getenv("SCC_ESIM_DNS_FALLBACK") == "1")
    limit = 16 * 1024 * 1024
    try:
        # Finish DNS, TCP and the verified handshake before passing any body to http.client.
        conn.connect()
        emit("network", stage="connected", metrics=conn.metrics)
        conn.auto_open = 0
        conn.request("POST", target.path, body, headers)
        response = conn.getresponse()
        payload = response.read(limit + 1)
        if len(payload) > limit or response.length:
            raise ValueError("invalid HTTP response length")
        return response.status, payload
    finally:
        conn.close()


def _load():
    arch = _norm_arch()
    if sys.platform != "linux" or arch not in PINNED_LPAC_SHA256 or c.sizeof(Ptr) != 8:
        raise ValueError("unsupported libeuicc platform")
    name = "lib/libeuicc.so"
    with (ROOT / "bin" / arch / name).open("rb") as src:
        if hashlib.sha256(src.read()).hexdigest() != PINNED_LPAC_SHA256[arch][name]:
            raise ValueError("unexpected libeuicc ABI")
        # Load the same inode that was just checked, even during an upgrade.
        lib = c.CDLL(f"/proc/self/fd/{src.fileno()}")
    for symbol in ("euicc_init", "euicc_fini", "euicc_http_cleanup", "es10c_get_eid",
                   "es10c_get_profiles_info", "es10b_list_notification",
                   "es9p_get_bound_profile_package", "es10b_load_bound_profile_package"):
        getattr(lib, symbol)
    return lib


class NativeAPI:
    def __init__(self):
        self.lib = _load()
        self.libc = c.CDLL(None)
        self.libc.malloc.argtypes = (c.c_size_t,)
        self.libc.malloc.restype = Ptr
        self.free = self.libc.free
        self.free.argtypes = (Ptr,)
        self.free.restype = None
        self.card = _CardIO(Connect(self._connect), Disconnect(self._disconnect),
                            OpenChannel(self._open), CloseChannel(self._close), Transmit(self._transmit))
        self.http = _HttpIO(Request(self._request))
        self.obj = _Context()
        self.ctx = Ptr(c.addressof(self.obj))
        self.obj.apdu.io = c.pointer(self.card)
        self.obj.http.io = c.pointer(self.http)
        self.http_error = False
        self.http_detail = ""
        self.expected_notification = None
        self.notification_attempted = False
        aid = os.getenv("LPAC_CUSTOM_ISD_R_AID", "")
        if aid:
            if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}){5,16}", aid):
                raise ValueError("invalid AID")
            self.obj.aid = bytes.fromhex(aid)
            self.obj.aid_len = len(aid) // 2
        mss = int(os.getenv("LPAC_CUSTOM_ES10X_MSS", "120"))
        if not 1 <= mss <= 255:
            raise ValueError("invalid APDU MSS")
        self.obj.mss = mss

    def call(self, name, argtypes, *args, restype=c.c_int):
        fn = getattr(self.lib, name)
        fn.argtypes = argtypes
        fn.restype = restype
        return fn(*args)

    def __enter__(self):
        if self.call("euicc_init", (Ptr,), self.ctx):
            raise ValueError("euicc_init")
        return self

    def __exit__(self, *_):
        self.call("euicc_http_cleanup", (Ptr,), self.ctx, restype=None)
        self.call("euicc_fini", (Ptr,), self.ctx, restype=None)

    def set_server(self, host):
        self.obj.http.server = normalize_smdp_host(host).encode("ascii")

    def status(self):
        obj = self.obj.http.status
        return {k: getattr(obj, k).decode("utf-8", "replace") for k, _ in obj._fields_}

    def check_http(self):
        status = self.status()
        if self.http_error or any(status[k] not in ("", "0.0.0") for k in ("subjectCode", "reasonCode")):
            raise ValueError("ES9+ status error")

    def metadata(self):
        ptr = self.obj.http.session.prepare
        return c.cast(ptr, c.POINTER(Text))[0] if ptr else None

    def _deliver(self, rx, size, value):
        # The libeuicc caller takes ownership and calls libc free().
        ptr = self.libc.malloc(len(value) + 1)
        if not ptr:
            return -1
        c.memmove(ptr, value + b"\0", len(value) + 1)
        rx[0], size[0] = ptr, len(value)
        return 0

    @staticmethod
    def _control(func, param=""):
        # Do not let an exception escape any ctypes callback (undefined C return).
        try:
            return int(exchange(func, param)["ecode"])
        except Exception:
            return -1

    def _connect(self, _):
        return self._control("connect")

    def _disconnect(self, _):
        self._control("disconnect")

    def _open(self, _, aid, size):
        channel = self._control("logic_channel_open", c.string_at(aid, size).hex().upper())
        if 4 <= channel <= 19:
            self._close(None, channel)
        return channel if 1 <= channel <= 3 else -1

    def _close(self, _, channel):
        self._control("logic_channel_close", f"{channel:02X}")

    def _transmit(self, _, rx, size, tx, length):
        try:
            result = exchange("transmit", c.string_at(tx, length).hex().upper())
            if result["ecode"] != 0:
                return -1
            raw = bytes.fromhex(result["data"])
            if len(raw) < 2:
                return -1
            return self._deliver(rx, size, raw)
        except Exception:
            return -1

    def _request(self, _, url, code, rx, size, tx, length, headers):
        self.http_error = True
        self.http_detail = "invalid ES9+ response"
        try:
            url = url.decode("ascii")
            prefix = "https://" + self.obj.http.server.decode("ascii") + "/gsma/rsp2/es9plus/"
            if not url.startswith(prefix) or url[len(prefix):] not in (
                    "initiateAuthentication", "authenticateClient", "getBoundProfilePackage",
                    "handleNotification", "cancelSession"):
                return -1
            if url.endswith("/handleNotification"):
                if self.notification_attempted:
                    return -1
                self.notification_attempted = True
            values = {}
            for field in headers:
                if not field:
                    break
                key, value = field.decode("ascii").split(":", 1)
                values[key] = value.strip()
            try:
                status, raw = post(url, c.string_at(tx, length), values)
            except NetworkError as exc:
                self.http_detail = str(exc)
                emit("network", stage=exc.stage, reason=exc.reason)
                return -1
            except (OSError, http.client.HTTPException):
                self.http_detail = "HTTP transport failure, response unconfirmed"
                return -1
            code[0] = status
            if status not in (200, 204):
                self.http_detail = f"HTTP {status}"
            if 200 <= status < 300:
                # The C library otherwise treats every 2xx notification as an ACK.
                if not raw and status in (200, 204) and url.endswith("/handleNotification"):
                    self.http_error = False
                else:
                    execution = json.loads(raw)["header"]["functionExecutionStatus"]
                    self.http_error = execution.get("status") not in {"Executed-Success", "Executed-WithWarning"}
                    if url.endswith("/handleNotification") and (
                            status != 200 or self.http_error or execution.get("statusCodeData")):
                        self.http_detail = "ES9+ notification rejected or ambiguous"
                        return -1
            if not self.http_error:
                self.http_detail = ""
            return self._deliver(rx, size, raw)
        except Exception:
            return -1


def progress(message, data=None):
    emit("progress", message=message, data=data)


def main():
    if sys.argv[1:] == ["--check"]:
        NativeAPI()
        print("libeuicc-2b8cfbcd2cd1")
        return 0
    request = sys.stdin.readline(65536)
    if not request.endswith("\n"):
        raise ValueError("invalid request length")
    args = json.loads(request)
    with NativeAPI() as api:
        if isinstance(args, dict):
            api.expected_notification = args["expected_notification"]
            args = args["args"]
            if args[:2] != ["notification", "process"] or not isinstance(api.expected_notification, dict):
                raise ValueError("invalid notification request")
        if args[:2] == ["profile", "download"]:
            data = run_download(api, args, progress)
        else:
            data = run_card(api, args)
        # A failed channel close after success cannot justify a duplicate write.
        emit("lpa", code=0, data=data)
    return 0


if __name__ == "__main__":
    try:
        result = main()
    except ValueError as exc:
        emit("lpa", code=1, message=str(exc)[:160])
        result = 1
    except Exception:
        emit("lpa", code=1, message="libeuicc worker error")
        result = 1
    sys.exit(result)
