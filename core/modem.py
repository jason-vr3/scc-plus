"""SCC-plus AT modem driver.

Key improvements over legacy SCC-lite:
  - Per-port file lock + in-process RLock with blocking wait timeout (eliminates random 'modem busy').
  - Full standard PDU SMS sending (supports long Chinese/English SMS reliably).
  - Rich diagnostic AT queries (CPIN, CEREG/CGREG, QNWINFO, QCSQ, CGDCONT, CGACT, IMS/VoLTE).
  - Cross-platform safe imports (runs tests cleanly on Windows/macOS too).
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
import time

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import serial
except ImportError:
    serial = None

from core.sms_pdu import decode_pdu, encode_submit_pdus

log = logging.getLogger("scc-plus.modem")

_PORT_LOCKS_GUARD = threading.Lock()
_PORT_LOCKS: dict[str, threading.RLock] = {}


def _get_port_rlock(port: str) -> threading.RLock:
    key = os.path.realpath(port) if os.path.exists(port) else port
    with _PORT_LOCKS_GUARD:
        lock = _PORT_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PORT_LOCKS[key] = lock
        return lock


def _lock_file_for_port(port: str) -> str:
    key = os.path.realpath(port) if os.path.exists(port) else port
    h = hashlib.md5(key.encode("utf-8")).hexdigest()[:10]
    base = os.path.basename(key) or "modem"
    return f"/tmp/scc-plus-{base}-{h}.lock"


class ModemError(Exception):
    """Raised when modem returns ERROR or times out."""


class _SmsRejected(ModemError):
    """The modem rejected this segment or never prompted for its payload."""


class SmsSubmissionError(ModemError):
    """Carry previously acknowledged message references across a failed segment."""

    def __init__(self, reason, segments, refs, *, uncertain):
        self.segments = segments
        self.refs = list(refs)
        self.status = "partial" if refs else "unconfirmed" if uncertain else "failed"
        state = "提交结果未确认" if uncertain else "未提交成功"
        message = f"已确认提交 {len(refs)}/{segments} 段，第 {len(refs) + 1} 段{state}（{reason}）。"
        if refs or uncertain:
            message += "请先核实，勿重复发送。"
        super().__init__(message)


_CGLA_TX_RE = re.compile(r'^(AT\+CGLA=\d+,\d+,)"([0-9A-Fa-f]*)"$', re.IGNORECASE)
_CSIM_TX_RE = re.compile(r'^(AT\+CSIM=\d+,)"([0-9A-Fa-f]*)"$', re.IGNORECASE)
_CGLA_RX_RE = re.compile(r'^(\+CGLA:\s*\d+\s*,\s*)"?([0-9A-Fa-f]+)"?$', re.IGNORECASE)


def redact_at_command(cmd: str) -> str:
    """Redact raw APDU payloads in AT+CGLA / AT+CSIM commands before logging or raising exceptions."""
    s = (cmd or "").strip()
    m = _CGLA_TX_RE.match(s) or _CSIM_TX_RE.match(s)
    if m:
        hex_body = m.group(2)
        return f'{m.group(1)}"<APDU:{len(hex_body)}_HEX>"'
    return "<REDACTED_APDU>" if re.search(r"\+(?:CGLA|CSIM)", s, re.I) else s


def redact_at_response(line: str) -> str:
    """Redact raw APDU response payloads in +CGLA responses while preserving trailing SW1/SW2."""
    s = (line or "").strip()
    m = _CGLA_RX_RE.match(s)
    if m:
        rx = m.group(2).upper()
        sw = rx[-4:] if len(rx) >= 4 else rx
        return f'{m.group(1)}"<APDU_RESP:{len(rx)}_HEX,SW={sw}>"'
    return redact_at_command(s)


def rssi_to_dbm(rssi: int | None) -> int | None:
    """Convert 3GPP CSQ RSSI (0-31) to dBm (-113 to -51). 99/None -> None."""
    if rssi is None or rssi == 99 or rssi < 0 or rssi > 31:
        return None
    return -113 + 2 * rssi


def parse_ccho_channel(lines: list[str]) -> int | None:
    """Extract logical channel number (1..19) from +CCHO: <ch> or bare <ch> responses."""
    for line in lines or []:
        s = (line or "").strip()
        m = re.fullmatch(r"(?:\+CCHO:\s*)?([0-9]{1,2})", s)
        if m and 1 <= int(m[1]) <= 19:
            return int(m[1])
    return None


class Modem:
    """Thread-safe, per-port locked AT command interface."""

    def __init__(self, port: str = "/dev/ttyUSB3", baudrate: int = 115200, timeout: float = 8.0, lock_timeout: float = 8.0):
        self.port = port
        self.baudrate = baudrate
        self.timeout = timeout
        self.lock_timeout = lock_timeout
        self.ser = None
        self._lock_f = None
        self._rlock = _get_port_rlock(port)
        self._rlock_held = False

    def open(self) -> None:
        if serial is None:
            raise ModemError("pyserial not installed")

        # 1. In-process thread lock with timeout
        if not self._rlock.acquire(timeout=self.lock_timeout):
            raise ModemError(f"{self.port} busy (in-process lock timeout)")
        self._rlock_held = True

        try:
            # 2. Cross-process advisory lock with retry wait (Linux)
            if fcntl is not None:
                lock_path = _lock_file_for_port(self.port)
                deadline = time.time() + self.lock_timeout
                self._lock_f = open(lock_path, "w")
                acquired = False
                while time.time() < deadline:
                    try:
                        fcntl.flock(self._lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired = True
                        break
                    except (IOError, OSError):
                        time.sleep(0.15)
                if not acquired:
                    raise ModemError(f"{self.port} busy (locked by another process)")
            self.ser = serial.Serial(
                port=self.port,
                baudrate=self.baudrate,
                timeout=self.timeout,
                write_timeout=self.timeout,
            )
            self.ser.reset_input_buffer()
            self.ser.reset_output_buffer()
            self._cmd("AT")
        except Exception as e:
            self.close()
            if isinstance(e, ModemError):
                raise
            raise ModemError(f"open {self.port} failed: {e}") from e

    def _release_locks(self) -> None:
        if self._lock_f is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(self._lock_f, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                self._lock_f.close()
            except Exception:
                pass
            self._lock_f = None
        if self._rlock_held:
            self._rlock_held = False
            try:
                self._rlock.release()
            except RuntimeError:
                pass

    def close(self) -> None:
        if self.ser is not None:
            try:
                if self.ser.is_open:
                    self.ser.close()
            except Exception:
                pass
            self.ser = None
        self._release_locks()

    def __enter__(self) -> "Modem":
        self.open()
        return self

    def __exit__(self, *args) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Low-level AT
    # ------------------------------------------------------------------
    def _cmd(
        self,
        cmd: str,
        wait_time: float = 0.2,
        expect_ok: bool = True,
        keep_final: bool = False,
        timeout: float | None = None,
    ) -> list[str]:
        if not self.ser or not self.ser.is_open:
            raise ModemError("serial port not open")

        safe_cmd = redact_at_command(cmd)
        log.debug("[%s] TX: %s", self.port, safe_cmd)
        self.ser.reset_input_buffer()
        self.ser.write((cmd + "\r").encode("utf-8"))
        if wait_time > 0:
            time.sleep(wait_time)

        lines: list[str] = []
        deadline = time.time() + (timeout if timeout is not None else self.timeout)
        while time.time() < deadline:
            raw = self.ser.readline()
            if not raw:
                break
            line = raw.decode(errors="replace").strip()
            if not line or line == cmd:
                continue
            apdu = cmd.upper().startswith(("AT+CGLA=", "AT+CSIM="))
            log.debug("[%s] RX: %s", self.port, "<APDU>" if apdu else redact_at_response(line))
            if line == "OK":
                if keep_final:
                    lines.append("OK")
                return lines
            if line == "ERROR" or line.startswith("+CME ERROR") or line.startswith("+CMS ERROR"):
                if expect_ok:
                    raise ModemError(f"{safe_cmd} -> {line}")
                lines.append(line)
                return lines
            lines.append(line)

        if expect_ok:
            raise ModemError(f"{safe_cmd} -> timeout")
        return lines

    def _cmd_prompt(self, cmd: str, data: str, ctrl_z: bool = True, send_timeout: float = 30.0) -> list[str]:
        if not self.ser or not self.ser.is_open:
            raise ModemError("serial port not open")

        self.ser.reset_input_buffer()
        self.ser.write((cmd + "\r").encode("utf-8"))

        deadline = time.time() + self.timeout
        got_prompt = False
        while time.time() < deadline:
            raw = self.ser.readline()
            if not raw:
                continue
            line = raw.decode(errors="replace").strip()
            if line == ">":
                got_prompt = True
                break
            if "ERROR" in line:
                raise _SmsRejected(f"{cmd} -> prompt failed: {line}")
        if not got_prompt:
            raise _SmsRejected(f"{cmd} -> no '>' prompt")

        self.ser.write(data.encode("utf-8"))
        if ctrl_z:
            self.ser.write(b"\x1a")

        lines: list[str] = []
        deadline = time.time() + send_timeout
        while time.time() < deadline:
            raw = self.ser.readline()
            if not raw:
                continue
            line = raw.decode(errors="replace").strip()
            if not line:
                continue
            if line == "OK":
                return lines
            if line == "ERROR" or line.startswith("+CMS ERROR") or line.startswith("+CME ERROR"):
                if any(s.startswith("+CMGS:") for s in lines):
                    raise ModemError("收到相互冲突的提交结果")
                raise _SmsRejected(line)
            lines.append(line)
        raise ModemError("SMS send timeout")

    def raw(self, cmd: str) -> tuple[list[str], bool]:
        try:
            return self._cmd(cmd, expect_ok=True), True
        except ModemError as e:
            return [str(e)], False

    def raw_verbose(self, cmd: str) -> tuple[list[str], bool]:
        """Execute AT command and include final result code (OK / ERROR / +CME ERROR)."""
        lines = self._cmd(cmd, expect_ok=False, keep_final=True)
        ok = bool(lines) and lines[-1] == "OK"
        return lines, ok

    # ------------------------------------------------------------------
    # Device identity & radio state
    # ------------------------------------------------------------------
    def get_model_info(self) -> dict:
        lines, ok = self.raw("ATI")
        info = {"manufacturer": "", "model": "", "revision": "", "raw": lines}
        if not ok:
            return info
        for line in lines:
            if line.startswith("Revision:"):
                info["revision"] = line.split(":", 1)[1].strip()
            elif not info["manufacturer"]:
                info["manufacturer"] = line
            elif not info["model"]:
                info["model"] = line
        return info

    def get_imei(self) -> str:
        for line in self._cmd("AT+CGSN"):
            if re.fullmatch(r"\d{15}", line):
                return line
        raise ModemError("AT+CGSN: no IMEI found")

    def get_imsi(self) -> str:
        for line in self._cmd("AT+CIMI"):
            if re.fullmatch(r"\d{15}", line):
                return line
        raise ModemError("AT+CIMI: no IMSI found")

    def get_iccid(self) -> str:
        try:
            lines = self._cmd("AT+QCCID")
        except ModemError:
            lines = self._cmd("AT+CCID")
        for line in lines:
            m = re.search(r"(\d{18,20})", line)
            if m:
                return m.group(1)
        raise ModemError("no ICCID found")

    def get_msisdn(self) -> str:
        """AT+CNUM - Read subscriber's own phone number (EF_MSISDN) if stored on SIM.
        Returns cleaned phone number string or '' if SIM does not store MSISDN."""
        lines, ok = self.raw("AT+CNUM")
        if not ok:
            return ""
        for line in lines:
            # Standard format: +CNUM: "<alpha>","<number>",<type>
            m = re.match(r'\+CNUM:\s*"[^"]*"\s*,\s*"([^"]+)"(?:\s*,\s*(\d+))?', line)
            if m:
                num = m.group(1).strip()
                num_type = int(m.group(2)) if m.group(2) else 129
                # Clean non-phone characters while keeping leading '+'
                cleaned = re.sub(r"[^0-9+]", "", num)
                if len(cleaned) >= 5:
                    if num_type == 145 and not cleaned.startswith("+"):
                        cleaned = "+" + cleaned
                    return cleaned
        return ""

    def get_sim_state(self) -> str:
        """AT+CPIN? -> READY / SIM PIN / SIM PUK / NOT INSERTED / ERROR."""
        lines, ok = self.raw("AT+CPIN?")
        if not ok:
            return lines[0] if lines else "ERROR"
        for line in lines:
            m = re.match(r"\+CPIN:\s*(.+)", line)
            if m:
                return m.group(1).strip()
        return "UNKNOWN"

    def get_signal(self) -> dict:
        for line in self._cmd("AT+CSQ"):
            m = re.match(r"\+CSQ:\s*(\d+),(\d+)", line)
            if m:
                rssi = int(m.group(1))
                return {"rssi": rssi, "ber": int(m.group(2)), "dbm": rssi_to_dbm(rssi)}
        raise ModemError("AT+CSQ: no signal data")

    def get_registration(self) -> dict:
        for line in self._cmd("AT+CREG?"):
            m = re.match(r"\+CREG:\s*(\d+),(\d+)", line)
            if m:
                return {"n": int(m.group(1)), "stat": int(m.group(2))}
        raise ModemError("AT+CREG?: no data")

    def get_ps_registration(self) -> dict:
        """Query EPS (LTE) and GPRS packet-switched registration."""
        out = {"cereg": None, "cgreg": None}
        for cmd, key in (("AT+CEREG?", "cereg"), ("AT+CGREG?", "cgreg")):
            lines, ok = self.raw(cmd)
            if ok:
                for line in lines:
                    m = re.match(r"\+C[EG]REG:\s*(\d+),(\d+)", line)
                    if m:
                        out[key] = int(m.group(2))
                        break
        return out

    def get_operator(self) -> dict:
        for line in self._cmd("AT+COPS?"):
            m = re.match(r'\+COPS:\s*(\d+),(\d+),"([^"]*)"(?:,(\d+))?', line)
            if m:
                return {
                    "mode": int(m.group(1)),
                    "format": int(m.group(2)),
                    "oper": m.group(3),
                    "act": int(m.group(4)) if m.group(4) else None,
                }
        return {}

    def get_network_info(self) -> dict:
        """Quectel AT+QNWINFO & AT+QCSQ for RAT, band, RSRP/SINR diagnostics."""
        info = {"rat": "", "oper_code": "", "band": "", "channel": "", "qcsq": ""}
        lines, ok = self.raw("AT+QNWINFO")
        if ok:
            for line in lines:
                m = re.match(r'\+QNWINFO:\s*"([^"]*)","([^"]*)","([^"]*)",(\d+)', line)
                if m:
                    info.update(
                        {"rat": m.group(1), "oper_code": m.group(2), "band": m.group(3), "channel": m.group(4)}
                    )
                    break
        lines2, ok2 = self.raw("AT+QCSQ")
        if ok2 and lines2:
            info["qcsq"] = lines2[0]
        return info

    def get_pdp_and_ims(self) -> dict:
        """Query PDP contexts (AT+CGDCONT?, AT+CGACT?) and Quectel IMS/VoLTE status."""
        out: dict = {"cgdcont": [], "cgact": [], "ims": "", "usbnet": ""}
        lines, ok = self.raw("AT+CGDCONT?")
        if ok:
            out["cgdcont"] = [l for l in lines if l.startswith("+CGDCONT:")]
        lines, ok = self.raw("AT+CGACT?")
        if ok:
            out["cgact"] = [l for l in lines if l.startswith("+CGACT:")]
        lines, ok = self.raw('AT+QCFG="ims"')
        if ok and lines:
            out["ims"] = lines[0]
        lines, ok = self.raw('AT+QCFG="usbnet"')
        if ok and lines:
            out["usbnet"] = lines[0]
        return out

    def get_band_and_mbn(self) -> dict:
        """Read-only query of Quectel LTE band bitmask (AT+QCFG="band") and active MBN (AT+QMBNCFG="list")."""
        out: dict = {"lte_bands": [], "lte_band_hex": "", "active_mbn": ""}
        lines, ok = self.raw('AT+QCFG="band"')
        if ok:
            for line in lines:
                # +QCFG: "band",<gsm_wcdma_hex>,<lte_hex>[,<td_hex>]
                m = re.search(r'"band"\s*,\s*0x[0-9a-fA-F]+\s*,\s*(?:0x)?([0-9a-fA-F]+)', line)
                if not m:
                    m = re.search(r'"band"\s*,\s*[0-9a-fA-F]+\s*,\s*(?:0x)?([0-9a-fA-F]+)', line)
                if m:
                    hex_str = m.group(1)
                    out["lte_band_hex"] = "0x" + hex_str.upper()
                    try:
                        mask = int(hex_str, 16)
                        out["lte_bands"] = [b for b in range(1, 72) if mask & (1 << (b - 1))]
                    except ValueError:
                        pass
                    break
        lines2, ok2 = self.raw('AT+QMBNCFG="list"')
        if ok2:
            for line in lines2:
                # +QMBNCFG: "List",<idx>,<selected>,<activated>,"<name>",...
                m = re.search(r'"List"\s*,\s*\d+\s*,\s*\d+\s*,\s*1\s*,\s*"([^"]+)"', line, re.I)
                if m:
                    out["active_mbn"] = m.group(1)
                    break
        return out

    def get_flight_mode(self) -> bool:
        for line in self._cmd("AT+CFUN?"):
            m = re.match(r"\+CFUN:\s*(\d+)", line)
            if m:
                return int(m.group(1)) == 0
        raise ModemError("AT+CFUN?: no data")

    def set_flight_mode(self, enable: bool) -> None:
        self._cmd(f"AT+CFUN={0 if enable else 1}")
        time.sleep(2.5 if enable else 4.0)

    def refresh_sim(self) -> None:
        """Soft radio cycle (AT+CFUN=0 -> AT+CFUN=1) to reload SIM/eSIM profile.
        ALWAYS runs AT+CFUN=1 in finally so a timeout on CFUN=0 can never strand the modem offline."""
        try:
            self._cmd("AT+CFUN=0", timeout=15.0)
        except ModemError:
            pass
        time.sleep(1.5)
        try:
            self._cmd("AT+CFUN=1", timeout=15.0)
        finally:
            time.sleep(2.5)

    def set_cnmi(self, mode: int = 2, mt: int = 1, bm: int = 0, ds: int = 0, bfr: int = 0) -> None:
        self._cmd(f"AT+CNMI={mode},{mt},{bm},{ds},{bfr}")

    # ------------------------------------------------------------------
    # SMS (PDU mode for both receive & send - full long SMS support)
    # ------------------------------------------------------------------
    def sms_list_pdu(self, stat: int = 4) -> list[dict]:
        """AT+CMGF=0 + AT+CMGL=<stat> (lowercase for EC20 compatibility)."""
        self._cmd("at+cmgf=0")
        lines = self._cmd(f"at+cmgl={stat}")
        msgs: list[dict] = []
        i = 0
        while i < len(lines):
            line = lines[i].strip()
            m = re.fullmatch(r"\+CMGL:\s*(\d+)\s*,\s*(\d+)\s*,[^,]*,\s*(\d+)", line)
            if not m:
                i += 1
                continue
            idx, stat_v = int(m.group(1)), m.group(2)
            i += 1
            pdu_hex = ""
            while i < len(lines) and re.fullmatch(r"[0-9A-Fa-f]+", lines[i].strip()):
                pdu_hex += lines[i].strip()
                i += 1
            # CMGL length is the TPDU size and excludes the SMSC length octet and address.
            if len(pdu_hex) < 2 or len(pdu_hex) != 2 * (1 + int(pdu_hex[:2], 16) + int(m[3])):
                continue
            msgs.append(
                {
                    "index": idx,
                    "stat": stat_v,
                    "pdu": pdu_hex,
                    "decoded": decode_pdu(pdu_hex),
                }
            )
        return msgs

    def sms_delete(self, index: int) -> None:
        self._cmd(f"at+cmgd={index}")

    def sms_send(self, number: str, text: str, *, before_segment=None) -> dict:
        """Require both a valid +CMGS reference and final OK for each submitted PDU."""
        pdus = encode_submit_pdus(number, text)
        if len(pdus) > 7:
            raise ModemError(f"短信过长（需拆分 {len(pdus)} 段，最多支持 7 段）")
        self._cmd("at+cmgf=0")
        refs: list[int] = []
        for idx_seg, (pdu_hex, tpdu_len) in enumerate(pdus):
            if before_segment:
                try:
                    before_segment(len(pdus), refs.copy())
                except Exception as exc:
                    raise SmsSubmissionError("无法记录提交进度，已停止发送", len(pdus), refs,
                                             uncertain=False) from exc
            if idx_seg > 0:
                time.sleep(0.35)
            try:
                lines = self._cmd_prompt(f"at+cmgs={tpdu_len}", pdu_hex)
            except _SmsRejected as exc:
                raise SmsSubmissionError(str(exc), len(pdus), refs, uncertain=False) from exc
            except Exception as exc:
                raise SmsSubmissionError("串口异常或等待确认超时", len(pdus), refs, uncertain=True) from exc
            # TP-MR is an octet. Zero is valid, and an optional acknowledgement PDU can follow.
            responses = [line for line in lines if line.startswith("+CMGS:")]
            ack = re.fullmatch(r"\+CMGS:\s*([0-9]{1,3})(?:\s*,\s*(?:[0-9A-Fa-f]{2})+)?",
                               responses[0]) if len(responses) == 1 else None
            if not ack or int(ack[1]) > 255:
                raise SmsSubmissionError("未收到有效的 +CMGS 确认", len(pdus), refs, uncertain=True)
            refs.append(int(ack[1]))
        return {"mr": refs[-1], "segments": len(pdus), "refs": refs}

    # ------------------------------------------------------------------
    # USSD
    # ------------------------------------------------------------------
    def ussd_send(self, code: str, timeout: float = 20.0) -> str:
        code_hex = code.encode("utf-16-be").hex().upper()
        old_timeout = self.timeout
        self.timeout = timeout
        try:
            lines = self._cmd(f'AT+CUSD=1,"{code_hex}",15')
        finally:
            self.timeout = old_timeout
        for line in lines:
            m = re.match(r'\+CUSD:\s*\d+,"([0-9A-Fa-f]+)",\d+', line)
            if m:
                try:
                    return bytes.fromhex(m.group(1)).decode("utf-16-be")
                except Exception:
                    return m.group(1)
            m2 = re.match(r'\+CUSD:\s*\d+,"([^"]*)"', line)
            if m2:
                return m2.group(1)
        return ""

    def ussd_cancel(self) -> None:
        self._cmd("AT+CUSD=2")

    # ------------------------------------------------------------------
    # Logical Channel APDU (3GPP TS 27.007 §8.45-8.47, for eSIM / eUICC)
    # ------------------------------------------------------------------
    @staticmethod
    def parse_ccho_channel(lines: list[str]) -> int | None:
        return parse_ccho_channel(lines)

    def open_logical_channel(self, aid_hex: str) -> int:
        """AT+CCHO="<aid>" -> returns logical channel int (>=1)."""
        if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){5,16}", aid_hex):
            raise ModemError("AT+CCHO invalid AID")
        lines = self._cmd(f'AT+CCHO="{aid_hex.upper()}"', wait_time=0.1)
        ch = self.parse_ccho_channel(lines)
        if ch is not None:
            return ch
        raise ModemError(f"AT+CCHO parse failed: {lines}")

    def transmit_apdu(self, channel: int, apdu_hex: str, timeout: float = 20.0) -> str:
        """AT+CGLA=<channel>,<hex_len>,"<apdu_hex>" -> returns validated response APDU hex."""
        if not 1 <= channel <= 19:
            raise ModemError("AT+CGLA invalid channel")
        hex_str = apdu_hex.strip().upper()
        if not hex_str or len(hex_str) % 2 != 0 or not re.fullmatch(r"[0-9A-F]+", hex_str):
            raise ModemError(f"AT+CGLA invalid TX hex length ({len(hex_str)})")
        old_to = self.timeout
        old_ser_to = self.ser.timeout if self.ser is not None else None
        self.timeout = timeout
        if self.ser is not None:
            self.ser.timeout = timeout
        try:
            lines = self._cmd(f'AT+CGLA={channel},{len(hex_str)},"{hex_str}"', wait_time=0.0, timeout=timeout)
        finally:
            self.timeout = old_to
            if self.ser is not None and old_ser_to is not None:
                self.ser.timeout = old_ser_to
        for line in lines:
            m = re.fullmatch(r'\+CGLA:\s*(\d+)\s*,\s*("?)((?:[0-9A-Fa-f])+?)\2', line.strip())
            if m:
                declared_len = int(m.group(1))
                rx_hex = m.group(3).upper()
                if len(rx_hex) < 4 or len(rx_hex) % 2 != 0:
                    raise ModemError(f"AT+CGLA malformed response hex length ({len(rx_hex)})")
                if declared_len != len(rx_hex):
                    raise ModemError(
                        f"AT+CGLA length mismatch: declared {declared_len}, actual {len(rx_hex)}"
                    )
                return rx_hex
        raise ModemError("AT+CGLA parse failed (redacted)")

    def close_logical_channel(self, channel: int) -> bool:
        """AT+CCHC=<channel> -> returns True if modem acknowledged OK."""
        if not 1 <= channel <= 19:
            return False
        _, ok = self.raw(f"AT+CCHC={channel}")
        return ok
