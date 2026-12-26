"""SCC-plus SMS PDU codec (3GPP TS 23.040 & TS 23.038).

Improvements over legacy SCC-lite:
  - SMS-DELIVER decoding:
      * Supports Alphanumeric Sender ID (TON=0x50, e.g. 'Google', 'Apple', 'PayPal').
      * Preserves CR/LF newlines in GSM 7-bit messages instead of replacing with '?'.
      * Supports 8-bit and 16-bit concatenated SMS UDH.
  - SMS-SUBMIT encoding:
      * Full standard PDU encoder for single-part AND multi-part (long) SMS in GSM7 & UCS2.
      * Works reliably across EC20/EC25/SIM7600 without relying on buggy AT+QCMGS.
"""

from __future__ import annotations

import random

# GSM 7-bit default alphabet (3GPP TS 23.038 §6.2.1)
GSM7_BASIC = (
    "@£$¥èéùìòÇ\nØø\rÅå"
    "Δ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ"
    " !\"#¤%&'()*+,-./"
    "0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNO"
    "PQRSTUVWXYZÄÖÑÜ§"
    "¿abcdefghijklmno"
    "pqrstuvwxyzäöñüà"
)

GSM7_EXT_DECODE = {
    0x0A: "\f",
    0x14: "^",
    0x28: "{",
    0x29: "}",
    0x2F: "\\",
    0x3C: "[",
    0x3D: "~",
    0x3E: "]",
    0x40: "|",
    0x65: "€",
}

_GSM7_ENCODE_BASIC = {ch: idx for idx, ch in enumerate(GSM7_BASIC) if ch != "\x1b"}
_GSM7_ENCODE_EXT = {ch: code for code, ch in GSM7_EXT_DECODE.items()}


def _bcd_swap(s: str) -> str:
    out = []
    for i in range(0, len(s), 2):
        pair = s[i : i + 2]
        out.append(pair[1] + pair[0] if len(pair) == 2 else pair)
    return "".join(out).rstrip("Ff")


def _bcd_encode(digits: str) -> str:
    if len(digits) % 2 == 1:
        digits += "F"
    out = []
    for i in range(0, len(digits), 2):
        out.append(digits[i + 1] + digits[i])
    return "".join(out)


def _gsm7_unpack(data: bytes, septet_count: int, fill_bits: int = 0) -> list[int]:
    """Unpack 7-bit septets from packed bytes, respecting leading fill_bits (for UDH alignment)."""
    septets: list[int] = []
    for i in range(septet_count):
        bit_pos = fill_bits + i * 7
        byte_pos = bit_pos // 8
        bit_offset = bit_pos % 8
        if byte_pos >= len(data):
            break
        val = data[byte_pos] >> bit_offset
        if bit_offset > 1 and byte_pos + 1 < len(data):
            val |= data[byte_pos + 1] << (8 - bit_offset)
        septets.append(val & 0x7F)
    return septets


def _gsm7_pack(septets: list[int], fill_bits: int = 0) -> bytes:
    """Pack 7-bit septets into octets with optional leading fill_bits."""
    if not septets:
        return b""
    total_bits = fill_bits + len(septets) * 7
    out = bytearray((total_bits + 7) // 8)
    for i, val in enumerate(septets):
        bit_pos = fill_bits + i * 7
        byte_pos = bit_pos // 8
        bit_offset = bit_pos % 8
        out[byte_pos] |= (val & 0x7F) << bit_offset & 0xFF
        if bit_offset > 1 and byte_pos + 1 < len(out):
            out[byte_pos + 1] |= (val & 0x7F) >> (8 - bit_offset)
    return bytes(out)


def _gsm7_septets_to_text(septets: list[int]) -> str:
    out: list[str] = []
    i = 0
    while i < len(septets):
        c = septets[i]
        if c == 0x1B and i + 1 < len(septets):
            out.append(GSM7_EXT_DECODE.get(septets[i + 1], " "))
            i += 2
        else:
            out.append(GSM7_BASIC[c] if 0 <= c < len(GSM7_BASIC) else "?")
            i += 1
    return "".join(out)


def _text_to_gsm7_septets(text: str) -> list[int] | None:
    """Convert text to GSM7 septets, or return None if any char requires UCS2."""
    septets: list[int] = []
    for ch in text:
        if ch in _GSM7_ENCODE_BASIC:
            septets.append(_GSM7_ENCODE_BASIC[ch])
        elif ch in _GSM7_ENCODE_EXT:
            septets.append(0x1B)
            septets.append(_GSM7_ENCODE_EXT[ch])
        else:
            return None
    return septets


def _decode_address(addr_bytes: bytes, addr_len: int, toa: int) -> str:
    ton = toa & 0x70
    if ton == 0x50:
        # Alphanumeric Sender ID: addr_len is semi-octets, septet count = (addr_len * 4) // 7
        septet_count = (addr_len * 4) // 7
        septets = _gsm7_unpack(addr_bytes, septet_count)
        return _gsm7_septets_to_text(septets).rstrip("\x00")
    number = _bcd_swap(addr_bytes.hex())
    if ton == 0x10 and number:
        number = "+" + number
    return number


def _decode_scts(scts: bytes) -> str:
    if len(scts) < 7:
        return ""
    h = scts.hex()
    p = [_bcd_swap(h[i : i + 2]) for i in range(0, 12, 2)]
    return f"20{p[0]}-{p[1]}-{p[2]} {p[3]}:{p[4]}:{p[5]}"


def _parse_udh(udh_bytes: bytes) -> tuple[int | None, int | None, int | None]:
    i = 0
    result = (None, None, None)
    while i + 1 < len(udh_bytes):
        iei = udh_bytes[i]
        ie_len = udh_bytes[i + 1]
        ie_data = udh_bytes[i + 2 : i + 2 + ie_len]
        if len(ie_data) < ie_len:
            raise ValueError("Truncated UDH")
        if iei in (0, 8):
            if result[0] is not None or ie_len != (3 if iei == 0 else 4):
                raise ValueError("Invalid concatenation IE")
            total, seq = ie_data[-2:]
            if not 1 <= seq <= total:
                raise ValueError("Invalid multipart sequence")
            result = (int.from_bytes(ie_data[:-2], "big"), total, seq)
        i += 2 + ie_len
    if i != len(udh_bytes):
        raise ValueError("Truncated UDH IE")
    return result


def decode_pdu(pdu_hex: str) -> dict | None:
    """Decode SMS-DELIVER PDU hex string. Never raises; returns None on malformed input."""
    try:
        pdu = bytes.fromhex(pdu_hex.strip())
        return _decode_deliver_pdu(pdu)
    except Exception:
        return None


def _decode_deliver_pdu(pdu: bytes) -> dict | None:
    if len(pdu) < 10:
        return None
    pos = 0
    smsc_len = pdu[pos]
    pos += 1 + smsc_len
    if pos >= len(pdu):
        return None

    first = pdu[pos]
    if (first & 0x03) != 0x00:
        return None  # Only SMS-DELIVER
    udhi = bool(first & 0x40)
    pos += 1

    if pos + 2 > len(pdu):
        return None
    addr_len = pdu[pos]
    toa = pdu[pos + 1]
    pos += 2
    addr_byte_len = (addr_len + 1) // 2
    if pos + addr_byte_len + 9 > len(pdu):
        return None
    sender = _decode_address(pdu[pos : pos + addr_byte_len], addr_len, toa)
    pos += addr_byte_len

    # PID + DCS
    pos += 1
    dcs = pdu[pos]
    pos += 1

    # SCTS (7 bytes)
    timestamp = _decode_scts(pdu[pos : pos + 7])
    pos += 7

    # UDL + UD
    if pos >= len(pdu):
        return None
    udl = pdu[pos]
    user_data = pdu[pos + 1 :]

    if dcs < 0x80 and not dcs & 0x20:
        dcs_coding = dcs & 0x0C
        if dcs_coding == 0x0C:
            return None
    elif 0xC0 <= dcs < 0xF0:
        dcs_coding = 8 if dcs >= 0xE0 else 0
    elif dcs >= 0xF0:
        dcs_coding = dcs & 4
    else:
        return None  # Unsupported compression or reserved DCS, retain on SIM.
    is_ucs2 = dcs_coding == 0x08
    is_8bit = dcs_coding == 0x04
    expected = udl if is_ucs2 or is_8bit else (udl * 7 + 7) // 8
    if len(user_data) != expected or expected > 140:
        return None
    header = user_data[0] + 1 if udhi and user_data else 0
    if udhi and (header < 2 or header > expected or (not dcs_coding and header * 8 > udl * 7)):
        return None
    if is_ucs2 and (expected - header) % 2:
        return None

    ref = total = seq = None
    body = ""

    if udhi and len(user_data) > 0:
        udh_len = user_data[0]
        udh_total_bytes = 1 + udh_len
        udh = user_data[1:udh_total_bytes]
        ref, total, seq = _parse_udh(udh)
        content = user_data[udh_total_bytes:]
        if is_ucs2:
            body = content[: max(0, udl - udh_total_bytes)].decode("utf-16-be", errors="replace")
        elif is_8bit:
            body = content[: max(0, udl - udh_total_bytes)].decode("latin-1", errors="replace")
        else:
            udh_bits = udh_total_bytes * 8
            udh_septets = (udh_bits + 6) // 7
            fill_bits = (udh_septets * 7) - udh_bits
            body_septets = max(0, udl - udh_septets)
            septets = _gsm7_unpack(content, body_septets, fill_bits=fill_bits)
            body = _gsm7_septets_to_text(septets)
    else:
        if is_ucs2:
            body = user_data[:udl].decode("utf-16-be", errors="replace")
        elif is_8bit:
            body = user_data[:udl].decode("latin-1", errors="replace")
        else:
            septets = _gsm7_unpack(user_data, udl)
            body = _gsm7_septets_to_text(septets)

    return {
        "sender": sender,
        "time": timestamp,
        "body": body,
        "ref": ref,
        "total": total,
        "seq": seq,
        "encoding": "ucs2" if is_ucs2 else ("8bit" if is_8bit else "gsm7"),
        "is_concat": ref is not None and total is not None and seq is not None,
    }


def encode_submit_pdus(number: str, text: str) -> list[tuple[str, int]]:
    """Encode SMS-SUBMIT PDU(s) for single or concatenated (long) SMS.

    Returns list of (pdu_hex, tpdu_byte_length) tuples ready for:
      AT+CMGF=0
      AT+CMGS=<tpdu_byte_length>
      > <pdu_hex><Ctrl+Z>
    """
    clean_num = number.strip().replace(" ", "").replace("-", "")
    if clean_num.startswith("+"):
        toa = "91"  # International
        digits = clean_num[1:]
    else:
        toa = "81"  # National / unknown
        digits = clean_num

    da_len = f"{len(digits):02X}"
    da_bcd = _bcd_encode(digits)

    gsm7 = _text_to_gsm7_septets(text)
    if gsm7 is not None:
        # GSM 7-bit encoding
        if len(gsm7) <= 160:
            ud = _gsm7_pack(gsm7)
            tpdu = f"1100{da_len}{toa}{da_bcd}0000AA{len(gsm7):02X}{ud.hex().upper()}"
            return [("00" + tpdu, len(tpdu) // 2)]

        # Split into 153-septet segments (don't split an ESC 0x1B pair across boundary)
        parts: list[list[int]] = []
        cur: list[int] = []
        i = 0
        while i < len(gsm7):
            step = 2 if (gsm7[i] == 0x1B and i + 1 < len(gsm7)) else 1
            if len(cur) + step > 153:
                parts.append(cur)
                cur = []
            cur.extend(gsm7[i : i + step])
            i += step
        if cur:
            parts.append(cur)

        ref = random.randint(0, 255)
        total = len(parts)
        out: list[tuple[str, int]] = []
        for seq, seg in enumerate(parts, start=1):
            udh = bytes([0x05, 0x00, 0x03, ref, total, seq])  # 6 bytes = 48 bits -> 7 septets, 1 fill bit
            packed = _gsm7_pack(seg, fill_bits=1)
            udl = 7 + len(seg)
            ud_hex = (udh + packed).hex().upper()
            tpdu = f"5100{da_len}{toa}{da_bcd}0000AA{udl:02X}{ud_hex}"
            out.append(("00" + tpdu, len(tpdu) // 2))
        return out

    # UCS2 (UTF-16BE) encoding
    raw_bytes = text.encode("utf-16-be")
    if len(raw_bytes) <= 140:
        tpdu = f"1100{da_len}{toa}{da_bcd}0008AA{len(raw_bytes):02X}{raw_bytes.hex().upper()}"
        return [("00" + tpdu, len(tpdu) // 2)]

    # Split into <=134-byte (67 UTF-16 code unit) segments without ever splitting a 4-byte emoji surrogate pair
    seg_bytes = 134
    chunks: list[bytes] = []
    cur_buf = bytearray()
    for ch in text:
        cb = ch.encode("utf-16-be")
        if len(cur_buf) + len(cb) > seg_bytes and cur_buf:
            chunks.append(bytes(cur_buf))
            cur_buf = bytearray()
        cur_buf.extend(cb)
    if cur_buf:
        chunks.append(bytes(cur_buf))
    ref = random.randint(0, 255)
    total = len(chunks)
    out = []
    for seq, chunk in enumerate(chunks, start=1):
        udh = bytes([0x05, 0x00, 0x03, ref, total, seq])
        ud = udh + chunk
        tpdu = f"5100{da_len}{toa}{da_bcd}0008AA{len(ud):02X}{ud.hex().upper()}"
        out.append(("00" + tpdu, len(tpdu) // 2))
    return out
