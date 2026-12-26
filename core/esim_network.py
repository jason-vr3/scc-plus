"""Per-connection DNS recovery for native eSIM HTTPS, also used for preflight.

Only DNS lookup failure can select a public resolver. No proxy, redirect, cache,
system configuration change or retry of application data is involved.
"""
from __future__ import annotations

import base64
import http.client
import ipaddress
import queue
import re
import socket
import ssl
import struct
import threading
from time import monotonic


_SYSTEM_WAIT = 2.5
_SYSTEM_ONLY_WAIT = 8.5
_DOH_WAIT = 2.0
_CONNECT_LIMIT = 15.0
_DNS_WORKERS = threading.BoundedSemaphore(32)
# Only the recursive resolvers have bootstrap IPs. The provider IP is never pinned.
_RESOLVERS = (
    ("alidns", "dns.alidns.com", "223.5.5.5"),
    ("cloudflare", "cloudflare-dns.com", "1.1.1.1"),
    ("google", "dns.google", "8.8.8.8"),
)
_FAKE = ipaddress.ip_network("198.18.0.0/15")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_LOCAL = frozenset(("arpa", "local", "lan", "localhost", "localdomain", "internal",
                    "intranet", "home", "corp", "test", "example", "invalid", "onion",
                    "private", "alt", "i2p", "onprem", "localnet", "privatecloud"))


class NetworkError(OSError):
    """Safe stage and static reason only. Do not include raw exceptions or URLs."""
    def __init__(self, stage: str, reason: str):
        super().__init__(f"{stage}: {reason}")
        self.stage = stage
        self.reason = reason


def _public_name(name):
    labels = name.split(".")
    return (len(name) <= 253 and len(labels) >= 2 and labels[-1] not in _LOCAL
            and re.fullmatch(r"(?:[a-z]{2,63}|xn--[a-z0-9-]+)", labels[-1])
            and all(_LABEL.fullmatch(x) for x in labels))


def _public_ip(ip):
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return False
    if ip.version == 6:
        # IPv4 encapsulation and transition prefixes can address non-public hosts.
        return (ip in ipaddress.ip_network("2000::/3") and not ip.sixtofour
                and not ip.teredo and not ip.scope_id)
    return ip not in ipaddress.ip_network("192.0.0.0/24") and ip not in ipaddress.ip_network("192.88.99.0/24")


def _query(host):
    # RFC 8484. ID zero, recursion desired, exactly one IN A question.
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in host.split("."))
    return struct.pack("!6H", 0, 0x0100, 1, 0, 0, 0) + qname + b"\0\0\1\0\1"


def _name(packet, pos):
    """Decode a DNS name, bounding compression pointers, label and name sizes."""
    labels = []
    end = None
    for _ in range(160):
        length = packet[pos]
        pos += 1
        if not length:
            name = ".".join(labels).lower()
            if len(name) > 253:
                raise ValueError
            return name, end or pos
        if length >= 192:
            target = (length & 63) << 8 | packet[pos]
            if not 12 <= target < pos - 1:
                raise ValueError
            end = end or pos + 1
            pos = target
            continue
        if length > 63 or pos + length > len(packet) or b"." in packet[pos:pos + length]:
            raise ValueError
        labels.append(packet[pos:pos + length].decode("ascii"))
        pos += length
    raise ValueError


def _answers(packet, host):
    """Accept only a complete successful reply matching the question and CNAME chain."""
    ident, flags, qd, an, ns, ar = struct.unpack_from("!6H", packet)
    # QR=1, standard opcode, no truncation, reserved Z bit or response error.
    if ident or flags & 0xFA4F != 0x8000 or qd != 1 or not an or an + ns + ar > 128:
        raise ValueError
    question, pos = _name(packet, 12)
    if question != host or packet[pos:pos + 4] != b"\0\1\0\1":
        raise ValueError
    pos += 4
    aliases, records = {}, {}
    for i in range(an + ns + ar):
        owner, pos = _name(packet, pos)
        kind, cls, _, size = struct.unpack_from("!HHIH", packet, pos)
        start = pos + 10
        pos = start + size
        if pos > len(packet):
            raise ValueError
        if i >= an or cls != 1:
            continue
        if kind == 5:
            alias, end = _name(packet, start)
            if end != pos or not _public_name(alias) or owner in aliases:
                raise ValueError
            aliases[owner] = alias
        elif kind == 1:
            ip = ipaddress.IPv4Address(packet[start:pos])
            if not _public_ip(ip):
                raise ValueError
            records.setdefault(owner, []).append(ip)
    if pos != len(packet) or aliases.keys() & records.keys():
        raise ValueError
    for _ in range(16):
        if host in records:
            return list(dict.fromkeys(records[host]))
        if host not in aliases:
            break
        host = aliases[host]
    raise ValueError


def _doh(host, resolver, bootstrap):
    # The resolver uses system WebPKI only, independent of the GSMA trust store.
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(resolver, timeout=_DOH_WAIT, context=ctx)
    conn.auto_open = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(_DOH_WAIT)
            raw.connect((bootstrap, 443))
            conn.sock = ctx.wrap_socket(raw, server_hostname=resolver)
        param = base64.urlsafe_b64encode(_query(host)).rstrip(b"=").decode("ascii")
        conn.request("GET", "/dns-query?dns=" + param, headers={
            "Accept": "application/dns-message", "Connection": "close"})
        with conn.getresponse() as response:
            if (response.status != 200 or response.headers.get_content_type() != "application/dns-message"
                    or response.getheader("Content-Encoding", "identity").lower() != "identity"):
                raise ValueError
            data = response.read(8193)
            if len(data) > 8192 or response.length:
                raise ValueError
            return _answers(data, host)
    finally:
        conn.close()


def _bounded(wait, function, *args):
    # getaddrinfo has no portable timeout. Do not wait for abandoned lookups on
    # worker shutdown, or let persistent resolver outages create unlimited threads.
    if wait <= 0:
        raise TimeoutError
    if not _DNS_WORKERS.acquire(blocking=False):
        raise NetworkError("DNS", "busy")
    result = queue.Queue(maxsize=1)

    def lookup():
        try:
            result.put(function(*args))
        except Exception as exc:
            result.put(exc)
        finally:
            _DNS_WORKERS.release()

    try:
        threading.Thread(target=lookup, daemon=True, name="esim-dns").start()
    except RuntimeError:
        _DNS_WORKERS.release()
        raise NetworkError("DNS", "busy") from None
    try:
        value = result.get(timeout=wait)
    except queue.Empty:
        raise TimeoutError from None
    if isinstance(value, Exception):
        raise value
    return value


def _resolve(host, port, fallback, deadline):
    try:
        literal = ipaddress.IPv4Address(host)
    except ValueError:
        if not _public_name(host):
            raise NetworkError("DNS", "invalid_host") from None
    else:
        if not _public_ip(literal):
            raise NetworkError("DNS", "non_public")
        return "literal", [literal]
    try:
        wait = _SYSTEM_WAIT if fallback is True else _SYSTEM_ONLY_WAIT
        rows = _bounded(min(wait, deadline - monotonic()), socket.getaddrinfo,
                        host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except TimeoutError:
        reason = "timeout"
    except socket.gaierror as exc:
        reason = "temporary" if exc.errno == socket.EAI_AGAIN else "unresolved"
    except NetworkError:
        raise
    except OSError:
        reason = "unresolved"
    else:
        if rows:
            try:
                ips = list(dict.fromkeys(ipaddress.ip_address(row[4][0]) for row in rows))
            except ValueError:
                raise NetworkError("DNS", "invalid_answer") from None
            # Respect local DNS policy. Do not use public DNS to escape a sinkhole.
            if any(ip not in _FAKE and not _public_ip(ip) for ip in ips):
                raise NetworkError("DNS", "non_public")
            return "system", ips
        reason = "no_answer"
    if fallback is True:
        for name, resolver, bootstrap in _RESOLVERS:
            try:
                ips = _bounded(min(_DOH_WAIT, deadline - monotonic()), _doh,
                               host, resolver, bootstrap)
                return "doh:" + name, ips
            except NetworkError:
                raise
            except (OSError, http.client.HTTPException, IndexError, ValueError, struct.error):
                continue
        reason += "+doh_failed"
    raise NetworkError("DNS", reason)


class _Connection(http.client.HTTPSConnection):
    """Connect to the selected address without ever changing HTTP Host or SNI."""

    def connect(self):
        start = monotonic()
        deadline = start + min(self.timeout, _CONNECT_LIMIT)
        source, ips = _resolve(self.host.lower(), self.port, self.fallback, deadline)
        resolved = monotonic()
        reason = "connect"
        for i, ip in enumerate(ips[:4]):
            family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise NetworkError("TCP", "timeout")
            try:
                with socket.socket(family, socket.SOCK_STREAM) as raw:
                    raw.settimeout(min(remaining, 3.0) if i + 1 < min(4, len(ips)) else remaining)
                    raw.connect((str(ip), self.port))
                    connected = monotonic()
                    try:
                        if connected >= deadline:
                            raise TimeoutError
                        raw.settimeout(deadline - connected)
                        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
                        self.sock.settimeout(self.timeout)
                    except ssl.SSLCertVerificationError:
                        raise NetworkError("TLS", "certificate") from None
                    except TimeoutError:
                        raise NetworkError("TLS", "timeout") from None
                    except (OSError, ValueError):
                        raise NetworkError("TLS", "handshake") from None
            except NetworkError:
                self.close()
                raise
            except OSError as exc:
                reason = "timeout" if isinstance(exc, TimeoutError) else "connect"
                continue
            self.metrics = dict(source="fake-ip" if ip in _FAKE else source,
                                family=f"IPv{ip.version}", tls=self.sock.version(),
                                dns_ms=round(1000 * (resolved - start)),
                                tcp_ms=round(1000 * (connected - resolved)),
                                tls_ms=round(1000 * (monotonic() - connected)))
            return
        raise NetworkError("TCP", reason)


def https_connection(host: str, port: int | None, *, context: ssl.SSLContext,
                     timeout: float = 35, fallback: bool = True):
    """Construct a direct HTTPS connection. No request is made until request()."""
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise NetworkError("TLS", "verification_required")
    if (not isinstance(host, str) or not host or not host.isascii() or ":" in host
            or (port is not None and (type(port) is not int or not 1 <= port <= 65535))):
        raise NetworkError("DNS", "invalid_host")
    try:
        conn = _Connection(host, port, context=context, timeout=timeout)
    except (http.client.InvalidURL, ValueError):
        raise NetworkError("DNS", "invalid_host") from None
    conn.fallback = fallback
    conn.metrics = {}
    return conn


def preflight(host: str, cafile: str, *, fallback: bool = True) -> dict:
    """Probe host[:port] with the same DNS, TCP and verified TLS as a real POST.

    Sends no HTTP to the operator. On DNS failure public resolvers may see the
    hostname only, never a port, path, eSIM identifier or activation credential.
    """
    if not isinstance(host, str):
        raise NetworkError("DNS", "invalid_host")
    name, sep, number = host.partition(":")
    if sep and not re.fullmatch(r"[0-9]{1,5}", number):
        raise NetworkError("DNS", "invalid_host")
    try:
        ctx = ssl.create_default_context(cafile=cafile or None)
    except (OSError, ValueError):
        raise NetworkError("TLS", "trust_store") from None
    conn = https_connection(name, int(number or "443"), context=ctx, fallback=fallback)
    try:
        conn.connect()
        return conn.metrics
    finally:
        conn.close()
