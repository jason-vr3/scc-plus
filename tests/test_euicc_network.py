"""Offline eSIM transport fixtures. No resolver, modem or real provider is used."""
import base64
import io
import socket
import ssl
import struct
import threading
import unittest
from unittest.mock import Mock, call, patch

from core import esim_network as net


HOST = "rsp.example.net"
PUBLIC = "93.184.216.34"
QUESTION = b"\x03rsp\x07example\x03net\0\0\1\0\1"
OWNER = b"\xc0\x0c"


def rr(data, kind=1, owner=OWNER):
    return owner + struct.pack("!HHIH", kind, 1, 30, len(data)) + data


def answer(*records, flags=0x8180, question=QUESTION):
    return struct.pack("!6H", 0, flags, 1, len(records), 0, 0) + question + b"".join(records)


def a(ip=PUBLIC, owner=OWNER):
    return rr(socket.inet_aton(ip), owner=owner)


def row(ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return family, socket.SOCK_STREAM, 6, "", (ip, 443)


class WireTests(unittest.TestCase):
    def test_rfc8484_query_and_compressed_cname(self):
        self.assertEqual(net._query(HOST), b"\0\0\1\0\0\1" + bytes(6) + QUESTION)
        # Alias is edge.example.net. The suffix is a pointer to the question,
        # the A owner a pointer to that compressed alias.
        alias = b"\x04edge\xc0\x10"
        owner = struct.pack("!H", 0xC000 + 12 + len(QUESTION) + 12)
        packet = answer(rr(alias, 5), a(owner=owner), a("1.2.3.4", owner=owner),
                        a("8.8.8.8", owner=b"\x05other\xc0\x10"))
        self.assertEqual([str(ip) for ip in net._answers(packet, HOST)], [PUBLIC, "1.2.3.4"])

    def test_invalid_or_unrelated_answers_are_rejected(self):
        for packet in (
            answer(), answer(a(), flags=0x8380), answer(a(), flags=0x8183),
            answer(a(), flags=0x0100), answer(a(), question=QUESTION.replace(b"rsp", b"abc")),
            answer(a(), question=QUESTION[:-3] + b"\x1c\0\1"),
            answer(a(owner=b"\x03bad\xc0\x10")), answer(rr(OWNER, 5), a()),
            answer(rr(OWNER, 5)), answer(a(owner=b"\xc0\xff")),
            answer(rr(b"\x04edge\xc0\x10", 5), a()), answer(a()) + b"unparsed",
            answer(rr(b"\1\2\3")), answer(a("10.0.0.1")), answer(a("127.0.0.1")),
            answer(a("169.254.169.254")), answer(a("198.18.0.1")), answer(a("239.0.0.2")),
            answer(a("192.0.0.12")), answer(a("192.168.1.1")), answer(a("0.0.0.0")),
        ):
            with self.subTest(packet=packet), self.assertRaises((ValueError, IndexError, struct.error)):
                net._answers(packet, HOST)

    def test_all_truncations_rejected(self):
        data = answer(a())
        for i in range(len(data)):
            with self.assertRaises((ValueError, IndexError, struct.error)):
                net._answers(data[:i], HOST)


class NetworkTests(unittest.TestCase):
    def setUp(self):
        def mock(target):
            obj = patch(target)
            self.addCleanup(obj.stop)
            return obj.start()

        self.lookup = mock("socket.getaddrinfo")
        self.lookup.return_value = [row(PUBLIC)]
        self.sockets = mock("socket.socket")
        self.raw = self.sockets.return_value.__enter__.return_value
        self.context = mock("ssl.create_default_context")
        self.ctx = self.context.return_value
        self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.ctx.check_hostname = True
        self.tls = self.ctx.wrap_socket.return_value
        self.tls.version.return_value = "TLSv1.3"

    def test_preflight_sends_no_http_and_keeps_real_hostname(self):
        result = net.preflight(HOST + ":8443", "bundle.pem")
        self.context.assert_called_once_with(cafile="bundle.pem")
        self.lookup.assert_called_once_with(HOST, 8443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        self.raw.connect.assert_called_once_with((PUBLIC, 8443))
        self.ctx.wrap_socket.assert_called_once_with(self.raw, server_hostname=HOST)
        self.tls.sendall.assert_not_called()
        self.tls.close.assert_called_once()
        self.assertEqual(result["source"], "system")
        self.assertEqual(result["tls"], "TLSv1.3")
        self.assertEqual(result["family"], "IPv4")
        for key in ("dns_ms", "tcp_ms", "tls_ms"):
            self.assertGreaterEqual(result[key], 0)

    def test_fake_ip_is_usable_without_public_resolution(self):
        self.lookup.return_value = [row("198.18.4.238")]
        with patch.object(net, "_doh") as doh:
            result = net.preflight(HOST, "")
        self.context.assert_called_once_with(cafile=None)
        self.assertEqual(result["source"], "fake-ip")
        self.raw.connect.assert_called_once_with(("198.18.4.238", 443))
        self.ctx.wrap_socket.assert_called_once_with(self.raw, server_hostname=HOST)
        doh.assert_not_called()

    def test_ipv6_and_ipv4_before_http(self):
        self.lookup.return_value = [row("2606:4700:4700::1111"), row(PUBLIC)]
        self.raw.connect.side_effect = [TimeoutError(), None]
        metrics = net.preflight(HOST, "")
        self.assertEqual(metrics["family"], "IPv4")
        self.assertEqual(self.sockets.call_args_list, [
            call(socket.AF_INET6, socket.SOCK_STREAM), call(socket.AF_INET, socket.SOCK_STREAM)])
        self.ctx.wrap_socket.assert_called_once()
        self.tls.sendall.assert_not_called()

    def test_no_fallback_on_tls_failure_or_tcp_failure(self):
        self.lookup.return_value = [row(PUBLIC), row("8.8.8.8")]
        for error, expected in [
            (ssl.SSLCertVerificationError("private detail"), "TLS: certificate"),
            (ssl.SSLError("private detail"), "TLS: handshake"),
            (TimeoutError(), "TLS: timeout"),
        ]:
            self.ctx.wrap_socket.side_effect = error
            self.raw.connect.reset_mock()
            with patch.object(net, "_doh") as doh, self.assertRaises(net.NetworkError) as ctx:
                net.preflight(HOST, "")
            self.assertEqual(str(ctx.exception), expected)
            self.assertEqual(self.raw.connect.call_count, 1)
            doh.assert_not_called()
        for error, expected in [(TimeoutError(), "timeout"), (OSError("private detail"), "connect")]:
            self.raw.connect.side_effect = error
            with patch.object(net, "_doh") as doh, self.assertRaises(net.NetworkError) as ctx:
                net.preflight(HOST, "")
            self.assertEqual(ctx.exception.stage, "TCP")
            self.assertEqual(ctx.exception.reason, expected)
            doh.assert_not_called()

    def test_no_insecure_context_or_invalid_bundle(self):
        self.ctx.check_hostname = False
        with self.assertRaisesRegex(net.NetworkError, "TLS: verification_required"):
            net.preflight(HOST, "")
        self.context.side_effect = OSError("secret path")
        with self.assertRaisesRegex(net.NetworkError, "^TLS: trust_store$"):
            net.preflight(HOST, "secret")
        self.sockets.assert_not_called()

    def test_no_local_or_malformed_name_leaks(self):
        for host in ("", "a", "home.local", "anything.home.arpa", "test.internal",
                     "private.lan", "foo.onion", "rsp.invalid", HOST + "/token",
                     "user@" + HOST, "https://" + HOST, "192.168.1.1", "127.1",
                     "198.18.2.3", "0.0.0.0", HOST + ":0", HOST + ":65536",
                     HOST + ":443#token", HOST + "\r\n", "a..com", "z" * 64 + ".com"):
            with self.subTest(host=host), self.assertRaises(net.NetworkError):
                net.preflight(host, "")
        self.lookup.assert_not_called()
        self.sockets.assert_not_called()

    def test_system_sinkholes_do_not_trigger_external_lookup(self):
        for address in ("127.0.0.1", "192.168.0.1", "fe80::1", "fc00::1", "2002:7f00:1::1",
                        "::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1"):
            self.lookup.return_value = [row(address)]
            with self.subTest(address=address), self.assertRaisesRegex(net.NetworkError, "non_public"):
                net.preflight(HOST, "")
        self.sockets.assert_not_called()

    def test_dns_timeout_is_bounded_even_if_libc_does_not_return(self):
        release = threading.Event()
        finished = threading.Event()

        def blocked(*args):
            try:
                release.wait(10)
                return [row(PUBLIC)]
            finally:
                finished.set()

        self.lookup.side_effect = blocked
        try:
            with patch.object(net, "_SYSTEM_ONLY_WAIT", 0.02), self.assertRaisesRegex(
                    net.NetworkError, "^DNS: timeout$"):
                net.preflight(HOST, "", fallback=False)
            self.assertFalse(finished.is_set())
            self.sockets.assert_not_called()
        finally:
            release.set()
            self.assertTrue(finished.wait(5))

    def test_system_timeout_then_doh_and_post_once(self):
        self.lookup.side_effect = TimeoutError
        tls_dns = Mock()
        tls_dns.makefile.return_value = io.BytesIO(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
            b"Connection: close\r\n\r\n" + answer(a()))
        dns_ctx = Mock()
        dns_ctx.wrap_socket.return_value = tls_dns
        self.context.return_value = dns_ctx
        conn = net.https_connection(HOST, 8443, context=self.ctx)
        self.addCleanup(conn.close)
        conn.request("POST", "/path", b"private-test-body")
        self.assertEqual(conn.metrics["source"], "doh:alidns")
        self.context.assert_called_once_with()
        self.assertEqual(self.raw.connect.call_args_list, [call(("223.5.5.5", 443)), call((PUBLIC, 8443))])
        dns_ctx.wrap_socket.assert_called_once_with(self.raw, server_hostname="dns.alidns.com")
        self.ctx.wrap_socket.assert_called_once_with(self.raw, server_hostname=HOST)
        dns_data = b"".join(x.args[0] for x in tls_dns.sendall.call_args_list)
        target_data = b"".join(x.args[0] for x in self.tls.sendall.call_args_list)
        self.assertIn(b"Host: dns.alidns.com\r\n", dns_data)
        self.assertIn(b"GET /dns-query?dns=" + base64.urlsafe_b64encode(net._query(HOST)).rstrip(b"="), dns_data)
        self.assertNotIn(b"private-test-body", dns_data)
        self.assertIn(b"Host: rsp.example.net:8443\r\n", target_data)
        self.assertEqual(target_data.count(b"private-test-body"), 1)
        self.lookup.assert_called_once()

    def test_bounded_fallback_no_redirect_and_no_unverified_dns_reply(self):
        self.lookup.side_effect = socket.gaierror(socket.EAI_NONAME, "secret")
        self.tls.makefile.side_effect = [
            io.BytesIO(b"HTTP/1.1 302 Found\r\nLocation: https://redirect.invalid\r\n\r\n"),
            io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + answer(a())),
            io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n"
                       + answer(a("127.0.0.1")))]
        with self.assertRaisesRegex(net.NetworkError, "^DNS: unresolved[+]doh_failed$"):
            net.preflight(HOST, "")
        self.assertEqual(self.raw.connect.call_args_list, [call((ip, 443)) for _, _, ip in net._RESOLVERS])
        self.assertEqual(self.ctx.wrap_socket.call_args_list,
                         [call(self.raw, server_hostname=name) for _, name, _ in net._RESOLVERS])

    def test_fallback_disabled_or_doh_rejected(self):
        self.lookup.side_effect = socket.gaierror(socket.EAI_AGAIN, "secret")
        with self.assertRaisesRegex(net.NetworkError, "^DNS: temporary$"):
            net.preflight(HOST, "", fallback=False)
        self.sockets.assert_not_called()
        self.ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError("secret")
        with self.assertRaisesRegex(net.NetworkError, "^DNS: temporary[+]doh_failed$"):
            net.preflight(HOST, "")
        self.tls.sendall.assert_not_called()

    def test_lost_post_never_replayed(self):
        self.tls.sendall.side_effect = [None, ConnectionResetError()]
        conn = net.https_connection(HOST, 443, context=self.ctx)
        self.addCleanup(conn.close)
        with self.assertRaises(ConnectionResetError):
            conn.request("POST", "/path", b"receipt")
        self.assertEqual(self.tls.sendall.call_args_list[-1], call(b"receipt"))
        self.lookup.assert_called_once()
        self.raw.connect.assert_called_once()

    def test_native_notification_post_uses_selected_resolver_and_one_verified_connection(self):
        from core import euicc_native
        self.lookup.side_effect = socket.gaierror(socket.EAI_NONAME, "test failure")
        self.tls.makefile.return_value = io.BytesIO(b"HTTP/1.1 204 No Content\r\n\r\n")
        with patch.dict("os.environ", SCC_ESIM_DNS_FALLBACK="1", LPAC_HTTP_TRUST_STORE="merged.pem"), \
                patch.object(net, "_doh", return_value=[net.ipaddress.IPv4Address(PUBLIC)]), \
                patch.object(euicc_native, "emit") as event:
            result = euicc_native.post("https://" + HOST + "/gsma/rsp2/es9plus/handleNotification",
                                       b"SYNTHETIC", {"Content-Type": "application/json"})
        self.assertEqual(result, (204, b""))
        self.assertEqual(event.call_args.kwargs["metrics"]["source"], "doh:alidns")
        self.assertNotIn("SYNTHETIC", str(event.call_args))
        self.ctx.wrap_socket.assert_called_once_with(self.raw, server_hostname=HOST)
        self.raw.connect.assert_called_once_with((PUBLIC, 443))
        self.context.assert_called_once_with(cafile="merged.pem")
        request = b"".join(c.args[0] for c in self.tls.sendall.call_args_list)
        self.assertEqual(request.count(b"POST "), 1)
        self.assertEqual(request.count(b"SYNTHETIC"), 1)
        self.assertIn(b"Host: rsp.example.net\r\n", request)
