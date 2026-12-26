"""Offline CLI tests with synthetic identifiers and an ephemeral loopback service."""
import copy
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from scripts import compare_esim as cli


IMEI = "100000000000001"
EID = "89000000000000000000000000009999"
AID = "A0000005591010FFFFFFFF8900000100"
PASSWORD = "mock-secret"


def snapshots():
    profiles = [dict(iccid=f"890000000000000{i:04}", profileState="disabled" if i else "enabled")
                for i in range(6)]
    a = dict(eid=EID, aid=AID, free_nvram_bytes=145538, profiles=profiles,
             notification_items=[], notification_list_ok=True, pending_notifications=0)
    b = copy.deepcopy(a)
    b["profiles"].reverse()
    b["aid"] = AID.lower()
    return dict(lpac=a, libeuicc=b, notifications_match=True)


class ComparisonTests(unittest.TestCase):
    def test_matching_only_last_four_does_not_pass(self):
        for field, value in [("eid", "7" + EID[1:]), ("aid", "B" + AID[1:]),
                             ("iccid", "9900000000000000005"), ("profileState", "enabled"),
                             ("free_nvram_bytes", 145537)]:
            data = snapshots()
            b = data["libeuicc"]
            (b["profiles"][0] if field in ("iccid", "profileState") else b)[field] = value
            with self.subTest(field=field), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(cli.ComparisonError, "不一致"):
                    cli.compare(data)

    def test_ambiguous_data_and_wrong_target(self):
        for field, value in [("cached", True), ("free_nvram_bytes", None), ("profiles", None),
                             ("profiles", [snapshots()["lpac"]["profiles"][0]] * 2),
                             ("profiles", [{"iccid": "8900000000000000005"}]),
                             ("notification_list_ok", False), ("notification_items", None),
                             ("pending_notifications", False), ("eid", None)]:
            data = snapshots()
            for engine in ("lpac", "libeuicc"):
                data[engine][field] = value
            with self.subTest(field=field), redirect_stdout(io.StringIO()), self.assertRaises(cli.ComparisonError):
                cli.compare(data)
        for eid, count in [("1234", 6), ("9999", 5)]:
            with redirect_stdout(io.StringIO()), self.assertRaises(cli.ComparisonError):
                cli.compare(snapshots(), eid, count)

    def test_receipts_include_service_side_full_check(self):
        data = snapshots()
        for engine in ("lpac", "libeuicc"):
            data[engine].update(pending_notifications=1,
                                notification_items=[dict(seq=1, operation="install", iccid_tail="")])
        with redirect_stdout(io.StringIO()):
            cli.compare(data)
            data["libeuicc"]["notification_items"][0]["seq"] = 2
            with self.assertRaisesRegex(cli.ComparisonError, "回执"):
                cli.compare(data)
            data["libeuicc"]["notification_items"][0]["seq"] = 1
            for flag in (False, None):
                data["notifications_match"] = flag
                with self.assertRaisesRegex(cli.ComparisonError, "回执"):
                    cli.compare(data)

    def test_duplicate_imei_tails_and_busy_modules(self):
        mod = dict(imei=IMEI, online=True)
        for mods in ([], [mod, dict(mod, imei="2" + IMEI[1:])], [dict(mod, busy_op="sms")],
                     [dict(mod, online=False)], [dict(mod, flight_mode=True)]):
            with self.assertRaises(cli.ComparisonError):
                cli._select_module(mods, IMEI[-4:])

    def test_non_loopback_config_refused(self):
        with tempfile.TemporaryDirectory() as td:
            config = Path(td, "config.yaml")
            config.write_text("web: {host: example.invalid}", encoding="utf-8")
            with self.assertRaises(cli.ComparisonError):
                cli.local_service(config)

    def _invoke(self, redirect=False):
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length)) if length else None
                calls.append((self.command, self.path, payload, self.headers))
                if redirect and self.path == "/api/login":
                    self.send_response(302)
                    self.send_header("Location", "/never-follow")
                    self.end_headers()
                    return
                result = {
                    "/healthz": dict(version=cli.VERSION),
                    "/api/login": dict(role="admin"),
                    "/api/dashboard": dict(modules=[dict(imei=IMEI, online=True)]),
                    "/api/esim/compare": dict(data=snapshots()),
                }.get(self.path, {})
                self.send_response(200)
                if self.path == "/api/login":
                    self.send_header("Set-Cookie", "session=local-test; HttpOnly; Path=/")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(dict(result, ok=True)).encode())

            do_POST = do_GET

        with HTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as td:
            cfg = Path(td, "config.yaml")
            cfg.write_text(f"web: {{host: 0.0.0.0, port: {server.server_port}, username: owner}}", encoding="utf-8")
            thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            log = io.StringIO()
            try:
                with patch.object(cli.getpass, "getpass", return_value=PASSWORD), redirect_stdout(log), \
                        redirect_stderr(log), patch.dict(os.environ, http_proxy="http://127.0.0.1:1", no_proxy=""):
                    rc = cli.main(["--config", str(cfg), "--imei-last4", "0001", "--eid-last4", "9999",
                                   "--expect-count", "6"])
            finally:
                server.shutdown()
                thread.join()
        for sensitive in (PASSWORD, IMEI, EID, AID, "8900000000000000005", "local-test"):
            self.assertNotIn(sensitive, log.getvalue())
        return rc, calls, log.getvalue()

    def test_login_cookie_and_only_compare_endpoint(self):
        rc, calls, log = self._invoke()
        self.assertEqual(rc, 0, log)
        self.assertIn("只读对比通过", log)
        self.assertEqual([c[:2] for c in calls], [("GET", "/healthz"), ("POST", "/api/login"),
                                                  ("GET", "/api/dashboard"), ("POST", "/api/esim/compare")])
        self.assertEqual(calls[1][2], dict(username="owner", password=PASSWORD, remember=False))
        self.assertEqual(calls[3][2], {"module": IMEI})
        self.assertEqual(calls[3][3]["Cookie"], "session=local-test")
        self.assertEqual(calls[3][3]["Origin"], "http://" + calls[3][3]["Host"])

    def test_login_redirect_stops_immediately(self):
        rc, calls, log = self._invoke(redirect=True)
        self.assertEqual(rc, 1, log)
        self.assertEqual([c[1] for c in calls], ["/healthz", "/api/login"])
        self.assertIn("302", log)
