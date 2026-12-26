"""Offline switch receipt checks. Never resolve real hosts or talk to a card."""

import copy
import io
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from werkzeug.serving import make_server

from scripts import check_esim_network as cli
from test_esim_audit_regressions import IMEI_A, FakeModem, IsolatedEsimTestCase


IMEI = "100000000001234"
EID = "89" + "0" * 26 + "5678"
AID = "A0000005591010FFFFFFFF8900000100"
ICCID = "89" + "1" * 13 + "3456"
HOST = "switch.example.org"
ARGS = ["--imei-last4", "1234", "--eid-last4", "5678", "--iccid-last4", "3456",
        "--expect-count", "6", "--expect-host", HOST]
SEND = ["--send-seq", "21", "--expect-op", "disable"]
SYNC = "/api/esim/notifications/sync"
REPORT = dict(source="doh:alidns", family="IPv4", dns_ms=150, tcp_ms=13, tls_ms=25, tls="TLSv1.3")


def snapshot(seqs=(21, 24)):
    profiles = [dict(iccid=ICCID, profileState="enabled")]
    profiles += [dict(iccid="89" + str(i) * 17, profileState="disabled") for i in range(5)]
    receipts = [dict(seq=n, operation="disable" if n == 21 else "enable",
                     iccid_tail="***3456", profile_match=True, host=HOST) for n in seqs]
    view = dict(eid=EID, aid=AID, free_nvram_bytes=145538, profiles=profiles, notification_items=receipts,
                notification_list_ok=True, pending_notifications=len(receipts))
    return dict(lpac=view, libeuicc=copy.deepcopy(view), notifications_match=True,
                engine="libeuicc", dns_fallback=True)


class ReceiptCliTests(unittest.TestCase):
    def setUp(self):
        self.initial = snapshot()
        self.after = snapshot((24,))
        self.reply = dict(ok=True, status="sent", target_observed=True, target_sent=True, removed=1,
                          remove_pending=0)

    def invoke(self, extra=(), confirm="SEND 21", *, tty=True, probe_error=None):
        self.sent = []
        self.calls = []

        def request(opener, origin, path, payload=None):
            self.calls.append(path)
            if path == "/api/dashboard":
                return {"modules": [dict(imei=IMEI, online=True)]}
            if path == "/api/esim/compare":
                self.assertEqual(payload, dict(module=IMEI))
                return {"data": self.after if self.sent else self.initial}
            self.assertEqual(path, SYNC)
            self.sent.append(payload)
            if isinstance(self.reply, Exception):
                raise self.reply
            return self.reply

        log = io.StringIO()
        with patch.object(cli, "admin_session", return_value=(None, None)), \
                patch.object(cli, "_request", side_effect=request), \
                patch.object(cli, "_cafile", return_value="CA.pem"), \
                patch.object(cli, "preflight", return_value=REPORT, side_effect=probe_error) as probe, \
                patch.object(cli.sys.stdin, "isatty", return_value=tty), \
                patch("builtins.input", return_value=confirm) as prompt, \
                redirect_stderr(log), redirect_stdout(log):
            self.probe = probe
            self.prompt = prompt
            result = cli.main(ARGS + list(extra))
        self.log = log.getvalue()
        for secret in (IMEI, EID, AID, ICCID, "mock-secret"):
            self.assertNotIn(secret, self.log)
        return result

    def test_default_is_read_only_and_only_one_network_probe(self):
        self.assertEqual(self.invoke(), 0)
        self.probe.assert_called_once_with(HOST, "CA.pem", fallback=True)
        self.assertIn("doh:alidns", self.log)
        self.assertIn("21  disable", self.log)
        self.assertIn("24  enable", self.log)
        self.assertEqual(self.calls, ["/api/dashboard", "/api/esim/compare"])
        self.prompt.assert_not_called()
        self.initial["dns_fallback"] = False
        self.assertEqual(self.invoke(), 0)
        self.probe.assert_called_once_with(HOST, "CA.pem", fallback=False)

    def test_exact_delivery_and_fresh_readback(self):
        self.assertEqual(self.invoke(SEND), 0)
        self.assertEqual(self.sent, [
            dict(module=IMEI, eid=EID, aid=AID, target_seq=21, max_items=1,
                 expected_notification=dict(operation="disable", host=HOST, iccid=ICCID))
        ])
        self.assertEqual(self.calls[-3:], ["/api/esim/compare", SYNC, "/api/esim/compare"])
        self.assertIn("已确认送达", self.log)
        self.initial = self.after
        self.after = snapshot(())
        self.assertEqual(self.invoke(["--send-seq", "24", "--expect-op", "enable"], "SEND 24"), 0)
        self.assertEqual([item["target_seq"] for item in self.sent], [24])
        self.initial = self.after
        self.assertEqual(self.invoke(), 0)
        self.probe.assert_not_called()
        self.assertEqual(self.sent, [])

    def test_send_requires_explicit_interactive_confirmation(self):
        for text in ("", "yes", "SEND 24"):
            self.assertEqual(self.invoke(SEND, text), 1)
            self.assertEqual(self.sent, [])
        for args, tty in ((SEND, False), (SEND[:2], True), (SEND + SEND, True),
                          (["--send", "21", "--expect-op", "disable"], True)):
            with self.assertRaises(SystemExit):
                self.invoke(args, tty=tty)
            self.assertEqual(self.calls, [])

    def test_ambiguous_wrong_or_changed_target_stops_before_probe(self):
        for case in ("engine", "profile", "mismatch", "duplicate", "address", "wrong-op", "order", "missing",
                     "missing-policy", "wrong-card"):
            self.initial = snapshot()
            args = SEND
            if case == "engine":
                self.initial["engine"] = "lpac"
            if case == "profile":
                self.initial["lpac"]["notification_items"][0]["profile_match"] = False
            if case == "mismatch":
                self.initial["notifications_match"] = False
            if case == "wrong-card":
                for engine in ("lpac", "libeuicc"):
                    self.initial[engine]["eid"] = "8" * 32
            if case == "duplicate":
                for engine in ("lpac", "libeuicc"):
                    self.initial[engine]["profiles"][1]["iccid"] = "0" + ICCID[1:]
            if case == "address":
                for engine in ("lpac", "libeuicc"):
                    self.initial[engine]["notification_items"][0]["host"] = HOST + "/mock-secret"
            if case == "wrong-op":
                args = SEND[:-1] + ["enable"]
            if case == "order":
                args = ["--send-seq", "24", "--expect-op", "enable"]
            if case == "missing":
                self.initial = snapshot(())
            if case == "missing-policy":
                del self.initial["dns_fallback"]
            with self.subTest(case=case):
                self.assertEqual(self.invoke(args), 1)
                self.probe.assert_not_called()
                self.assertEqual(self.sent, [])

    def test_preflight_failure_never_attempts_delivery(self):
        self.assertEqual(self.invoke(SEND, probe_error=cli.NetworkError("DNS", "timeout")), 1)
        self.assertIn("预检失败", self.log)
        self.prompt.assert_not_called()
        self.assertEqual(self.sent, [])

    def test_no_replay_after_ambiguous_or_incomplete_delivery(self):
        for reply, remaining in ((TimeoutError("mock-secret"), snapshot()),
                                 (cli.ComparisonError("mock-secret"), snapshot((24,))),
                                 (dict(self.reply, removed=0, remove_pending=1), snapshot()),
                                 (self.reply, snapshot(())), (self.reply, snapshot()),
                                 (self.reply, dict(snapshot((24,)), notifications_match=False))):
            self.reply, self.after = reply, remaining
            with self.subTest(reply=type(reply).__name__):
                self.assertEqual(self.invoke(SEND), 1)
                self.assertEqual(len(self.sent), 1)
                self.assertEqual(self.calls[-1], "/api/esim/compare")


class TestReceiptLocalService(IsolatedEsimTestCase):
    def test_cli_through_real_routes_and_manager_with_simulated_card(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        cfg, store, pool, app, _ = self._make_env(temp.name)
        self.addCleanup(store.close)
        self.addCleanup(pool.stop)
        manager = app.config["SCC_ESIM"]
        manager.engine = "libeuicc"
        worker = pool.get_worker(IMEI_A)
        queue = {21: "disable", 24: "enable"}
        writes = []
        identity = []

        def command(port, args, **options):
            if args == ["chip", "info"]:
                data = dict(eidValue=EID, EUICCInfo2=dict(extCardResource=dict(freeNonVolatileMemory=145538)))
            elif args == ["profile", "list"]:
                data = snapshot()["lpac"]["profiles"]
            elif args == ["notification", "list"]:
                data = [dict(seqNumber=seq, notificationAddress=HOST, iccid=ICCID, profileManagementOperation=op)
                        for seq, op in queue.items()]
            else:
                writes.append(args)
                if args[1] == "process":
                    identity.append(options["_expected_notification"])
                elif args[1] == "remove":
                    del queue[int(args[2])]
                data = None
            return dict(ok=True, data=data)

        with make_server("127.0.0.1", 0, app) as server:
            cfg.update({"web": {"host": "127.0.0.1", "port": server.server_port}})
            ca = Path(temp.name, "esim-ca-bundle.pem")
            ca.write_text("mock", encoding="utf-8")
            args = ["--config", cfg.path, *ARGS]
            args[args.index("--imei-last4") + 1] = IMEI_A[-4:]
            thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            log = io.StringIO()
            try:
                with patch.object(manager, "_exec_lpac", side_effect=command), \
                        patch.object(manager, "_probe_candidate_aids_via_at", return_value=[("Mock", AID)]), \
                        patch.object(manager, "_cli_availability", return_value={"available": True}), \
                        patch.object(manager, "_native_check", return_value={"available": True}), \
                        patch.object(worker, "get_snapshot", return_value=dict(online=True)), \
                        patch("core.modem.Modem", return_value=FakeModem()), \
                        patch("web.routes.api_device._collect_host_info", return_value={}), \
                        patch.dict(os.environ, LPAC_HTTP_TRUST_STORE=""), \
                        patch.object(cli, "preflight", return_value=REPORT) as probe, \
                        patch.object(cli.getpass, "getpass", return_value="admin"), \
                        patch.object(cli.sys.stdin, "isatty", return_value=True), \
                        patch("builtins.input", return_value="SEND 21") as prompt, \
                        redirect_stdout(log), redirect_stderr(log):
                    self.assertEqual(cli.main(args), 0, log.getvalue())
                    self.assertEqual(writes, [])
                    probe.assert_called_once_with(HOST, str(ca.resolve()), fallback=True)

                    def replace_operation(_):
                        queue[21] = "enable"
                        return "SEND 21"

                    prompt.side_effect = replace_operation
                    self.assertEqual(cli.main(args + SEND), 1, log.getvalue())
                    self.assertEqual(writes, [])
                    queue[21] = "disable"
                    prompt.side_effect = None
                    self.assertEqual(cli.main(args + SEND), 0, log.getvalue())
                    self.assertEqual(writes, [["notification", "process", "21"], ["notification", "remove", "21"]])
                    self.assertEqual(identity, [dict(operation="disable", host=HOST, iccid=ICCID)])
                    self.assertEqual(queue, {24: "enable"})
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
