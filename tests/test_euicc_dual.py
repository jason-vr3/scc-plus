"""The real CLI and native worker talk to a synthetic six-profile card on Linux."""
from contextlib import redirect_stdout
import io
import json
import platform
import sys
import tempfile
import unittest
from unittest.mock import patch

from core.esim import EsimError, EsimManager, _allow_read_apdu
from scripts.compare_esim import compare
from test_esim_audit_regressions import (
    AID_STD, EID_A, IMEI_A, FakeModem, FakePopenStream, IsolatedEsimTestCase, ROOT,
)


def tlv(tag, body):
    size = len(body) // 2
    return tag + (f"{size:02X}" if size < 128 else f"81{size:02X}") + body


def simulated_card(ch, apdu):
    assert ch == 1 and apdu.upper().startswith("81E29100")
    profiles = "".join(tlv("E3", "5A0A982143658709214365F" + str(i)
                           + "9F70010" + str(int(i == 6))) for i in range(1, 7))
    return {"BF3E035C015A": "BF3E125A10" + EID_A, "BF3C00": "BF3C00", "BF4300": "BF4300",
            "BF2200": "BF220784058203023882", "BF2D00": tlv("BF2D", tlv("A0", profiles)),
            "BF2800": "BF2802A000"}[apdu[10:].upper()] + "9000"


class TestDual(IsolatedEsimTestCase):
    def setUp(self):
        super().setUp()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cfg, store, pool, app, self.client = self._make_env(temp.name)
        self.addCleanup(store.close)
        self.addCleanup(pool.stop)
        self.manager = app.config["SCC_ESIM"]
        self.worker = pool.get_worker(IMEI_A)
        self.url = "/api/esim/compare"

    def test_config_pinned_and_no_fallback(self):
        self.assertEqual(self.manager.engine, "lpac")
        self.cfg.update({"esim": {"engine": "libeuicc"}})
        self.assertEqual(self.manager.engine, "lpac")
        selected = EsimManager(self.cfg, ROOT)
        self.assertEqual(selected.engine, "libeuicc")
        with patch.object(selected, "find_lpac", side_effect=AssertionError), \
                patch.object(selected, "_native_check", return_value={"available": False, "hint": "offline"}):
            with self.assertRaisesRegex(EsimError, "offline"):
                selected._exec_lpac("p", ["profile", "download", "-s", "rsp.invalid"])
        self.cfg.update({"esim": {"engine": "unknown"}})
        broken = EsimManager(self.cfg, ROOT)
        self.assertFalse(broken.availability()["available"])
        with self.assertRaises(EsimError):
            broken._exec_lpac("p", ["chip", "info"])

    def test_compare_api_admin_only_and_target_required(self):
        with patch.object(self.manager, "compare_readonly") as run:
            for body in ({}, {"module": IMEI_A, "action": "delete"}, {"module": 1}):
                self.assertEqual(self.client.post(self.url, json=body).status_code, 400)
            with self.client.session_transaction() as session:
                session["role"] = "viewer"
            self.assertIn(self.client.post(self.url, json={"module": IMEI_A}).status_code, (401, 403))
            run.assert_not_called()

    def test_exact_read_commands_only(self):
        self.assertTrue(_allow_read_apdu(["chip", "info"], 1, "81E2910006BF3E035C015A"))
        self.assertTrue(_allow_read_apdu(["profile", "list"], 2, "82C0000077"))
        for frame in ("81E2910003BF3300", "81E2910003BF3100", "81E2910003BF3000", "81E2110003BF2D00",
                      "81E2910006BF2D00BF3300", "81E2910003BF2D0000", "82E2910003BF2D00", "81C000000000"):
            self.assertFalse(_allow_read_apdu(["profile", "list"], 1, frame))
        self.manager.journal.local.compare = "lpac"
        with self.assertRaises(EsimError):
            self.manager._exec_lpac("p", ["notification", "process", "3"])

    def test_comparison_blocks_mutation_before_modem(self):
        def command(func, param):
            return json.dumps(dict(type="apdu", payload=dict(func=func, param=param)))

        proc = FakePopenStream([command("logic_channel_open", AID_STD),
                                command("transmit", "81E2910003BF3300")], returncode=1)
        self.manager.journal.local.compare = "lpac"
        modem = FakeModem()
        with patch.object(self.manager, "find_lpac", return_value="stub"), \
                patch.object(self.manager, "_get_esim_trust_store", return_value=""), \
                patch("subprocess.Popen", return_value=proc):
            result = self.manager._exec_lpac("p", ["profile", "list"], aid_hex=AID_STD, _modem=modem)
        self.assertFalse(result["ok"])
        self.assertFalse(any("CGLA" in c for c in modem.cmds))
        self.assertEqual(modem.closed_channels, [1])

    def test_native_secret_pipe_and_no_cli_retry(self):
        self.cfg.update({"esim": {"engine": "libeuicc"}})
        mgr = EsimManager(self.cfg, ROOT)
        args = ["profile", "download", "-s", "rsp.invalid", "-m", "TEST-TOKEN", "-c", "TEST-PIN"]
        proc = FakePopenStream([], returncode=-11)
        with patch.object(mgr, "_native_check", return_value={"available": True, "version": "native"}), \
                patch.object(mgr, "_get_esim_trust_store", return_value=""), \
                patch.object(mgr, "find_lpac", side_effect=AssertionError), \
                patch("subprocess.Popen", return_value=proc) as launch:
            result = mgr._exec_lpac("p", args, aid_hex=AID_STD, _modem=FakeModem())
        self.assertFalse(result["ok"])
        self.assertEqual(launch.call_count, 1)
        self.assertEqual(json.loads(proc.stdin.writes[0]), args)
        for token in ("TEST-TOKEN", "TEST-PIN"):
            self.assertNotIn(token, str(launch.call_args))
            self.assertNotIn(token, str(result))

    @unittest.skipUnless(sys.platform == "linux" and platform.machine() in ("aarch64", "x86_64"),
                         "requires bundled Linux library")
    def test_real_worker_install_and_lost_final_apdu_lock_across_engines(self):
        # Run the real child and journal, substituting the network only inside
        # this test process tree. The mock card's state survives subprocesses.
        import test_euicc_download as fixture
        from core.modem import ModemError
        self.cfg.update({"esim": {"engine": "libeuicc"}})
        mgr = EsimManager(self.cfg, ROOT)
        self.assertTrue(mgr.availability()["available"])
        card = fixture.NativeTransactionTests()
        card.setUp()
        transport = """
import sys
sys.path[:0] = [sys.argv[1], sys.argv[1] + '/tests']
del sys.argv[1]
from core import euicc_native as worker
from test_euicc_download import NativeTransactionTests
provider = NativeTransactionTests()
provider.setUp()
worker.post = provider.post
sys.exit(worker.main())
"""
        installed = False
        def transmit(channel, apdu):
            nonlocal installed
            body = apdu[10:].upper()
            if body.startswith(("BF3E", "BF3C", "BF43", "BF22", "BF28")):
                return simulated_card(channel, apdu)
            if body.startswith("BF2D"):
                entries = tlv("E3", card.card_number + "9F700100") if installed else ""
                return tlv("BF2D", tlv("A0", entries)) + "9000"
            reply = card.exchange("transmit", apdu)
            if reply["ecode"] != 0:
                raise ModemError("mock disconnect")
            if body == "860166":
                installed = True
            return reply["data"]

        def download(token):
            return mgr.download_profile(self.worker, "rsp.invalid", token, expected_eid=EID_A,
                                        expected_aid=AID_STD, confirm_code="DEMO-CODE")

        with patch.object(mgr, "_native_cmd", return_value=[sys.executable, "-I", "-c", transport, ROOT]), \
                patch.object(mgr, "find_lpac", side_effect=AssertionError), \
                patch.object(mgr, "_get_esim_trust_store", return_value=""), \
                patch("core.modem.Modem", return_value=FakeModem(transmit_fn=transmit)):
            card.mode = "lost"
            failed = download("DEMO-LOST")
            self.assertEqual(failed["status"], "verification_required", failed)
            self.assertTrue(failed["diagnostics"]["apdu_failed"])
            self.assertTrue(failed["diagnostics"]["load_started"])
            self.assertEqual(failed["diagnostics"]["engine"], "libeuicc")
            self.assertNotIn("DEMO-LOST", str(failed))
            card.mode = "ok"
            result = download("DEMO-OK")
            self.assertEqual(result["status"], "installed_confirmed", result)
            self.assertEqual(result["iccid"], fixture.ICCID)
            self.assertEqual(result["notification_status"], "not_observed")
            self.assertEqual(card.operations.count("860166"), 2)
        self.cfg.update({"esim": {"engine": "lpac"}})
        old = EsimManager(self.cfg, ROOT)
        with patch.object(old, "_run_serialized", side_effect=AssertionError):
            with self.assertRaisesRegex(EsimError, failed["task_id"]):
                old.download_profile(self.worker, "rsp.invalid", "DEMO-LOST",
                                     expected_eid=EID_A, expected_aid=AID_STD)

    def test_readonly_and_receipt_address_mismatch(self):
        calls = []

        def execute(port, args, **kwargs):
            engine = self.manager.journal.local.compare
            calls.append((engine, tuple(args)))
            if args[0] == "chip":
                data = dict(eidValue=EID_A, EUICCInfo2={"extCardResource": {"freeNonVolatileMemory": 145538}})
            elif args[0] == "profile":
                data = []
            else:
                data = [dict(seqNumber=1, profileManagementOperation="install",
                             notificationAddress=engine + ".invalid")]
            return {"ok": True, "data": data}

        with patch.object(self.manager, "_cli_availability", return_value={"available": True}), \
                patch.object(self.manager, "_native_check", return_value={"available": True}), \
                patch.object(self.manager, "_probe_candidate_aids_via_at", return_value=[("mock", AID_STD)]), \
                patch.object(self.manager, "_exec_lpac", side_effect=execute):
            result = self.manager.compare_readonly(self.worker)
            self.assertEqual(calls, [(e, args) for e in ("lpac", "libeuicc") for args in (
                ("chip", "info"), ("profile", "list"), ("notification", "list"), ("chip", "info"))])
            self.assertFalse(result["notifications_match"])
            self.assertNotIn(".invalid", str(result))
            self.assertFalse(hasattr(self.manager.journal.local, "compare"))
            self.assertEqual(self.manager.engine, "lpac")
            with patch.object(self.manager, "_probe_candidate_aids_via_at", return_value=[1, 2]):
                with self.assertRaises(EsimError):
                    self.manager.compare_readonly(self.worker)

    @unittest.skipUnless(sys.platform == "linux" and platform.machine() in ("aarch64", "x86_64"),
                         "requires bundled Linux executables")
    def test_real_workers_six_profiles_fresh_and_equal(self):
        modem = FakeModem(transmit_fn=simulated_card)
        self.assertTrue(self.manager._native_check()["available"])
        cli = self.manager._cli_availability()
        self.assertTrue(cli["available"], cli)
        with patch("core.modem.Modem", return_value=modem), \
                patch.object(self.manager, "_get_esim_trust_store", return_value=""):
            data = self.manager.compare_readonly(self.worker)
            with patch.object(self.manager, "compare_readonly", return_value=data):
                result = self.client.post(self.url, json={"module": IMEI_A})
                self.assertEqual(result.status_code, 200, result.get_json())
                self.assertEqual(result.get_json()["data"], data)
            self.assertEqual(data["lpac"]["free_nvram_bytes"], 145538)
            self.assertEqual(data["lpac"]["profiles"][-1]["profileState"], "enabled")
            output = io.StringIO()
            with redirect_stdout(output):
                compare(data, EID_A[-4:], 6)
            self.assertNotIn(EID_A, output.getvalue())
            self.assertEqual(len([x for x in modem.cmds if "BF2D00" in x.upper()]), 2)
            self.assertEqual(len([x for x in modem.cmds if "BF2800" in x.upper()]), 2)
            self.assertFalse(self.manager._overview_cache)
            self.assertEqual(self.manager.engine, "lpac")
