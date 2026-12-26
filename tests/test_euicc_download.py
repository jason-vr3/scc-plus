"""Synthetic transactions only. Never contact a provider or open a modem."""

import base64
import ctypes as C
import json
import platform
import sys
import unittest
from unittest.mock import patch

from core.euicc_download import run_download


ARGS = ["profile", "download", "-s", "rsp.invalid", "-m", "DEMO-TOKEN",
        "-i", "490154203237518", "-c", "DEMO-CODE"]
ICCID = "89123456789012345678"
STAGES = ("es10b_get_euicc_challenge_and_info", "es9p_initiate_authentication",
          "es10b_authenticate_server", "es9p_authenticate_client", "es10b_prepare_download",
          "es9p_get_bound_profile_package", "es10b_load_bound_profile_package")


class FakeAPI:
    ctx = C.c_void_p(123)

    def __init__(self, fail=None):
        self.fail = fail
        self.calls = {}
        self.details = {}
        self.freed = []
        self.iccid = C.create_string_buffer(ICCID.encode("ascii"))

    def call(self, name, types, *values, restype=C.c_int):
        if name in self.calls or name not in STAGES:
            raise AssertionError(f"unexpected retry or operation: {name}")
        self.calls[name] = values[1:]
        if name == STAGES[-1]:
            pointer = C.cast(values[1], types[1])
            pointer.contents.seq = 31
            pointer.contents.iccid = C.addressof(self.iccid)
        return -1 if self.fail == name else 0

    def free(self, ptr):
        self.freed.append(ptr)

    def metadata(self):
        return None

    def status(self):
        return self.details

    def check_http(self):
        if self.details and STAGES[3] in self.calls:
            raise ValueError("provider echoed DEMO-TOKEN")

    def set_server(self, host):
        self.host = host


class DownloadControlTests(unittest.TestCase):
    def test_one_order_parameter_mapping_and_ownership(self):
        api, stages = FakeAPI(), []
        result = run_download(api, ARGS, stages.append)
        self.assertEqual(api.host, "rsp.invalid")
        self.assertEqual(stages, list(STAGES))
        self.assertEqual(api.calls[STAGES[2]], (b"DEMO-TOKEN", b"490154203237518"))
        self.assertEqual(api.calls[STAGES[4]], (b"DEMO-CODE",))
        self.assertEqual(result, {"iccid": ICCID, "seqNumber": 31})
        self.assertEqual(api.freed, [C.addressof(api.iccid)])

    def test_optional_arguments_are_null(self):
        api = FakeAPI()
        run_download(api, ARGS[:4], lambda *_: None)
        self.assertEqual(api.calls[STAGES[2]], (None, None))
        self.assertEqual(api.calls[STAGES[4]], (None,))

    def test_malformed_arguments_do_not_start_authentication(self):
        for args in (ARGS[:-1], ARGS + ["-s", "extra"], ARGS + ["-o", "extra"], ARGS[:2],
                     ARGS[:3] + ["user@host"], ARGS[:3] + ["rsp.invalid:65536"],
                     ARGS[:5] + ["segment\x00segment"], ARGS[:7] + ["invalid"]):
            with self.subTest(length=len(args)):
                api = FakeAPI()
                with self.assertRaises(ValueError):
                    run_download(api, args, lambda *_: None)
                self.assertFalse(api.calls)

    def test_each_early_failure_stops_before_next_stage_without_user_rejection(self):
        for index, name in enumerate(STAGES[:-1]):
            with self.subTest(stage=name):
                api = FakeAPI(name)
                with self.assertRaisesRegex(ValueError, name):
                    run_download(api, ARGS, lambda *_: None)
                self.assertEqual(tuple(api.calls), STAGES[:index + 1])

    def test_http_success_with_failure_status_stops_and_redacts(self):
        for subject, reason, expected in [
                ("8.2.6", "3.8", "MatchingID (AC_Token or EventID) is refused"),
                ("8.2.7", "3.8", "Confirmation Code error"),
                ("8.1.1", "3.1", "8.1.1/3.1"),
                ("DEMO-TOKEN", "3.8", "validation failed")]:
            with self.subTest(subject=subject):
                api = FakeAPI()
                api.details = dict(subjectCode=subject, reasonCode=reason, message="DEMO-CODE")
                with self.assertRaises(ValueError) as error:
                    run_download(api, ARGS, lambda *_: None)
                self.assertIn(expected, str(error.exception))
                self.assertNotIn("DEMO-", str(error.exception))
                self.assertEqual(tuple(api.calls), STAGES[:4])


def _b64(hex_data):
    return base64.b64encode(bytes.fromhex(hex_data)).decode("ascii")


def _tlv(tag, value):
    size = len(value) // 2
    if size > 255:
        raise AssertionError("oversize test fixture")
    return tag + ("81" if size >= 128 else "") + f"{size:02X}" + value


@unittest.skipUnless(sys.platform == "linux" and platform.machine() in ("aarch64", "x86_64"),
                     "requires bundled Linux libeuicc")
class NativeTransactionTests(unittest.TestCase):
    """Exercise the pinned shared library, replacing only the I/O callbacks.

    Dummy TLVs have no valid signatures, subscriber credentials or live order.
    The mock card chooses the outcome of the last installation APDU.
    """

    def setUp(self):
        self.operations = []
        self.requests = []
        self.events = []
        self.fragments = []
        self.mode = "ok"
        self.card_number = "5A0A98214365870921436587"

    def exchange(self, func, param=""):
        self.operations.append(func)
        if func != "transmit":
            return {"ecode": int(func == "logic_channel_open")}
        command = param.upper()[10:]
        self.operations.append(command)
        if command.startswith("BF2E"):
            response = "BF2E03800111"
        elif command.startswith("BF20"):
            response = "BF2003800122"
        elif command.startswith("BF38"):
            response = "BF3803800133"
        elif command.startswith("BF21"):
            response = "BF2103800144"
        elif command.startswith("868196"):
            self.fragments.append(param.upper())
            response = ""
        elif command == "860166" or command == "66" * 33:
            if self.mode == "split":
                self.fragments.append(param.upper())
            if self.mode == "lost":
                return {"ecode": -1}
            if self.mode == "empty":
                return {"ecode": 0, "data": "9000"}
            final = "A10680010581010A" if self.mode == "full" else "A000"
            meta = _tlv("BF2F", "80011F" + self.card_number)
            response = _tlv("BF37", _tlv("BF27", meta + _tlv("A2", final)))
        elif command.startswith(("BF36", "A0", "A1", "A3", "88")):
            response = ""
        else:
            return {"ecode": -1}
        return {"ecode": 0, "data": response + "9000"}

    def post(self, url, body, headers):
        action = url.rsplit("/", 1)[-1]
        self.requests.append(action)
        payload = json.loads(body)
        status = {"status": "Executed-Success"}
        response = {"header": {"functionExecutionStatus": status}}
        if action == "initiateAuthentication":
            self.assertEqual(payload["smdpAddress"], "rsp.invalid")
            response.update(transactionId="11", serverSigned1=_b64("3003800111"),
                            serverSignature1=_b64("5F370111"), euiccCiPKIdToBeUsed=_b64("040111"),
                            serverCertificate=_b64("3003020101"))
        elif action == "authenticateClient":
            self.assertEqual(payload["transactionId"], "11")
            if self.mode == "refused":
                status.update(status="Failed", statusCodeData={
                    "subjectCode": "8.2.6", "reasonCode": "3.8", "message": "DEMO-TOKEN"})
            else:
                meta = "010100" if self.mode == "metadata" else _tlv("BF25", self.card_number)
                response.update(profileMetadata=_b64(meta), smdpSigned2=_b64("30068001110101FF"),
                                smdpSignature2=_b64("5F370122"), smdpCertificate=_b64("3003020102"))
        elif action == "getBoundProfilePackage":
            if self.mode == "transport":
                return 503, b"unavailable"
            # One command each for secure channel, configuration, metadata and elements.
            elements = _tlv("86", "66" * (150 if self.mode == "split" else 1))
            response["boundProfilePackage"] = _b64(_tlv("BF36", "BF2303800101A003870122A103880155"
                                                       + _tlv("A3", elements)))
        else:
            raise AssertionError("unexpected request " + action)
        return 200, json.dumps(response).encode("ascii")

    def transaction(self):
        from core.euicc_native import NativeAPI
        with patch.dict("os.environ", LPAC_CUSTOM_ES10X_MSS="120"), \
                patch("core.euicc_native.exchange", side_effect=self.exchange), \
                patch("core.euicc_native.post", side_effect=self.post), NativeAPI() as api:
            return run_download(api, ARGS, lambda step, data=None: self.events.append((step, data)))

    def test_real_lib_with_simulated_success(self):
        self.assertEqual(self.transaction(), {"iccid": ICCID, "seqNumber": 31})
        self.assertIn(("es8p_metadata_parse", {"iccid": ICCID}), self.events)
        self.assertEqual(self.requests, ["initiateAuthentication", "authenticateClient", "getBoundProfilePackage"])
        self.assertEqual(self.operations[-2:], ["logic_channel_close", "disconnect"])

    def test_real_lib_splits_large_profile_element_for_modem(self):
        self.mode = "split"
        self.assertEqual(self.transaction(), {"iccid": ICCID, "seqNumber": 31})
        # The configured 120-byte modem limit yields one continuation and one
        # final APDU. Compare the complete element to catch loss and duplication.
        self.assertEqual([p[4:10] for p in self.fragments], ["110078", "910121"])
        self.assertEqual("".join(p[10:] for p in self.fragments), "868196" + "66" * 150)

    def test_real_lib_with_installation_failure_preserves_result(self):
        self.mode = "full"
        with self.assertRaisesRegex(ValueError, "insufficient_memory"):
            self.transaction()
        name, result = self.events[-1]
        self.assertEqual(name, STAGES[-1] + ":result")
        self.assertEqual(result["seqNumber"], 31)
        self.assertEqual(result["iccid"], ICCID)
        self.assertEqual(result["bppCommandId"], "load_profile_elements")
        self.assertNotIn("cancelSession", self.requests)

    def test_real_lib_with_uncertain_outcomes_no_retry_or_cancel(self):
        for mode, message, count in [
                ("refused", "MatchingID", 2), ("metadata", "es8p_metadata_parse", 2),
                ("transport", STAGES[5], 3), ("lost", "unknown,unknown", 3),
                ("empty", "missing installation result", 3)]:
            with self.subTest(mode=mode):
                self.requests.clear()
                self.operations.clear()
                self.mode = mode
                with self.assertRaisesRegex(ValueError, message) as error:
                    self.transaction()
                self.assertNotIn("DEMO-", str(error.exception))
                self.assertEqual(len(self.requests), count)
                self.assertNotIn("cancelSession", self.requests)
                self.assertFalse(any(op.startswith("BF41") for op in self.operations))
                self.assertEqual(self.operations[-2:], ["logic_channel_close", "disconnect"])
