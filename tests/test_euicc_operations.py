"""Exercise the pinned C library without any real card, network or credential."""

import base64
import json
import platform
import sys
import unittest
from unittest.mock import patch

from core.euicc_card import run_card


ICCID = "8912345678901234567"
CARD_ID = "5A0A982143658709214365F7"
SEQUENCE = "80020081"  # Positive INTEGER 129, requiring the leading 00.
HOST = "notify.invalid"


def tlv(tag, content):
    size = len(content) // 2
    assert size < 128
    return tag + f"{size:02X}" + content


def metadata(operation, sequence=SEQUENCE, card=CARD_ID):
    return tlv("BF2F", sequence + operation + tlv("0C", HOST.encode().hex().upper()) + card)


@unittest.skipUnless(sys.platform == "linux" and platform.machine() in ("aarch64", "x86_64"),
                     "requires bundled Linux libeuicc")
class NativeOperations(unittest.TestCase):
    def setUp(self):
        self.commands = []
        self.controls = []
        self.posts = []
        self.http_result = (204, b"")

    def exchange(self, func, param):
        if func != "transmit":
            self.controls.append((func, param))
            return {"ecode": int(func == "logic_channel_open")}
        self.commands.append(param.upper())
        return {"ecode": 0, "data": self.answer + "9000"}

    def post(self, url, body, headers):
        self.posts.append((url, body, headers))
        return self.http_result

    def perform(self, args, command, answer):
        from core.euicc_native import NativeAPI
        self.answer = answer
        self.commands.clear()
        self.controls.clear()
        self.posts.clear()
        try:
            with patch("core.euicc_native.exchange", side_effect=self.exchange), \
                    patch("core.euicc_native.post", side_effect=self.post), NativeAPI() as api:
                return run_card(api, args)
        finally:
            self.assertEqual(self.commands, [tlv("81E29100", command)])
            self.assertEqual([name for name, _ in self.controls],
                             ["connect", "logic_channel_open", "logic_channel_close", "disconnect"])
            if args[:2] != ["notification", "process"]:
                self.assertFalse(self.posts)

    def test_enable_disable_delete_nickname(self):
        switch = tlv("A0", CARD_ID) + "810100"
        for action, tag, body, extra in (
                ("enable", "BF31", switch, []),
                ("disable", "BF32", switch, []),
                ("delete", "BF33", CARD_ID, []),
                ("nickname", "BF29", CARD_ID + "9003E58DA1", ["卡"]),
                ("nickname", "BF29", CARD_ID + "9000", [""])):
            with self.subTest(action=action, extra=extra):
                self.assertIsNone(self.perform(["profile", action, ICCID] + extra,
                                               tlv(tag, body), tlv(tag, "800100")))
        with self.assertRaisesRegex(ValueError, "es10c_delete_profile"):
            self.perform(["profile", "delete", ICCID], tlv("BF33", CARD_ID), "BF3303800103")

    def test_notification_list(self):
        args = ["notification", "list"]
        self.assertEqual(self.perform(args, "BF2800", "BF2802A000"), [])
        with self.assertRaisesRegex(ValueError, "es10b_list_notification"):
            self.perform(args, "BF2800", "BF2803800101")
        rows = metadata("81020410") + metadata("81020780", "800101", "")
        self.assertEqual(self.perform(args, "BF2800", tlv("BF28", tlv("A0", rows))), [
            dict(seqNumber=129, profileManagementOperation="delete", iccid=ICCID, notificationAddress=HOST),
            dict(seqNumber=1, profileManagementOperation="install", iccid=None, notificationAddress=HOST),
        ])

    def send(self, obj):
        return self.perform(["notification", "process", "129"], tlv("BF2B", tlv("A0", SEQUENCE)),
                            tlv("BF2B", tlv("A0", obj)))

    def test_notification_process_and_remove(self):
        for obj in (tlv("30", metadata("81020410") + "5F370100"),
                    tlv("BF37", tlv("BF27", metadata("81020780")) + "5F370100")):
            with self.subTest(tag=obj[:2]):
                self.assertIsNone(self.send(obj))
                self.assertEqual(len(self.posts), 1)
                url, body, headers = self.posts[0]
                self.assertEqual(url, "https://notify.invalid/gsma/rsp2/es9plus/handleNotification")
                self.assertEqual(headers["Content-Type"], "application/json")
                self.assertEqual(json.loads(body), {
                    "pendingNotification": base64.b64encode(bytes.fromhex(obj)).decode("ascii")})
        self.assertIsNone(self.perform(["notification", "remove", "129"], tlv("BF30", SEQUENCE), "BF3003800100"))
        with self.assertRaisesRegex(ValueError, "es10b_remove_notification_from_list"):
            self.perform(["notification", "remove", "129"], tlv("BF30", SEQUENCE), "BF3003800101")

    def test_wrong_notification_or_provider_rejection_never_removed(self):
        with self.assertRaisesRegex(ValueError, "metadata mismatch"):
            self.send(tlv("30", metadata("81020410", "800101")))
        self.assertFalse(self.posts)
        for result in ((503, b""), (202, b""), (200, b"not JSON"), (200, b" "),
                       (200, b'{"header":{"functionExecutionStatus":{"status":"Failed"}}}')):
            self.http_result = result
            with self.assertRaises(ValueError):
                self.send(tlv("30", metadata("81020410")))
            self.assertEqual(len(self.posts), 1)
