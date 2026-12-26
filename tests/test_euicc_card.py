"""Exercise the direct engine's C ABI boundary with synthetic outputs only."""

import base64
import ctypes as c
import json
import unittest

from core import euicc_card as card


ICCID = "8900000000000000001"
EID = "8" * 32


class FakeAPI:
    ctx = c.c_void_p(123)

    def __init__(self):
        self.calls = []
        self.outputs = {}
        self.fail = set()
        self.freed = []
        self.address = None
        self.checked = False

    @property
    def names(self):
        return [name for name, _ in self.calls]

    def call(self, name, types, *args, restype=c.c_int):
        self.calls.append((name, args))
        if name in self.fail:
            return 3
        if name.startswith("euicc_"):
            assert restype is c.c_char_p
            return {("euicc_profilestate2str", 0): b"disabled",
                    ("euicc_profilestate2str", 1): b"enabled",
                    ("euicc_profileclass2str", 2): b"operational",
                    ("euicc_profilemanagementoperation2str", 0x10): b"delete"}.get((name, args[0]))
        if name in self.outputs:
            output = self.outputs[name]
            if name == "es10c_get_eid":
                c.cast(args[1], types[1])[0] = c.addressof(output)
            elif isinstance(output, (card._Profile, card._Notification, card._Rule)):
                c.cast(args[1], types[1])[0] = c.pointer(output)
            else:
                c.cast(args[1], types[1])[0] = output
        if "_free" in name:
            assert restype is None
        return 0

    def free(self, ptr):
        self.freed.append(ptr.value)

    def set_server(self, value):
        self.address = value

    def check_http(self):
        self.checked = True
        if "http" in self.fail:
            raise ValueError("HTTP status")


def pending(install=False, seq=9, host=b" notify.example.org ", extra=b""):
    def tlv(tag, content):
        size = len(content)
        prefix = bytes([size]) if size < 128 else bytes([129, size])
        return tag + prefix + content

    metadata = tlv(b"\xbf\x2f", tlv(b"\x80", bytes([seq])) + tlv(b"\x0c", host) + extra)
    data = tlv(b"\xbf\x27", metadata) if install else metadata
    # An opaque placeholder also exercises long-form lengths.
    return card._Pending(host, base64.b64encode(tlv(
        b"\xbf\x37" if install else b"\x30", data + tlv(b"\x5f\x37", b"." * 128))))


class CardCommands(unittest.TestCase):
    def setUp(self):
        self.api = FakeAPI()

    def test_chip_fields_and_ownership(self):
        identity = c.create_string_buffer(EID.encode())
        info = card._Info(svn=b"2.2.2")
        info.extCardResource.freeNonVolatileMemory = 145538
        info.certificationDataObject.platformLabel = b"sim"
        info.uiccCapability = (c.c_char_p * 2)(b"usimSupport", None)
        rule = card._Rule(allowedOperators=c.pointer(card._Operator(plmn=b"000001")))
        self.api.outputs.update(es10c_get_eid=identity, es10b_get_rat=rule,
                                es10c_ex_get_euiccinfo2=info)
        result = json.loads(json.dumps(card.run_card(self.api, ["chip", "info"])))
        self.assertEqual(result["eidValue"], EID)
        self.assertEqual(result["rulesAuthorisationTable"][0]["allowedOperators"][0]["plmn"], "000001")
        parsed = result["EUICCInfo2"]
        self.assertEqual(parsed["extCardResource"]["freeNonVolatileMemory"], 145538)
        self.assertEqual(parsed["uiccCapability"], ["usimSupport"])
        self.assertEqual(parsed["certificationDataObject"]["platformLabel"], "sim")
        self.assertEqual(self.api.freed, [c.addressof(identity)])
        self.assertEqual([name for name in self.api.names if "_free" in name],
                         ["es10a_euicc_configured_addresses_free", "es10b_rat_list_free_all",
                          "es10c_ex_euiccinfo2_free"])

    def test_optional_not_available(self):
        self.api.outputs["es10c_get_eid"] = c.create_string_buffer(EID.encode())
        self.api.fail.update({"es10a_get_euicc_configured_addresses", "es10b_get_rat",
                              "es10c_ex_get_euiccinfo2"})
        self.assertEqual(card.run_card(self.api, ["chip", "info"]), {"eidValue": EID})
        self.assertFalse(any("_free" in name for name in self.api.names))

    def test_malformed_eid_is_freed(self):
        self.api.outputs["es10c_get_eid"] = c.create_string_buffer(b"bad")
        with self.assertRaisesRegex(ValueError, "EID"):
            card.run_card(self.api, ["chip", "info"])
        self.assertEqual(len(self.api.freed), 1)
        self.assertEqual(self.api.names, ["es10c_get_eid"])

    def test_six_profiles(self):
        rows = [card._Profile(iccid=str(int(ICCID) + i).encode(), profileState=int(i == 5),
                              profileClass=2, profileNickname="测试".encode()) for i in range(6)]
        for first, second in zip(rows, rows[1:]):
            first.next = c.pointer(second)
        self.api.outputs["es10c_get_profiles_info"] = rows[0]
        profiles = card.run_card(self.api, ["profile", "list"])
        self.assertEqual([item["profileState"] for item in profiles], ["disabled"] * 5 + ["enabled"])
        self.assertEqual([item["iccid"] for item in profiles], [p.iccid.decode() for p in rows])
        self.assertEqual(profiles[0]["profileNickname"], "测试")
        self.assertEqual(profiles[0]["profileClass"], "operational")
        self.assertIsNone(profiles[0]["iconType"])
        self.assertEqual(self.api.names[-1], "es10c_profile_info_list_free_all")

    def test_read_notification_list_has_no_side_effects(self):
        self.api.outputs["es10b_list_notification"] = card._Notification(
            3, 0x10, b" notify.example.org  ", ICCID.encode())
        result = card.run_card(self.api, ["notification", "list"])
        self.assertEqual(result, [{"iccid": ICCID, "seqNumber": 3, "profileManagementOperation": "delete",
                                   "notificationAddress": "notify.example.org"}])
        self.assertEqual(self.api.names, ["es10b_list_notification", "euicc_profilemanagementoperation2str",
                                          "es10b_notification_metadata_list_free_all"])

    def test_empty_queue_differs_from_failure(self):
        self.assertEqual(card.run_card(self.api, ["notification", "list"]), [])
        self.api.fail.update({"es10b_list_notification", "es10c_get_profiles_info"})
        for group in ("notification", "profile"):
            with self.assertRaises(ValueError):
                card.run_card(self.api, [group, "list"])
        self.assertEqual(self.api.names[-2:], ["es10b_list_notification", "es10c_get_profiles_info"])

    def test_delivery_never_removes(self):
        for install in (False, True):
            api = FakeAPI()
            item = pending(install)
            api.outputs["es10b_retrieve_notifications_list"] = item
            card.run_card(api, ["notification", "process", "9"])
            self.assertEqual(api.address, "notify.example.org")
            self.assertTrue(api.checked)
            self.assertEqual(api.names, ["es10b_retrieve_notifications_list", "es9p_handle_notification",
                                         "es10b_pending_notification_free"])
            self.assertEqual(api.calls[1][1][1], item.payload)
        card.run_card(self.api, ["notification", "remove", "9"])
        self.assertEqual(self.api.names, ["es10b_remove_notification_from_list"])
        self.assertEqual(self.api.calls[0][1][1], 9)

    def test_transport_and_server_failures(self):
        for failure in ("es9p_handle_notification", "http"):
            api = FakeAPI()
            api.fail.add(failure)
            api.outputs["es10b_retrieve_notifications_list"] = pending()
            with self.assertRaises(ValueError):
                card.run_card(api, ["notification", "process", "9"])
            self.assertNotIn("es10b_remove_notification_from_list", api.names)
            self.assertEqual(api.names[-1], "es10b_pending_notification_free")

    def test_mismatched_signed_metadata_blocks_forwarding(self):
        for item in (pending(seq=8), pending(install=True, extra=b"\x80\x01\x09"),
                     card._Pending(b"other.example.org", pending().payload),
                     card._Pending(b"notify.example.org", base64.b64encode(b"\x30\x80"))):
            api = FakeAPI()
            api.outputs["es10b_retrieve_notifications_list"] = item
            with self.assertRaises(ValueError):
                card.run_card(api, ["notification", "process", "9"])
            self.assertEqual(api.names, ["es10b_retrieve_notifications_list", "es10b_pending_notification_free"])
            self.assertIsNone(api.address)

    def test_reject_ambiguous_command_or_bulk_target(self):
        for args in (["chip", "purge"], ["profile", "list", "delete"], ["profile", "delete", "1"],
                     ["profile", "delete", "0" * 32], ["profile", "nickname", ICCID, "a\0b"],
                     ["notification", "remove", "-a"], ["notification", "remove", "-1"],
                     ["notification", "process", "2147483648"], ["notification", "process", "1", "2"]):
            with self.assertRaises(ValueError):
                card.run_card(self.api, args)
        self.assertFalse(self.api.names)

    def test_write_targets_and_policy_failure(self):
        card.run_card(self.api, ["profile", "enable", ICCID])
        card.run_card(self.api, ["profile", "disable", ICCID])
        card.run_card(self.api, ["profile", "nickname", ICCID, "测试"])
        self.api.fail.add("es10c_delete_profile")
        with self.assertRaisesRegex(ValueError, r"es10c_delete_profile \(3\)"):
            card.run_card(self.api, ["profile", "delete", ICCID])
        self.assertEqual(self.api.names, ["es10c_enable_profile", "es10c_disable_profile",
                                          "es10c_set_nickname", "es10c_delete_profile"])
        self.assertEqual([args[1:] for _, args in self.api.calls],
                         [(ICCID.encode(), 0), (ICCID.encode(), 0), (ICCID.encode(), "测试".encode()),
                          (ICCID.encode(),)])
