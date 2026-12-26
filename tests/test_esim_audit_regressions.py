"""Offline audit regression suite for SCC-plus eSIM (v1.16.0).

Covers all external audit items (01–12) and offline verification cases:
  - J1, J2, J3 (frontend target/parse state machine & Node VM execution when node is present)
  - T1–T9, EX2 (explicit target binding, conflict rejection, LPA format/OID/confirm, lock timeout safety)
  - P1–P14 (probe unpack/cache safety, notification list failure, cache invalidation, confirm precheck,
            strict TLS without retry, credential/APDU redaction, readback verification, AT CGLA/CCHO/CCHC
            strictness, lpac binary self-test)
  - X1–X5 (BPP failure with card notification, post-terminal exit fault, primary+cleanup APDU error
           preservation, ZIP directory hierarchy preservation, switch reload warning/cache honesty)
  - F4–F6 (split notification process vs remove, offline enable retention, 1 MiB stderr pipe non-blocking)
  - Y1–Y4 (read-only GET overview for viewer, duplicate order deduplication & task query, stale AID
           re-probe, multi-AID chip-info fallback)
  - Z1–Z3 (100% hardware/SMS isolation, 500-chunk stdio APDU simulation, post-terminal timeout preservation)

All identifiers, activation strings, domains (*.invalid), EIDs, ICCIDs, IMSIs, and IMEIs are strictly synthetic.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from config import ConfigManager
from core.esim import (
     KNOWN_ISDR_AIDS,
    PINNED_LPAC_SHA256,
    EsimError,
    EsimManager,
    EsimNotSupportedError,
    normalize_smdp_host,
    parse_lpa_string,
    redact_lpac_args,
)
from core.modem import Modem, ModemError, redact_at_command, redact_at_response
from core.pool import ModemPool
from storage import Store
from web.app import create_app

IMEI_A = "350000000000014"
IMEI_B = "350000000000022"
EID_A = "89049032000000000000000000001111"
EID_B = "89049032000000000000000000002222"
AID_STD = "A0000005591010FFFFFFFF8900000100"
AID_SE0 = "A06573746B6D65FFFF4953442D522030"
AID_SE1 = "A06573746B6D65FFFF4953442D522031"


class FakeModem:
    """In-memory simulated modem that never touches real serial ports."""

    def __init__(
        self,
        port: str = "/dev/fake-tty0",
        imei: str = IMEI_A,
        flight: bool = False,
        ccho_map: dict[str, list[str]] | None = None,
        cchc_ok: bool = True,
        transmit_fn=None,
        iccid: str = "8900000000000000001",
        refresh_err: str = "",
    ):
        self.port = port
        self._imei = imei
        self._flight = flight
        self._ccho_map = {AID_STD: ["+CCHO: 1", "OK"]} if ccho_map is None else ccho_map
        self._cchc_ok = cchc_ok
        self._transmit_fn = transmit_fn
        self._iccid = iccid
        self._refresh_err = refresh_err
        self.cmds: list[str] = []
        self.closed_channels: list[int] = []
        self.sms_deleted: list[int] = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get_imei(self) -> str:
        return self._imei

    def get_flight_mode(self) -> bool:
        return self._flight

    def get_iccid(self) -> str:
        return self._iccid

    def refresh_sim(self) -> None:
        if self._refresh_err:
            raise ModemError(self._refresh_err)

    def sms_delete(self, idx: int) -> None:
        self.sms_deleted.append(idx)

    def _cmd(self, cmd: str, wait_time: float = 0.05, expect_ok: bool = True, keep_final: bool = False) -> list[str]:
        self.cmds.append(cmd)
        if cmd.startswith('AT+CCHO="'):
            aid = cmd.split('"')[1].upper()
            resp = list(self._ccho_map.get(aid, ["ERROR"]))
            if not keep_final and resp and resp[-1] == "OK":
                return resp[:-1]
            return resp
        if cmd.startswith("AT+CCHC="):
            ch = int(cmd.split("=", 1)[1])
            self.closed_channels.append(ch)
            if not self._cchc_ok:
                if expect_ok:
                    raise ModemError(f"{cmd} -> ERROR")
                return ["ERROR"]
            return ["OK"] if keep_final else []
        return ["OK"] if keep_final else []

    def open_logical_channel(self, aid_hex: str) -> int:
        lines = self._cmd(f'AT+CCHO="{aid_hex.upper()}"', expect_ok=False, keep_final=True)
        if not lines or lines[-1] != "OK":
            raise ModemError(f'AT+CCHO="{aid_hex}" -> {lines[-1] if lines else "timeout"}')
        ch = Modem.parse_ccho_channel(lines[:-1])
        if ch is None:
            raise ModemError(f"AT+CCHO: failed to parse channel: {lines}")
        return ch

    def close_logical_channel(self, channel: int) -> bool:
        lines = self._cmd(f"AT+CCHC={int(channel)}", expect_ok=False, keep_final=True)
        return bool(lines) and lines[-1] == "OK"

    def transmit_apdu(self, channel: int, apdu_hex: str) -> str:
        self.cmds.append(f'AT+CGLA={channel},{len(apdu_hex)},"{apdu_hex}"')
        if self._transmit_fn is not None:
            return self._transmit_fn(channel, apdu_hex)
        return "9000"


class FakePopenStream:
    """In-memory subprocess.Popen double for deterministic lpac JSON/stderr tests."""

    def __init__(self, stdout_lines: list[str], stderr_text: str = "", returncode: int = 0, on_stdin=None):
        self._stdout_lines = list(stdout_lines)
        self.stderr = io.StringIO(stderr_text)
        self.returncode = returncode
        self._on_stdin = on_stdin
        self.killed = False
        self.stdin = self._StdinProxy(self)
        self.stdout = iter(self._stdout_lines)

    class _StdinProxy:
        def __init__(self, parent):
            self._p = parent
            self.writes: list[str] = []

        def write(self, s: str) -> int:
            self.writes.append(s)
            if self._p._on_stdin:
                self._p._on_stdin(s)
            return len(s)

        def flush(self) -> None:
            pass

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode

    def poll(self) -> int | None:
        return self.returncode

    def kill(self) -> None:
        self.killed = True


class IsolatedEsimTestCase(unittest.TestCase):
    """Base test case enforcing zero real serial port opens across all tests (Audit Item 12)."""

    def setUp(self):
        self.real_serial_attempts = 0

        def _block_serial(modem_self):
            self.real_serial_attempts += 1
            raise AssertionError(f"Forbidden real serial open attempt on {modem_self.port}")

        self._modem_open_patch = patch("core.modem.Modem.open", new=_block_serial)
        self._modem_open_patch.start()

    def tearDown(self):
        self._modem_open_patch.stop()
        self.assertEqual(self.real_serial_attempts, 0)

    def _make_env(self, td: str):
        cfg = ConfigManager(os.path.join(td, "config.yaml"))
        cfg.update({"data_dir": td, "discovery": {"auto_discover": False}})
        store = Store(os.path.join(td, "scc-plus.db"))
        pool = ModemPool(cfg, store, auto_start_workers=False)
        store.upsert_module(IMEI_A, alias="MOD-A", port="/dev/fake-ttyA")
        store.upsert_module(IMEI_B, alias="MOD-B", port="/dev/fake-ttyB")
        pool._sync_workers_from_db()
        app = create_app(cfg, store, pool, ROOT)
        client = app.test_client()
        r = client.post("/api/login", json={"username": "admin", "password": "admin"})
        self.assertEqual(r.status_code, 200)
        return cfg, store, pool, app, client


class TestAuditSection1And2(IsolatedEsimTestCase):
    """Covers J1–J3, T1–T9, P4, EX2, Section 四, and Z1."""

    def test_z1_hardware_and_sms_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, _, _ = self._make_env(td)
            try:
                fake_m = FakeModem(port="/dev/fake-ttyA", imei=IMEI_A)
                for w in pool.workers.values():
                    self.assertIsNone(w._thread)
                self.assertEqual(fake_m.sms_deleted, [])
            finally:
                pool.stop()
                store.close()

    def test_section4_bundled_binaries_sha256_and_gsma_ca_bundle(self):
        for arch, files in PINNED_LPAC_SHA256.items():
            for rel, expected_sha in files.items():
                full = os.path.join(ROOT, "bin", arch, *rel.split("/"))
                self.assertTrue(os.path.isfile(full), f"Missing {full}")
                with open(full, "rb") as f:
                    actual_sha = hashlib.sha256(f.read()).hexdigest()
                self.assertEqual(actual_sha, expected_sha, f"SHA-256 mismatch for {arch}/{rel}")

        pem_path = os.path.join(ROOT, "bin", "gsma-ci-bundle.pem")
        self.assertTrue(os.path.isfile(pem_path))
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cafile=pem_path)
        with open(pem_path, "r", encoding="utf-8") as f:
            pem_txt = f.read()
        self.assertEqual(pem_txt.count("-----BEGIN CERTIFICATE-----"), 5)

    def test_j1_j2_j3_frontend_state_machine(self):
        js_path = os.path.join(ROOT, "web", "static", "app.js")
        with open(js_path, "r", encoding="utf-8") as f:
            js_src = f.read()

        # Structural contract assertions (always verified even when Node is absent)
        self.assertIn("let _esimFormState =", js_src)
        self.assertIn("resetEsimDownloadForm(true);", js_src)
        self.assertIn("if (_esimFormState.parsing)", js_src)
        self.assertIn("_esimFormState.boundImei !== m.imei", js_src)
        self.assertIn("rawLpa !== _esimFormState.parsedRaw", js_src)
        self.assertIn("_esimFormState.confirmRequired && !confirm_code", js_src)

        node_bin = shutil.which("node")
        if not node_bin:
            return

        # Execute real J1, J2, J3 sequences in Node VM when Node.js is available
        harness = r"""
const vm = require('vm');
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const code = src.slice(src.indexOf('function currentMod()'), src.indexOf('// ==================== QMI Data'));
const assert = require('assert').strict;

const els = {};
function makeEl(id) {
  return {
    id, value: '', textContent: '', innerHTML: '', disabled: false,
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); },
      remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); }
    },
    querySelector() { return null; }
  };
}
function $(id) {
  if (!els[id]) els[id] = makeEl(id);
  return els[id];
}

const downloadCalls = [], deleteCalls = [], polls = [], toasts = [];
let overview = { ok: true, has_esim: true, eid: 'EID-TEST', aid: 'AID-TEST', profiles: [] };
const storage = new Map();
let response = { ok: false, transportError: true };
let parseHandler = async (body) => ({ ok: true, smdp: 'a.invalid', matching_id: 'OLD', confirm_required: false, oid: '', allow_empty_mid: true });

const sandbox = {
  $,
  state: {
    tab: 'devices', devSub: 'esim', selectedImei: '350000000000014',
    modules: [
      { imei: '350000000000014', alias: 'MOD-A', port: '/dev/fakeA', online: true, enabled: true },
      { imei: '350000000000022', alias: 'MOD-B', port: '/dev/fakeB', online: true, enabled: true },
    ]
  },
  REG_MAP: {},
  esc: (s) => String(s ?? ''),
  renderSignal: () => '',
  isViewer: () => false,
  switchDevSub: () => {},
  loadDashboard: async () => {},
  toast: (...args) => toasts.push(args),
  confirm: () => true,
  prompt: () => '',
  setInterval, clearInterval, setTimeout, clearTimeout,
  document: { querySelectorAll: () => [], addEventListener: () => {}, getElementById: $ },
  window: {
    crypto: require('crypto').webcrypto,
    localStorage: {
      setItem(k, v) { storage.set(k, v); },
      getItem(k) { return storage.get(k) || null; },
      removeItem(k) { storage.delete(k); }
    }
  },
  api: async (url, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : {};
    if (url === '/api/esim/parse_lpa') return await parseHandler(body);
    if (url === '/api/esim/download') {
      downloadCalls.push(body);
      return response;
    }
    if (url === '/api/esim/delete') {
      deleteCalls.push(body);
      return response;
    }
    if (url.startsWith('/api/esim/download/task/')) {
      polls.push(url);
      return { ok: true, task: { task_id: url.split('/').pop(), status: 'verification_required' } };
    }
    if (url.startsWith('/api/esim/overview?')) return overview;
    throw new Error('Unexpected endpoint ' + url);
  }
};
vm.createContext(sandbox);
vm.runInContext(code, sandbox);

(async () => {
  await sandbox.loadEsim(true);
  sandbox.toggleEsimDownload(true);
  // J1: Parse order A, fill TEST-A, switch input to order B with pending parse, click download
  $('esim-lpa-raw').value = 'LPA:1$a.invalid$OLD';
  await sandbox.parseLpaInput();
  $('esim-confirm').value = 'TEST-A';

  let resolveB;
  parseHandler = () => new Promise((r) => { resolveB = r; });
  $('esim-lpa-raw').value = 'LPA:1$b.invalid$NEW$$1';
  const pB = sandbox.parseLpaInput();
  await sandbox.downloadEsim();
  if (downloadCalls.length !== 0) throw new Error('J1 failed: expected 0 download calls while parsing');

  resolveB({ ok: true, smdp: 'b.invalid', matching_id: 'NEW', confirm_required: true, oid: '', allow_empty_mid: true });
  await pB;

  // J2: Switch selected module from A to B -> old credentials must NOT submit to B
  sandbox.selectDevice('350000000000022');
  await sandbox.downloadEsim();
  if (downloadCalls.length !== 0) throw new Error('J2 failed: expected 0 download calls after module switch');

  // J3: Enter invalid LPA text, parse fails, click download -> 0 calls
  await sandbox.loadEsim(true);
  sandbox.toggleEsimDownload(true);
  parseHandler = async () => ({ ok: false, error: 'bad format' });
  $('esim-lpa-raw').value = 'INVALID_LPA_STRING';
  await sandbox.parseLpaInput();
  await sandbox.downloadEsim();
  if (downloadCalls.length !== 0) throw new Error('J3 failed: expected 0 download calls after parse failure');

  // Stale QR decode after a different manual order, target switch or new image.
  parseHandler = async ({lpa}) => ({ ok: true, smdp: 'b.invalid', matching_id: lpa.split('$')[2] });
  sandbox.createImageBitmap = async blob => blob;
  const pending = {};
  sandbox.BarcodeDetector = sandbox.window.BarcodeDetector = class {
    detect(key) { return new Promise(resolve => { pending[key] = resolve; }); }
  };
  const late = sandbox.decodeQrImage('late');
  await sandbox.downloadEsim();
  assert.equal(downloadCalls.length, 0);
  $('esim-lpa-raw').value = 'LPA:1$b.invalid$MANUAL';
  sandbox.onLpaRawInput();
  await sandbox.parseLpaInput();
  pending.late([{ rawValue: 'LPA:1$b.invalid$STALE' }]);
  await late;
  assert.equal($('esim-mid').value, 'MANUAL');
  const old = sandbox.decodeQrImage('old');
  await new Promise(setImmediate);
  const newest = sandbox.decodeQrImage('new');
  await new Promise(setImmediate);
  pending.new([{ rawValue: 'LPA:1$b.invalid$RIGHT' }]);
  await newest;
  pending.old([{ rawValue: 'LPA:1$b.invalid$WRONG' }]);
  await old;
  assert.equal($('esim-mid').value, 'RIGHT');
  const beforeSwitch = sandbox.decodeQrImage('swap');
  await new Promise(setImmediate);
  sandbox.selectDevice('350000000000014');
  await sandbox.loadEsim(true);
  sandbox.toggleEsimDownload(true);
  pending.swap([{ rawValue: 'LPA:1$b.invalid$WRONG' }]);
  await beforeSwitch;
  assert.equal($('esim-lpa-raw').value, '');

  // A failed probe, missing identity, or ambiguous ICCIDs must invalidate both writes.
  const valid = overview;
  for (const invalid of [{ok:false}, {...valid, eid:''}, {...valid, aid:''},
      {...valid, profiles:[{iccid:'123'},{iccid:'123'}]}]) {
    $('esim-smdp').value = 'b.invalid';
    $('esim-mid').value = 'OLD';
    overview = invalid;
    await sandbox.loadEsim(true);
    await sandbox.downloadEsim();
    await sandbox.deleteEsim('123');
    assert.equal(downloadCalls.length + deleteCalls.length, 0);
    assert.equal($('esim-mid').value, '');
    assert.equal($('btn-esim-dl').disabled, true);
    overview = valid;
    await sandbox.loadEsim(true);
    sandbox.toggleEsimDownload(true);
  }

  // POST connection loss: read the original task id once, never replay the order.
  $('esim-lpa-raw').value = 'LPA:1$b.invalid$RIGHT';
  await sandbox.parseLpaInput();
  const first = sandbox.downloadEsim();
  assert.equal(storage.size, 1);
  assert.ok(!JSON.stringify([...storage.values()]).includes('RIGHT'));
  await sandbox.downloadEsim();
  await first;
  assert.equal(downloadCalls.length, 1);
  const sent = downloadCalls[0];
  assert.match(sent.task_id, /^esim-dl-[a-f0-9]{32}$/);
  assert.equal(sent.matching_id, 'RIGHT');
  assert.equal(sent.eid, valid.eid);
  assert.equal(sent.aid, valid.aid);
  assert.equal(sent.module, sandbox.state.selectedImei);
  assert.deepEqual(polls, ['/api/esim/download/task/' + sent.task_id]);
  assert.equal(storage.size, 0);
  assert.ok(toasts.at(-1)[0].includes('请勿重复提交'));
  await sandbox.downloadEsim();
  assert.equal(downloadCalls.length, 1);

  // A delete starts from the rendered row, including names containing quotes.
  let button;
  $('esim-profiles').querySelectorAll = () => {
    button = {dataset:{op:'delete'}};
    return [{dataset:{profile:'0'}, querySelectorAll:() => [button]}];
  };
  overview = {...valid, profiles:[{iccid:'123', profileNickname:"User's SIM"}]};
  await sandbox.loadEsim(true);
  const stale = button;
  overview = {...overview, eid:'EID-OTHER'};
  await sandbox.loadEsim(true);
  await stale.onclick();
  assert.equal(deleteCalls.length, 0);
  await button.onclick();
  assert.equal(deleteCalls.length, 1);
  assert.equal(deleteCalls[0].eid, 'EID-OTHER');
  assert.equal(deleteCalls[0].iccid, '123');
  assert.notEqual(deleteCalls[0].task_id, sent.task_id);
  assert.equal(polls[1], '/api/esim/download/task/' + deleteCalls[0].task_id);

  console.log('NODE_VM_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        proc = subprocess.run(
            [node_bin, "-", js_path], input=harness, capture_output=True, encoding="utf-8", timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("NODE_VM_OK", proc.stdout)

    def test_t1_t2_t3_t5_api_target_binding_and_conflicts(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, client = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                esim_mgr._aid_cache[IMEI_A] = ("GSMA 标准", AID_STD)
                esim_mgr._aid_cache[IMEI_B] = ("GSMA 标准", AID_STD)

                dl_calls = []

                def _spy_exec(port, args, aid_hex="", timeout=45, secrets=None, task_id=""):
                    if args == ["chip", "info"]:
                        eid = EID_A if port.endswith("A") else EID_B
                        return {"ok": True, "data": {"eidValue": eid, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 180000}}}}
                    if list(args[:2]) == ["profile", "download"]:
                        dl_calls.append((port, args))
                    return {"ok": True, "data": []}

                with patch.object(esim_mgr, "_exec_lpac", side_effect=_spy_exec), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A if port.endswith("A") else IMEI_B)
                ):
                    # T1: Omitted module with 2 workers -> HTTP 400, 0 calls
                    r1 = client.post("/api/esim/download", json={"lpa": "LPA:1$server.invalid$TEST"})
                    self.assertEqual(r1.status_code, 400)
                    self.assertFalse(r1.get_json()["ok"])
                    self.assertEqual(len(dl_calls), 0)

                    # T2: Query module=A conflicts with JSON module=B -> HTTP 400, 0 calls
                    r2 = client.post(
                        f"/api/esim/download?module={IMEI_A}",
                        json={"module": IMEI_B, "lpa": "LPA:1$server.invalid$TEST"},
                    )
                    self.assertEqual(r2.status_code, 400)
                    self.assertFalse(r2.get_json()["ok"])
                    self.assertEqual(len(dl_calls), 0)

                    # T3a: Module B selected, but wrong expected EID -> blocked before profile download
                    r3 = client.post(
                        "/api/esim/download",
                        json={"aid": AID_STD, "module": IMEI_B, "eid": "wrongCard", "lpa": "LPA:1$server.invalid$TEST"},
                    )
                    self.assertFalse(r3.get_json()["ok"])
                    self.assertIn("EID 不匹配", r3.get_json()["error"])
                    self.assertEqual(len(dl_calls), 0)

                    # T5: Conflicting new LPA and stale non-empty smdp/matching_id -> HTTP 400, 0 calls
                    r5 = client.post(
                        "/api/esim/download",
                        json={
                            "aid": AID_STD, "module": IMEI_A, "eid": EID_A,
                            "lpa": "LPA:1$new.invalid$NEW_TOKEN",
                            "smdp": "old.invalid",
                            "matching_id": "OLD_TOKEN",
                        },
                    )
                    self.assertEqual(r5.status_code, 400)
                    self.assertFalse(r5.get_json()["ok"])
                    self.assertEqual(len(dl_calls), 0)

                # T3b: Physical USB modem swapped on port (Modem reports IMEI_A on worker B's port even after _imei_verified=True)
                w_b = pool.get_worker(IMEI_B)
                w_b._imei_verified = True
                with patch.object(esim_mgr, "_exec_lpac", side_effect=_spy_exec), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A)
                ):
                    r3b = client.post(
                        "/api/esim/download",
                        json={"aid": AID_STD, "module": IMEI_B, "eid": EID_B, "lpa": "LPA:1$server.invalid$TEST"},
                    )
                    self.assertFalse(r3b.get_json()["ok"])
                    self.assertIn("IMEI 不匹配", r3b.get_json()["error"])
                    self.assertEqual(len(dl_calls), 0)
            finally:
                pool.stop()
                store.close()

    def test_t4_t7_t8_p4_ex2_lpa_parsing_confirm_oid_and_host_norm(self):
        # T7: Manual `1$server.invalid$TEST` accepted
        p7 = parse_lpa_string("1$server.invalid$TEST")
        self.assertTrue(p7["ok"])
        self.assertEqual(p7["smdp"], "server.invalid")
        self.assertEqual(p7["matching_id"], "TEST")

        # T8: Unsupported version `LPA:9$server.invalid$TEST` rejected
        p8 = parse_lpa_string("LPA:9$server.invalid$TEST")
        self.assertFalse(p8["ok"])
        self.assertIn("版本", p8["error"])

        # EX2: Host normalization strips https:// and trailing /, rejects http://, paths, queries, credentials
        self.assertEqual(normalize_smdp_host("https://test.invalid/"), "test.invalid")
        self.assertEqual(normalize_smdp_host("test.invalid:8443"), "test.invalid:8443")
        for bad_host in (
            "http://test.invalid",
            "https://test.invalid/gsma/es9",
            "https://user:pass@test.invalid/",
            "test.invalid/path",
            "test.invalid?foo=1",
        ):
            with self.assertRaises(EsimError):
                normalize_smdp_host(bad_host)

        # T4: Empty MatchingID (`LPA:1$server.invalid$`) vs OID (`LPA:1$server.invalid$$1.2.3`)
        p_empty = parse_lpa_string("LPA:1$server.invalid$")
        self.assertTrue(p_empty["ok"])
        self.assertEqual(p_empty["matching_id"], "")
        self.assertTrue(p_empty["allow_empty_mid"])

        p_oid = parse_lpa_string("LPA:1$server.invalid$$1.2.3")
        self.assertTrue(p_oid["ok"])
        self.assertEqual(p_oid["oid"], "1.2.3")

        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, client = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                w_a = pool.get_worker(IMEI_A)
                exec_calls = []

                def _spy(port, args, **kw):
                    exec_calls.append(args)
                    if args == ["chip", "info"]:
                        return {"ok": True, "data": {"eidValue": EID_A, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 180000}}}}
                    if args == ["profile", "list"]:
                        if any(a[:2] == ["profile", "download"] for a in exec_calls):
                            return {"ok": True, "data": [{"iccid": "8900000000000005551", "profileState": "disabled"}]}
                        return {"ok": True, "data": []}
                    if args == ["notification", "list"]:
                        return {"ok": True, "data": []}
                    if args[:2] == ["profile", "download"]:
                        return {"ok": True, "lpa_reported_ok": True, "data": {"iccid": "8900000000000005551", "seqNumber": 1}}
                    return {"ok": True, "data": None}

                # P4: `LPA:1$host.invalid$DEMO$$1` without confirm_code -> blocked before _exec_lpac
                with patch.object(esim_mgr, "_exec_lpac", side_effect=_spy):
                    r_p4 = client.post(
                        "/api/esim/download",
                        json={"aid": AID_STD, "module": IMEI_A, "eid": EID_A, "lpa": "LPA:1$host.invalid$DEMO$$1"},
                    ).get_json()
                    self.assertFalse(r_p4["ok"])
                    self.assertIn("确认码", r_p4["error"])
                    self.assertEqual(len(exec_calls), 0)

                    # T4 OID: must NOT say "Matching ID 必填", must safely block OID with 0 executor calls
                    r_oid = client.post(
                        "/api/esim/download",
                        json={"aid": AID_STD, "module": IMEI_A, "eid": EID_A, "lpa": "LPA:1$server.invalid$$1.2.3"},
                    ).get_json()
                    self.assertFalse(r_oid["ok"])
                    self.assertNotIn("Matching ID 必填", r_oid["error"])
                    self.assertIn("OID", r_oid["error"])
                    self.assertEqual(len(exec_calls), 0)

                    # T4 Empty MatchingID without OID: allowed and omits `-m`
                    esim_mgr._aid_cache[IMEI_A] = ("GSMA 标准", AID_STD)
                    with patch("core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A)):
                        r_emp = esim_mgr.download_profile(w_a, "server.invalid", "", allow_empty_mid=True, expected_eid=EID_A)
                    self.assertTrue(r_emp["ok"])
                    dl_cmd = next(a for a in exec_calls if a[:2] == ["profile", "download"])
                    self.assertNotIn("-m", dl_cmd)
            finally:
                pool.stop()
                store.close()

    def test_t9_lock_timeout_never_clears_holder_busy_or_paused(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, _ = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                w_a = pool.get_worker(IMEI_A)
                entered = threading.Event()
                release = threading.Event()

                def _holder():
                    def _slow_op(port):
                        entered.set()
                        release.wait(timeout=3.0)
                        return "done"

                    return esim_mgr._run_serialized(w_a, _slow_op, lock_timeout=2.0)

                t1 = threading.Thread(target=_holder)
                t1.start()
                self.assertTrue(entered.wait(timeout=2.0))

                # Second caller times out waiting for worker._io_lock
                with self.assertRaises(EsimError):
                    esim_mgr._run_serialized(w_a, lambda p: "never", lock_timeout=0.05)

                # Holder is STILL running -> busy_op and _paused MUST remain intact!
                self.assertEqual(w_a.get_snapshot()["busy_op"], "esim")
                self.assertTrue(w_a._paused.is_set())

                release.set()
                t1.join(timeout=2.0)
                self.assertEqual(w_a.get_snapshot()["busy_op"], "")
                self.assertFalse(w_a._paused.is_set())
            finally:
                pool.stop()
                store.close()


class TestAuditDownloadAndSubprocess(IsolatedEsimTestCase):
    """Covers P3, P6, P7, P8, X1, X2, X3, Y2, Y3, Y4, F6, Z2, Z3."""

    def setUp(self):
        super().setUp()
        # Fake child processes only implement the test protocol, not Linux self-tests.
        ready = patch.object(EsimManager, "_self_check", return_value={"runnable": True})
        ready.start()
        self.addCleanup(ready.stop)

    def test_p6_mixed_bpp_failure_and_cancel_tls_stderr_never_retries_or_disables_ssl(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, _ = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                esim_mgr._aid_cache[IMEI_A] = ("GSMA 标准", AID_STD)
                w_a = pool.get_worker(IMEI_A)

                fake_lpac = os.path.join(td, "fake-lpac")
                with open(fake_lpac, "w", encoding="utf-8") as f:
                    f.write("stub")

                popen_calls: list[tuple[list[str], str]] = []

                def _fake_popen(cmd, env=None, **kwargs):
                    args = cmd[1:]
                    ssl_flag = (env or {}).get("LPAC_HTTP_SSL_VERIFY", "")
                    popen_calls.append((args, ssl_flag))
                    if args == ["chip", "info"]:
                        return FakePopenStream(
                            [json.dumps({"type": "lpa", "payload": {"code": 0, "message": "success", "data": {"eidValue": EID_A, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 180000}}}}}) + "\n"],
                            returncode=0,
                        )
                    if args == ["profile", "list"]:
                        return FakePopenStream([json.dumps({"type": "lpa", "payload": {"code": 0, "message": "success", "data": []}}) + "\n"], returncode=0)
                    if args == ["notification", "list"]:
                        return FakePopenStream([json.dumps({"type": "lpa", "payload": {"code": 0, "message": "success", "data": []}}) + "\n"], returncode=0)
                    if args[:2] == ["profile", "download"]:
                        lines = [
                            '{"type":"progress","payload":{"code":0,"message":"es10b_load_bound_profile_package"}}\n',
                            '{"type":"progress","payload":{"code":0,"message":"es9p_cancel_session"}}\n',
                            '{"type":"lpa","payload":{"code":-1,"message":"es10b_load_bound_profile_package","data":"load_profile_elements,interruption"}}\n',
                        ]
                        return FakePopenStream(lines, stderr_text="libcurl: TLS handshake failed: SIMULATED\n", returncode=255)
                    raise AssertionError(f"Unexpected command {args}")

                with patch.object(esim_mgr, "find_lpac", return_value=fake_lpac), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A)
                ), patch("subprocess.Popen", side_effect=_fake_popen):
                    result = esim_mgr.download_profile(w_a, "smdp.test.invalid", "TEST-P6", expected_eid=EID_A)
                    self.assertEqual(result["status"], "verification_required")

                dl_invocations = [c for c in popen_calls if c[0][:2] == ["profile", "download"]]
                self.assertEqual(len(dl_invocations), 1)
                self.assertTrue(all(ssl_v == "true" for _, ssl_v in popen_calls))
                self.assertIn("interruption", result["error"])
            finally:
                pool.stop()
                store.close()

    def test_p7_credentials_and_apdu_hex_redacted_across_logs_and_errors(self):
        sentinel_mid = "SENTINEL_MID_778899"
        sentinel_cc = "SENTINEL_CC_112233"
        sentinel_apdu = "80E2910010AABBCCDDEEFF00112233445566"

        # Unit check on helper redactors
        red_args = redact_lpac_args(["profile", "download", "-s", "smdp.test.invalid", "-m", sentinel_mid, "-c", sentinel_cc, "-i", IMEI_A])
        self.assertNotIn(sentinel_mid, red_args)
        self.assertNotIn(sentinel_cc, red_args)
        self.assertNotIn(IMEI_A, red_args)
        self.assertNotIn(sentinel_apdu, redact_at_command(f'AT+CGLA=1,72,"{sentinel_apdu}"'))
        self.assertNotIn(sentinel_apdu, redact_at_response(f'+CGLA: 72,"{sentinel_apdu}"'))

        log_stream = io.StringIO()
        handler = logging.StreamHandler(log_stream)
        handler.setLevel(logging.DEBUG)
        root_logger = logging.getLogger("scc-plus")
        prev_level = root_logger.level
        root_logger.setLevel(logging.DEBUG)
        root_logger.addHandler(handler)

        try:
            with tempfile.TemporaryDirectory() as td:
                cfg, store, pool, app, _ = self._make_env(td)
                try:
                    esim_mgr: EsimManager = app.config["SCC_ESIM"]
                    esim_mgr._aid_cache[IMEI_A] = ("GSMA 标准", AID_STD)
                    w_a = pool.get_worker(IMEI_A)
                    fake_lpac = os.path.join(td, "fake-lpac")
                    with open(fake_lpac, "w", encoding="utf-8") as f:
                        f.write("stub")

                    def _tx_fail(ch, apdu_hex):
                        cmd_safe = redact_at_command(f'AT+CGLA={ch},{len(apdu_hex)},"{apdu_hex}"')
                        raise ModemError(f"{cmd_safe} -> +CME ERROR: 50")

                    def _fake_popen(cmd, env=None, **kwargs):
                        args = cmd[1:]
                        if args == ["chip", "info"]:
                            return FakePopenStream([json.dumps({"type": "lpa", "payload": {"code": 0, "data": {"eidValue": EID_A, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 180000}}}}}) + "\n"])
                        if args in (["profile", "list"], ["notification", "list"]):
                            return FakePopenStream([json.dumps({"type": "lpa", "payload": {"code": 0, "data": []}}) + "\n"])
                        if args[:2] == ["profile", "download"]:
                            lines = [
                                '{"type":"apdu","payload":{"func":"logic_channel_open","param":"A0000005591010FFFFFFFF8900000100"}}\n',
                                json.dumps({"type": "apdu", "payload": {"func": "transmit", "param": sentinel_apdu}}) + "\n",
                                json.dumps({"type": "lpa", "payload": {"code": -1, "message": "es9p_authenticate_client", "data": f"refused {sentinel_mid} {sentinel_cc}"}}) + "\n",
                            ]
                            return FakePopenStream(lines, stderr_text=f"debug mid={sentinel_mid} cc={sentinel_cc}\n", returncode=1)
                        raise AssertionError(args)

                    with patch.object(esim_mgr, "find_lpac", return_value=fake_lpac), patch(
                        "core.modem.Modem",
                        side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A, transmit_fn=_tx_fail),
                    ), patch("subprocess.Popen", side_effect=_fake_popen):
                        result = esim_mgr.download_profile(
                            w_a, "smdp.test.invalid", sentinel_mid, confirm_code=sentinel_cc,
                            confirm_required=True, expected_eid=EID_A,
                        )
                    # A transport fault + arbitrary "refused" text is not proof of rejection.
                    self.assertEqual(result["status"], "verification_required")
                    self.assertTrue(result["diagnostics"]["apdu_failed"])
                    err_text = json.dumps(result)
                    with open(esim_mgr.journal.path, "rb") as journal:
                        tasks_dump = journal.read().decode("utf-8", errors="replace")
                finally:
                    pool.stop()
                    store.close()
        finally:
            root_logger.removeHandler(handler)
            root_logger.setLevel(prev_level)

        combined = log_stream.getvalue() + "\n" + err_text + "\n" + tasks_dump
        self.assertNotIn(sentinel_mid, combined)
        self.assertNotIn(sentinel_cc, combined)
        self.assertNotIn(sentinel_apdu, combined)

    def test_p3_p8_x1_x2_x3_y2_download_outcomes_cache_and_dedup(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, client = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                esim_mgr._aid_cache[IMEI_A] = ("GSMA 标准", AID_STD)
                w_a = pool.get_worker(IMEI_A)

                # P3: Timeout during download MUST invalidate stale _overview_cache
                esim_mgr._overview_cache[IMEI_A] = {"ok": True, "has_esim": True, "eid": EID_A, "profiles": [{"iccid": "8900000000000000001"}]}

                def _timeout_exec(port, args, **kw):
                    if args == ["chip", "info"]:
                        return {"ok": True, "data": {"eidValue": EID_A, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 180000}}}}
                    if args in (["profile", "list"], ["notification", "list"]):
                        return {"ok": True, "data": []}
                    if args[:2] == ["profile", "download"]:
                        raise EsimError("模拟超时")
                    return {"ok": True, "data": []}

                with patch.object(esim_mgr, "_exec_lpac", side_effect=_timeout_exec), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A)
                ):
                    timed = esim_mgr.download_profile(w_a, "smdp.test.invalid", "TEST-P3", expected_eid=EID_A)
                    self.assertEqual(timed["status"], "verification_required")
                    self.assertIn("模拟超时", timed["error"])
                self.assertNotIn(IMEI_A, esim_mgr._overview_cache)

                # P8a: code=0, data={iccid:None, seqNumber:0}, preview metadata had target ICCID, but readback shows 0 new profiles -> verification_required (ok=False)
                target_icc = "8900000000000008881"

                def _p8_unverified(port, args, **kw):
                    if args == ["chip", "info"]:
                        return {"ok": True, "data": {"eidValue": EID_A, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 180000}}}}
                    if args in (["profile", "list"], ["notification", "list"]):
                        return {"ok": True, "data": []}
                    if args[:2] == ["profile", "download"]:
                        return {
                            "ok": True,
                            "lpa_reported_ok": True,
                            "preview_iccid": target_icc,
                            "data": {"iccid": None, "seqNumber": 0},
                        }
                    return {"ok": True, "data": None}

                with patch.object(esim_mgr, "_exec_lpac", side_effect=_p8_unverified), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A)
                ):
                    r_p8a = esim_mgr.download_profile(w_a, "smdp.test.invalid", "TEST-P8A", expected_eid=EID_A)
                self.assertFalse(r_p8a["ok"])
                self.assertEqual(r_p8a["status"], "verification_required")

                # Y2: Immediate duplicate submission of TEST-P8A is blocked by deduplication, and task is queryable via API
                with patch.object(esim_mgr, "_exec_lpac", side_effect=_p8_unverified), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A)
                ):
                    with self.assertRaises(EsimError) as dup_ctx:
                        esim_mgr.download_profile(w_a, "smdp.test.invalid", "TEST-P8A", expected_eid=EID_A)
                    self.assertIn(r_p8a["task_id"], str(dup_ctx.exception))

                r_task = client.get(f"/api/esim/download/task/{r_p8a['task_id']}").get_json()
                self.assertTrue(r_task["ok"])
                self.assertEqual(r_task["task"]["status"], "verification_required")
                self.assertNotIn("TEST-P8A", json.dumps(r_task))

                # P8b: Same code=0, data={iccid:None, seqNumber:0}, but readback confirms target_icc added on same EID -> installed_confirmed (ok=True)
                p8b_state = {"dl": False}

                def _p8_confirmed(port, args, **kw):
                    if args == ["chip", "info"]:
                        return {"ok": True, "data": {"eidValue": EID_A, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 150000}}}}
                    if args == ["profile", "list"]:
                        return {"ok": True, "data": [{"iccid": target_icc, "profileState": "disabled"}] if p8b_state["dl"] else []}
                    if args == ["notification", "list"]:
                        return {"ok": True, "data": []}
                    if args[:2] == ["profile", "download"]:
                        p8b_state["dl"] = True
                        return {"ok": True, "lpa_reported_ok": True, "preview_iccid": target_icc, "data": {"iccid": None, "seqNumber": 0}}
                    return {"ok": True, "data": None}

                with patch.object(esim_mgr, "_exec_lpac", side_effect=_p8_confirmed), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A)
                ):
                    r_p8b = esim_mgr.download_profile(w_a, "smdp.test.invalid", "TEST-P8B", expected_eid=EID_A)
                self.assertTrue(r_p8b["ok"])
                self.assertEqual(r_p8b["status"], "installed_confirmed")
                self.assertEqual(r_p8b["iccid"], target_icc)

                # X1: Explicit BPP insufficient_memory failure WITH card-generated failure install notification seq=31
                esim_mgr._overview_cache[IMEI_A] = {"ok": True, "has_esim": True, "eid": EID_A, "profiles": []}
                x1_calls = []
                x1_state = {"dl": False, "removed_31": False}

                def _x1_exec(port, args, **kw):
                    x1_calls.append(tuple(args))
                    if args == ["chip", "info"]:
                        return {"ok": True, "data": {"eidValue": EID_A, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 120000}}}}
                    if args == ["profile", "list"]:
                        return {"ok": True, "data": []}
                    if args == ["notification", "list"]:
                        if x1_state["dl"] and not x1_state["removed_31"]:
                            return {"ok": True, "data": [{"seqNumber": 31, "profileManagementOperation": "install", "notificationAddress": "smdp.test.invalid", "iccid": ""}]}
                        return {"ok": True, "data": [{"seqNumber": 30, "profileManagementOperation": "enable", "notificationAddress": "a.invalid", "iccid": "8900000000000000001"}]}
                    if args[:2] == ["profile", "download"]:
                        x1_state["dl"] = True
                        return {
                            "ok": False,
                            "lpa_reported_ok": False,
                            "load_started": True,
                            "bpp_result": {"seqNumber": 31},
                            "error": "es10b_load_bound_profile_package: install_failed_due_to_insufficient_memory_for_profile",
                        }
                    if args == ["notification", "process", "31"]:
                        return {"ok": True, "data": None}
                    if args == ["notification", "remove", "31"]:
                        x1_state["removed_31"] = True
                        return {"ok": True, "data": None}
                    return {"ok": True, "data": None}

                with patch.object(esim_mgr, "_exec_lpac", side_effect=_x1_exec), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A)
                ):
                    result = esim_mgr.download_profile(w_a, "smdp.test.invalid", "TEST-X1", expected_eid=EID_A)
                self.assertEqual(result["status"], "verification_required")
                self.assertIn("空间不足", result["error"])
                self.assertIn(("notification", "process", "31"), x1_calls)
                self.assertIn(("notification", "remove", "31"), x1_calls)
                self.assertNotIn(IMEI_A, esim_mgr._overview_cache)

                # X2 & X3 via real `_exec_lpac` parser
                fake_lpac = os.path.join(td, "fake-lpac")
                with open(fake_lpac, "w", encoding="utf-8") as f:
                    f.write("stub")

                # X2: Terminal code=0 followed by driver cleanup error and exit code 1 -> preserves lpa_reported_ok=True + cleanup_err
                def _x2_popen(cmd, **kw):
                    lines = [
                        '{"type":"lpa","payload":{"code":0,"message":"success","data":{"iccid":"8900000000000006661","seqNumber":9}}}\n',
                        '{"type":"driver","payload":{"code":-1,"message":"CLEANUP_CLOSE_FAULT"}}\n',
                    ]
                    return FakePopenStream(lines, returncode=1)

                with patch.object(esim_mgr, "find_lpac", return_value=fake_lpac), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A)
                ), patch("subprocess.Popen", side_effect=_x2_popen):
                    r_x2 = esim_mgr._exec_lpac("/dev/fake-ttyA", ["profile", "download", "-s", "smdp.test.invalid"], aid_hex=AID_STD)
                self.assertFalse(r_x2["ok"])
                self.assertTrue(r_x2["lpa_reported_ok"])
                self.assertTrue(r_x2["post_terminal_fault"])
                self.assertIn("CLEANUP_CLOSE_FAULT", r_x2["cleanup_err"])

                # X3: Primary transmit throws PRIMARY_ERR, cancel stage transmit throws CLEANUP_ERR -> both preserved!
                tx_step = {"n": 0}

                def _x3_tx(ch, apdu):
                    tx_step["n"] += 1
                    if tx_step["n"] == 1:
                        raise ModemError("PRIMARY_APDU_TIMEOUT")
                    raise ModemError("CLEANUP_CANCEL_ERR")

                def _x3_popen(cmd, **kw):
                    lines = [
                        '{"type":"apdu","payload":{"func":"logic_channel_open","param":"A0000005591010FFFFFFFF8900000100"}}\n',
                        '{"type":"progress","payload":{"code":0,"message":"es10b_load_bound_profile_package"}}\n',
                        '{"type":"apdu","payload":{"func":"transmit","param":"81E2910002BF3E"}}\n',
                        '{"type":"progress","payload":{"code":0,"message":"es10b_cancel_session"}}\n',
                        '{"type":"apdu","payload":{"func":"transmit","param":"81E2910002BF41"}}\n',
                        '{"type":"lpa","payload":{"code":-1,"message":"es10b_load_bound_profile_package","data":"unknown,unknown"}}\n',
                    ]
                    return FakePopenStream(lines, returncode=1)

                with patch.object(esim_mgr, "find_lpac", return_value=fake_lpac), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A, transmit_fn=_x3_tx)
                ), patch("subprocess.Popen", side_effect=_x3_popen):
                    r_x3 = esim_mgr._exec_lpac("/dev/fake-ttyA", ["profile", "download", "-s", "smdp.test.invalid"], aid_hex=AID_STD)
                self.assertIn("PRIMARY_APDU_TIMEOUT", r_x3["first_apdu_err"])
                self.assertIn("CLEANUP_CANCEL_ERR", r_x3["cleanup_err"])
                self.assertIn("PRIMARY_APDU_TIMEOUT", r_x3["error"])
                self.assertIn("CLEANUP_CANCEL_ERR", r_x3["error"])
            finally:
                pool.stop()
                store.close()

    def test_y3_y4_stale_cached_aid_reprobe_and_multi_aid_chip_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, _ = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                # Y3 + Y4 combined:
                # 1) Stale AID_STD is cached, but `chip info` on AID_STD now fails (card swapped to dual-SE card)
                # 2) AT probe finds BOTH AID_SE0 and AID_SE1 openable
                # 3) AID_SE0 fails `chip info`, AID_SE1 succeeds with EID_B -> must select AID_SE1!
                esim_mgr._aid_cache[IMEI_A] = ("GSMA 标准", AID_STD)

                def _chip_exec(port, args, aid_hex="", **kw):
                    if args == ["chip", "info"]:
                        if aid_hex == AID_SE1:
                            return {"ok": True, "data": {"eidValue": EID_B}}
                        return {"ok": False, "error": f"euicc_init failed on {aid_hex}"}
                    return {"ok": False, "error": "unexpected"}

                ccho_map = {
                    AID_SE0: ["+CCHO: 1", "OK"],
                    AID_SE1: ["+CCHO: 2", "OK"],
                }
                with patch.object(esim_mgr, "_exec_lpac", side_effect=_chip_exec), patch(
                    "core.modem.Modem", side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A, ccho_map=ccho_map)
                ):
                    brand, aid, chip = esim_mgr._detect_aid(IMEI_A, "/dev/fake-ttyA", force=False)

                self.assertEqual(aid, AID_SE1)
                self.assertEqual(chip["eidValue"], EID_B)
                self.assertEqual(esim_mgr._aid_cache[IMEI_A][1], AID_SE1)
            finally:
                pool.stop()
                store.close()

    def test_f6_z2_z3_real_python_child_pipes_500_chunks_and_post_terminal_hang(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, _ = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                script_path = os.path.join(td, "child_sim.py")
                with open(script_path, "w", encoding="utf-8") as f:
                    f.write(
                        """import json, sys, time
mode = sys.argv[1]
if mode.startswith("f6_"):
    size = int(mode.split("_")[1])
    sys.stderr.write("E" * size + "\\n")
    sys.stderr.flush()
    sys.stdout.write(json.dumps({"type": "lpa", "payload": {"code": 0, "message": "success", "data": {"ok": size}}}) + "\\n")
    sys.stdout.flush()
elif mode == "z2":
    def req(obj):
        sys.stdout.write(json.dumps(obj) + "\\n")
        sys.stdout.flush()
        return json.loads(sys.stdin.readline())
    assert req({"type": "apdu", "payload": {"func": "connect"}})["payload"]["ecode"] == 0
    ch = req({"type": "apdu", "payload": {"func": "logic_channel_open", "param": "A0000005591010FFFFFFFF8900000100"}})["payload"]["ecode"]
    assert ch == 1
    apdu = "80E201003C" + ("AA" * 60)
    for _ in range(500):
        r = req({"type": "apdu", "payload": {"func": "transmit", "param": apdu}})
        assert r["payload"]["ecode"] == 0 and r["payload"]["data"] == "9000"
    sys.stdout.write(json.dumps({"type": "lpa", "payload": {"code": 0, "message": "success", "data": {"chunks": 500}}}) + "\\n")
    sys.stdout.flush()
    assert req({"type": "apdu", "payload": {"func": "logic_channel_close", "param": "01"}})["payload"]["ecode"] == 0
    req({"type": "apdu", "payload": {"func": "disconnect"}})
elif mode == "z3":
    def req(obj):
        sys.stdout.write(json.dumps(obj) + "\\n")
        sys.stdout.flush()
        return json.loads(sys.stdin.readline())
    req({"type": "apdu", "payload": {"func": "connect"}})
    req({"type": "apdu", "payload": {"func": "logic_channel_open", "param": "A0000005591010FFFFFFFF8900000100"}})
    req({"type": "apdu", "payload": {"func": "transmit", "param": "81E2910002BF3E"}})
    sys.stdout.write(json.dumps({"type": "lpa", "payload": {"code": 0, "message": "success", "data": {"iccid": "8900000000000007771", "seqNumber": 15}}}) + "\\n")
    sys.stdout.flush()
    time.sleep(3.0)
"""
                    )

                real_popen = subprocess.Popen

                def _spawn_py(cmd, **kwargs):
                    # Replace `[lpac, <mode>]` with `[sys.executable, script_path, <mode>]`
                    return real_popen([sys.executable, "-u", script_path] + cmd[1:], **kwargs)

                fake_lpac = os.path.join(td, "fake-lpac")
                with open(fake_lpac, "w", encoding="utf-8") as f:
                    f.write("stub")

                # F6: Both 64 B and 1 MiB stderr complete without blocking within 4s watchdog
                for sz in (64, 1048576):
                    fm = FakeModem(port="/dev/fake-ttyA", imei=IMEI_A)
                    with patch.object(esim_mgr, "find_lpac", return_value=fake_lpac), patch(
                        "core.modem.Modem", return_value=fm
                    ), patch("subprocess.Popen", side_effect=_spawn_py):
                        res_f6 = esim_mgr._exec_lpac("/dev/fake-ttyA", [f"f6_{sz}"], timeout=4)
                    self.assertTrue(res_f6["ok"], res_f6)
                    self.assertEqual(res_f6["data"]["ok"], sz)

                # Z2: 500 x 130-hex-char APDU chunks over real stdio pipes -> 502 AT commands (open + 500 CGLA + close)
                fm_z2 = FakeModem(port="/dev/fake-ttyA", imei=IMEI_A)
                with patch.object(esim_mgr, "find_lpac", return_value=fake_lpac), patch(
                    "core.modem.Modem", return_value=fm_z2
                ), patch("subprocess.Popen", side_effect=_spawn_py):
                    res_z2 = esim_mgr._exec_lpac("/dev/fake-ttyA", ["z2"], timeout=15)
                self.assertTrue(res_z2["ok"], res_z2)
                self.assertEqual(len(fm_z2.cmds), 502)

                # Z3: Terminal code=0 received, then child hangs 3s past 1s watchdog -> preserves lpa_reported_ok & sends AT+CCHC
                fm_z3 = FakeModem(port="/dev/fake-ttyA", imei=IMEI_A)
                with patch.object(esim_mgr, "find_lpac", return_value=fake_lpac), patch(
                    "core.modem.Modem", return_value=fm_z3
                ), patch("subprocess.Popen", side_effect=_spawn_py):
                    res_z3 = esim_mgr._exec_lpac("/dev/fake-ttyA", ["z3"], timeout=1)
                self.assertFalse(res_z3["ok"])
                self.assertTrue(res_z3["lpa_reported_ok"])
                self.assertTrue(res_z3["post_terminal_fault"])
                self.assertTrue(res_z3["timed_out"])
                self.assertEqual(res_z3["preview_iccid"], "8900000000000007771")
                self.assertIn(1, fm_z3.closed_channels)
            finally:
                pool.stop()
                store.close()


class TestAuditProbeNotifSwitchAndPkg(IsolatedEsimTestCase):
    """Covers P1/T6, P2, P9–P14, X4, X5, F4, F5, Y1."""

    def test_p1_t6_probe_transient_error_vs_confirmed_non_esim_and_storage_guard(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, client = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                imsi = "001010987654321"
                store.ensure_sim_number(imsi, is_esim=True, module_imei=IMEI_A)
                # Automatic probe passing is_esim=False must NEVER overwrite a known eSIM back to 0!
                store.ensure_sim_number(imsi, is_esim=False, module_imei=IMEI_A)
                sim_row = next(s for s in store.get_sim_numbers() if s["imsi"] == imsi)
                self.assertEqual(sim_row["is_esim"], 1)

                # P1/T6: _detect_aid throws EsimError("FAKE CCHO timeout")
                with patch.object(esim_mgr, "availability", return_value={"available": True, "hint": ""}), patch.object(
                    esim_mgr, "_detect_aid", side_effect=EsimError("FAKE CCHO timeout")
                ):
                    r1 = client.get(f"/api/esim/overview?module={IMEI_A}&force=1").get_json()
                    self.assertFalse(r1["ok"])
                    self.assertIn("FAKE CCHO timeout", r1["error"])
                    self.assertNotIn("too many values to unpack", r1["error"])

                    # Subsequent non-forced GET must NOT return a cached has_esim=False!
                    r2 = client.get(f"/api/esim/overview?module={IMEI_A}").get_json()
                    self.assertFalse(r2["ok"])
                    self.assertIn("FAKE CCHO timeout", r2["error"])

                # Contrast: clean EsimNotSupportedError DOES return ok=True, has_esim=False
                with patch.object(esim_mgr, "availability", return_value={"available": True, "hint": ""}), patch.object(
                    esim_mgr, "_detect_aid", side_effect=EsimNotSupportedError("普通物理卡")
                ):
                    r3 = client.get(f"/api/esim/overview?module={IMEI_A}&force=1").get_json()
                    self.assertTrue(r3["ok"])
                    self.assertFalse(r3["has_esim"])
            finally:
                pool.stop()
                store.close()

    def test_p9_p10_p11_p12_p13_at_cgla_ccho_cchc_strictness(self):
        m = Modem("/dev/fake-tty0")

        # P9: Declared length 8 vs actual hex "9000" (len 4) -> rejected!
        with patch.object(m, "_cmd", return_value=['+CGLA: 8,"9000"']):
            with self.assertRaises(ModemError) as p9_ctx:
                m.transmit_apdu(1, "80CA005A00")
            self.assertIn("length mismatch", str(p9_ctx.exception))

        # P10: Unquoted valid response `+CGLA: 4,9000` -> accepted!
        with patch.object(m, "_cmd", return_value=["+CGLA: 4,9000"]):
            self.assertEqual(m.transmit_apdu(1, "80CA005A00"), "9000")

        # P11 / P12: Bare "OK" without channel number rejected; bare digit "1" accepted & closed; unowned channels 1..3 untouched
        self.assertIsNone(Modem.parse_ccho_channel([]))
        self.assertEqual(Modem.parse_ccho_channel(["1"]), 1)
        self.assertEqual(Modem.parse_ccho_channel(["+CCHO: 2"]), 2)

        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, _ = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                # Bare OK without channel number -> rejected as protocol anomaly (EsimError, NOT EsimNotSupportedError) & never closes 1..3
                fm_bare_ok = FakeModem(port="/dev/fake-ttyA", imei=IMEI_A, ccho_map={AID_STD: ["OK"]})
                with patch("core.modem.Modem", return_value=fm_bare_ok):
                    with self.assertRaises(EsimError) as bare_ctx:
                        esim_mgr._probe_candidate_aids_via_at("/dev/fake-ttyA")
                    self.assertFalse(isinstance(bare_ctx.exception, EsimNotSupportedError))
                self.assertEqual(fm_bare_ok.closed_channels, [])

                # Clean card rejection (all AIDs return ERROR) -> raises EsimNotSupportedError & never closes 1..3
                fm_no_esim = FakeModem(port="/dev/fake-ttyA", imei=IMEI_A, ccho_map={})
                with patch("core.modem.Modem", return_value=fm_no_esim):
                    with self.assertRaises(EsimNotSupportedError):
                        esim_mgr._probe_candidate_aids_via_at("/dev/fake-ttyA")
                self.assertEqual(fm_no_esim.closed_channels, [])

                # Bare digit "1" + "OK" -> counted openable AND closes channel 1
                fm_digit = FakeModem(port="/dev/fake-ttyA", imei=IMEI_A, ccho_map={AID_STD: ["1", "OK"]})
                with patch("core.modem.Modem", return_value=fm_digit):
                    openable = esim_mgr._probe_candidate_aids_via_at("/dev/fake-ttyA")
                self.assertEqual(openable, [("GSMA 标准", AID_STD)])
                self.assertEqual(fm_digit.closed_channels, [1])

                # P13: AT+CCHC returning ERROR -> logic_channel_close replies ecode=-1 to stdio
                fake_lpac = os.path.join(td, "fake-lpac")
                with open(fake_lpac, "w", encoding="utf-8") as f:
                    f.write("stub")
                stdin_replies: list[dict] = []

                def _p13_popen(cmd, **kw):
                    lines = [
                        '{"type":"apdu","payload":{"func":"logic_channel_open","param":"A0000005591010FFFFFFFF8900000100"}}\n',
                        '{"type":"apdu","payload":{"func":"logic_channel_close","param":"01"}}\n',
                        '{"type":"lpa","payload":{"code":0,"message":"success","data":{}}}\n',
                    ]
                    return FakePopenStream(lines, returncode=0, on_stdin=lambda s: stdin_replies.append(json.loads(s)))

                fm_cchc_fail = FakeModem(port="/dev/fake-ttyA", imei=IMEI_A, cchc_ok=False)
                with patch.object(esim_mgr, "find_lpac", return_value=fake_lpac), patch(
                    "core.modem.Modem", return_value=fm_cchc_fail
                ), patch("subprocess.Popen", side_effect=_p13_popen):
                    res_p13 = esim_mgr._exec_lpac("/dev/fake-ttyA", ["chip", "info"], aid_hex=AID_STD)

                self.assertEqual(stdin_replies[0]["payload"]["ecode"], 1)
                self.assertEqual(stdin_replies[1]["payload"]["ecode"], -1)
                self.assertFalse(res_p13["ok"])
                self.assertTrue(res_p13["lpa_reported_ok"])
                self.assertIn("AT+CCHC", res_p13["cleanup_err"])
            finally:
                pool.stop()
                store.close()

    def test_p14_x4_lpac_self_test_and_zip_directory_layout(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = ConfigManager(os.path.join(td, "config.yaml"))
            em = EsimManager(cfg, td)

            # Create fake existing installation to verify atomic rollback on failed install
            arch_dir = os.path.join(td, "bin", "x86_64" if os.path.isdir(os.path.join(ROOT, "bin", "x86_64")) else "aarch64")
            from core.esim import _norm_arch
            cur_arch = _norm_arch()
            arch_dir = os.path.join(td, "bin", cur_arch)
            os.makedirs(os.path.join(arch_dir, "driver"), exist_ok=True)
            lpac_bin = os.path.join(arch_dir, "lpac")
            with open(lpac_bin, "wb") as f:
                f.write(b"ORIGINAL_GOOD_LPAC")

            # P14a: POSIX exit 255 `No APDU driver found` -> available=False
            def _fail_drv_run(cmd, **kw):
                return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="No APDU driver found\n")

            with patch("core.esim.os.name", "posix"), patch("subprocess.run", side_effect=_fail_drv_run):
                av1 = em.availability()
                self.assertFalse(av1["available"])

            # P14b: Known broken v2.3.0 (#436) rejected even if exit code is 0
            def _broken_230_run(cmd, **kw):
                if cmd[1:] == ["version"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"type":"lpa","payload":{"code":0,"data":"2.3.0"}}\n', stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with patch("core.esim.os.name", "posix"), patch("subprocess.run", side_effect=_broken_230_run):
                av2 = em.availability()
                self.assertFalse(av2["available"])
                self.assertIn("#436", av2["run_error"])

            # X4: ZIP with wrapper folder + `driver/` + `lib/` preserves subdirectory structure; failed self-test keeps original binary
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("lpac-linux/lpac", b"NEW_LPAC_BIN")
                zf.writestr("lpac-linux/driver/driver_apdu_stdio.so", b"STDIO_SO")
                zf.writestr("lpac-linux/driver/driver_http_curl.so", b"CURL_SO")
                zf.writestr("lpac-linux/lib/libeuicc.so", b"LIBEUICC_SO")

            # First simulate failed self-test -> original file MUST remain untouched
            with patch.object(em, "_verify_lpac_binary", return_value={"runnable": False, "version": "2.3.0", "run_error": "bad build"}):
                r_bad = em.install_lpac_bytes("lpac.zip", zbuf.getvalue())
            self.assertFalse(r_bad["ok"])
            with open(lpac_bin, "rb") as f:
                self.assertEqual(f.read(), b"ORIGINAL_GOOD_LPAC")

            # Now simulate passing self-test -> subdirectories `driver/` and `lib/` MUST exist
            with patch.object(em, "_verify_lpac_binary", return_value={"runnable": True, "version": "2.3.0.r469", "run_error": ""}):
                r_ok = em.install_lpac_bytes("lpac.zip", zbuf.getvalue())
            self.assertTrue(r_ok["ok"])
            self.assertTrue(os.path.isfile(os.path.join(arch_dir, "lpac")))
            self.assertTrue(os.path.isfile(os.path.join(arch_dir, "driver", "driver_apdu_stdio.so")))
            self.assertTrue(os.path.isfile(os.path.join(arch_dir, "driver", "driver_http_curl.so")))
            self.assertTrue(os.path.isfile(os.path.join(arch_dir, "lib", "libeuicc.so")))
            self.assertFalse(os.path.isfile(os.path.join(arch_dir, "driver_apdu_stdio.so")))

    def test_p2_f4_f5_y1_x5_notifications_readonly_overview_and_switch_honesty(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, store, pool, app, client = self._make_env(td)
            try:
                esim_mgr: EsimManager = app.config["SCC_ESIM"]
                esim_mgr._aid_cache[IMEI_A] = ("GSMA 标准", AID_STD)
                w_a = pool.get_worker(IMEI_A)

                # P2: `notification list` returning ok=False -> target_sent MUST be False, status="list_failed"
                with patch.object(esim_mgr, "_exec_lpac", return_value={"ok": False, "error": "list error"}):
                    r_p2 = esim_mgr._drain_notifications_locked(IMEI_A, "/dev/fake-ttyA", AID_STD, target_iccid="8900000000000001111")
                self.assertFalse(r_p2["list_ok"])
                self.assertFalse(r_p2["target_sent"])
                self.assertEqual(r_p2["status"], "list_failed")

                # F4: `notification process` succeeds, `notification remove` fails -> sent=True, remove_pending=True, NEVER calls process twice!
                f4_calls = []

                def _f4_exec(port, args, **kw):
                    f4_calls.append(tuple(args))
                    if args == ["notification", "process", "21"]:
                        return {"ok": True, "data": None}
                    if args == ["notification", "remove", "21"]:
                        return {"ok": False, "error": "card busy"}
                    raise AssertionError(args)

                with patch.object(esim_mgr, "_exec_lpac", side_effect=_f4_exec):
                    r_f4 = esim_mgr._send_and_remove_notification("/dev/fake-ttyA", AID_STD, 21)
                self.assertTrue(r_f4["sent"])
                self.assertFalse(r_f4["removed"])
                self.assertTrue(r_f4["remove_pending"])
                self.assertEqual(f4_calls.count(("notification", "process", "21")), 1)

                # F5: `enable` notification fails offline -> MUST NOT call `notification remove` (`cleaned == 0`)
                f5_calls = []

                def _f5_exec(port, args, **kw):
                    f5_calls.append(tuple(args))
                    if args == ["notification", "list"]:
                        return {
                            "ok": True,
                            "data": [{"seqNumber": 40, "profileManagementOperation": "enable", "notificationAddress": "smdp.test.invalid", "iccid": "8900000000000001111"}],
                        }
                    if args == ["notification", "process", "40"]:
                        return {"ok": False, "error": "network unreachable"}
                    return {"ok": True, "data": None}

                with patch.object(esim_mgr, "_exec_lpac", side_effect=_f5_exec):
                    r_f5 = esim_mgr._drain_notifications_locked(IMEI_A, "/dev/fake-ttyA", AID_STD)
                self.assertNotIn(("notification", "remove", "40"), f5_calls)
                self.assertEqual(r_f5["cleaned"], 0)
                self.assertEqual(r_f5["remaining"], 1)

                # Y1: Viewer user GET /api/esim/overview?force=1 with 1 pending notification -> zero drain calls; POST sync blocked (403)
                rc_user = client.post("/api/users", json={"username": "viewer", "password": "viewerpass"})
                self.assertTrue(rc_user.get_json()["ok"])
                v_client = app.test_client()
                rv_login = v_client.post("/api/login", json={"username": "viewer", "password": "viewerpass"})
                self.assertEqual(rv_login.status_code, 200)

                def _y1_exec(port, args, **kw):
                    if args == ["chip", "info"]:
                        return {"ok": True, "data": {"eidValue": EID_A, "EUICCInfo2": {"extCardResource": {"freeNonVolatileMemory": 180000}}}}
                    if args == ["profile", "list"]:
                        return {"ok": True, "data": []}
                    if args == ["notification", "list"]:
                        return {"ok": True, "data": [{"seqNumber": 1, "profileManagementOperation": "enable"}]}
                    raise AssertionError(f"Unexpected write side-effect on GET: {args}")

                with patch.object(esim_mgr, "availability", return_value={"available": True, "hint": ""}), patch.object(
                    esim_mgr, "_probe_candidate_aids_via_at", return_value=[("GSMA 标准", AID_STD)]
                ), patch.object(esim_mgr, "_exec_lpac", side_effect=_y1_exec), patch.object(
                    esim_mgr, "drain_notifications_async"
                ) as drain_spy:
                    rv_ov = v_client.get(f"/api/esim/overview?module={IMEI_A}&force=1")
                    self.assertEqual(rv_ov.status_code, 200)
                    ov_json = rv_ov.get_json()
                    self.assertTrue(ov_json["ok"])
                    self.assertEqual(ov_json["pending_notifications"], 1)
                    self.assertEqual(drain_spy.call_count, 0)

                rv_sync = v_client.post("/api/esim/notifications/sync", json={"module": IMEI_A})
                self.assertEqual(rv_sync.status_code, 403)

                # X5: `switch_profile` enable succeeds on card, modem keeps returning old ICCID, `refresh_sim` raises ModemError
                old_icc = "8900000000000001111"
                new_icc = "8900000000000002222"
                esim_mgr._overview_cache[IMEI_A] = {
                    "ok": True,
                    "has_esim": True,
                    "eid": EID_A,
                    "profiles": [
                        {"iccid": old_icc, "profileState": "enabled"},
                        {"iccid": new_icc, "profileState": "disabled"},
                    ],
                }

                def _x5_exec(port, args, **kw):
                    if args == ["chip", "info"]:
                        return {"ok": True, "data": {"eidValue": EID_A}}
                    if args == ["profile", "list"]:
                        return {"ok": True, "data": [{"iccid": new_icc, "profileState": "enabled"}]}
                    if args == ["profile", "enable", new_icc]:
                        return {"ok": True, "data": None}
                    return {"ok": True, "data": []}

                with patch.object(esim_mgr, "_exec_lpac", side_effect=_x5_exec), patch.object(
                    esim_mgr, "drain_notifications_async"
                ), patch(
                    "core.modem.Modem",
                    side_effect=lambda port, **kw: FakeModem(port=port, imei=IMEI_A, iccid=old_icc, refresh_err="CFUN timeout"),
                ), patch("time.sleep", return_value=None):
                    r_x5 = esim_mgr.switch_profile(w_a, new_icc, action="enable", soft_reset=True, expected_eid=EID_A)

                self.assertTrue(r_x5["ok"])
                self.assertFalse(r_x5["reloaded"])
                self.assertFalse(r_x5["modem_iccid_verified"])
                self.assertIn("软重载未成功", r_x5["warning"])
                # Cache MUST be invalidated rather than optimistically claiming `new_icc` is enabled!
                self.assertNotIn(IMEI_A, esim_mgr._overview_cache)
            finally:
                pool.stop()
                store.close()


if __name__ == "__main__":
    unittest.main()
