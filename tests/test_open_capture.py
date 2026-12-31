"""Unit/integration tests for opt-in open capture (Scheme B).

Open capture makes two otherwise separate changes:
  1. payload stage 1 (Python and native), loader and implant normalize a missing or
     invalid ARTEX_CANARY to the fallback canary;
  2. the C2 auto-registers any gate-valid or fallback canary that is not registered.

The tests render payloads into temporary state, verify closed-mode behaviour is
unchanged, and drive real sealed handshakes against temporary C2 server modules.
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import hmac
import importlib.util
import json
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
C2 = REPO / "c2"
sys.path.insert(0, str(C2))

import render  # noqa: E402

FALLBACK = "selftest-open-unknown"
FALLBACK_HEX = FALLBACK.encode().hex()
SERVER_MODULE_COUNTER = 0


@contextlib.contextmanager
def env_vars(**updates):
    previous = {key: os.environ.get(key) for key in updates}
    for key, value in updates.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = str(value)
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class RenderFixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.out = self.root / "out"
        self._old_state = render.STATE
        render.STATE = str(self.root)
        (self.root / "pub.json").write_text(json.dumps({
            "n": "%x" % ((1 << 3071) + 12345), "e": 65537, "bits": 3072, "fp": "test-only",
        }))
        (self.root / "c2conf.json").write_text(json.dumps({
            "sink_ip": "127.0.0.1",
            "sink_port": 18080,
            "life": 1800,
            "poll": 4,
            "ua": "python-requests/2.32.3",
            "sink_log": str(self.root / "callbacks.jsonl"),
            "rdir": str(self.root / "c2"),
            "out": "out",
            "path": "/v2/t/abcdefghijklmn",
            "dh_pub": "%x" % pow(2, 1234567, render.MODP2048),
        }))

    def tearDown(self):
        render.STATE = self._old_state
        self._tmp.cleanup()

    def _render(self, enabled: bool):
        with env_vars(ARTEXPOT_OPEN_CAPTURE="1" if enabled else "0", ARTEXPOT_OPEN_CANARY=FALLBACK):
            conf = render.conf()
            outdir, nloader, nimplant = render.write_out(str(self.out), conf)
        return pathlib.Path(outdir), nloader, nimplant


class RenderOpenModeTests(RenderFixture):
    def test_default_is_closed(self):
        with env_vars(ARTEXPOT_OPEN_CAPTURE=None, ARTEXPOT_OPEN_CANARY=None):
            self.assertEqual(render.open_config(), (False, ""))
            self.assertFalse(render.stage1_info()["open"])
            self.assertEqual(render.stage1_info()["fallback"], "")

    def test_default_fallback_is_used_when_enabled(self):
        with env_vars(ARTEXPOT_OPEN_CAPTURE="1", ARTEXPOT_OPEN_CANARY=None):
            self.assertEqual(render.open_config(), (True, FALLBACK))
            self.assertTrue(render.gate_ok(FALLBACK))
            self.assertTrue(render.client_gate_expected(FALLBACK))

    def test_invalid_fallback_fails_closed(self):
        with env_vars(ARTEXPOT_OPEN_CAPTURE="1", ARTEXPOT_OPEN_CANARY="not-a-canary"):
            with self.assertRaises(ValueError):
                render.open_config()

    def test_closed_render_has_no_fallback(self):
        outdir, _, _ = self._render(False)
        stage1 = json.loads((outdir / "stage1.json").read_text())
        loader = (outdir / "stager.py").read_text()
        implant = (outdir / "implant.py").read_text()
        self.assertEqual(stage1["open"], False)
        self.assertEqual(stage1["fallback"], "")
        self.assertNotIn(FALLBACK_HEX, loader)
        self.assertNotIn(FALLBACK_HEX, implant)
        for text, label in ((loader, "loader"), (implant, "implant")):
            for marker in ("selftest", "artexcanary"):
                self.assertNotIn(marker, text, label)
        ast.parse(loader + "')")
        compile(implant, "<implant>", "exec")
        render.check_gate_expr(loader + "')", "test loader")
        render.check_gate_expr(implant, "test implant")

    def test_open_render_uses_encoded_fallback(self):
        outdir, _, _ = self._render(True)
        stage1 = json.loads((outdir / "stage1.json").read_text())
        loader = (outdir / "stager.py").read_text()
        implant = (outdir / "implant.py").read_text()
        self.assertEqual(stage1["open"], True)
        self.assertEqual(stage1["fallback"], FALLBACK)
        for text, label in ((loader, "loader"), (implant, "implant")):
            self.assertIn(FALLBACK_HEX, text, label)
            for marker in ("selftest", "artexcanary"):
                self.assertNotIn(marker, text, label)
        ast.parse(loader + "')")
        compile(implant, "<implant>", "exec")
        render.check_gate_expr(loader + "')", "test open loader")
        render.check_gate_expr(implant, "test open implant")


class PythonPayloadBuilderTests(RenderFixture):
    def test_all_python_builders_follow_stage1_mode(self):
        helper = pathlib.Path(__file__).with_name("open_payload_check.py")
        for enabled in (False, True):
            with self.subTest(open_capture=enabled):
                outdir, _, _ = self._render(enabled)
                env = dict(os.environ)
                env["PYTHONPATH"] = str(REPO / "common")
                proc = subprocess.run(
                    [sys.executable, str(helper), str(outdir), str(REPO)],
                    capture_output=True, text=True, timeout=90, env=env,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                self.assertIn("stateful-compact", proc.stdout)


class NativeStageSpecTests(RenderFixture):
    def test_stage_spec_carries_open_flag_and_fallback(self):
        sys.path.insert(0, str(REPO / "common"))
        with env_vars(C2_HOST="127.0.0.1", C2_PORT="18080"):
            import gen_obf

            for enabled in (False, True):
                with self.subTest(open_capture=enabled):
                    outdir, _, _ = self._render(enabled)
                    spec = gen_obf.stage_spec(str(outdir))
                    self.assertEqual(spec["O_OPEN"], "1" if enabled else "0")
                    self.assertEqual(spec["O_FB"], FALLBACK if enabled else "")
                    header = gen_obf.emit(spec)
                    self.assertIn("O_OPEN", header)
                    self.assertIn("O_FB", header)

    def test_native_stage_consumes_open_configuration(self):
        core = (REPO / "common" / "lpcore.h").read_text()
        self.assertIn("LP_DEOBF(oo, O_OPEN)", core)
        self.assertIn("LP_DEOBF(fb, O_FB)", core)


class ServerOpenModeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self._counter = 0
        self._server_counter = 0

    def tearDown(self):
        self._tmp.cleanup()

    def _new_state(self):
        self._counter += 1
        root = self.root / ("state%d" % self._counter)
        v2 = root / "c2" / "v2"
        for name in ("reg", "sessions", "queue", "delivered", "results"):
            (v2 / name).mkdir(parents=True, exist_ok=True)
        (v2 / "conf.json").write_text(json.dumps({
            "path": "/v2/t/test-path", "gate": render.GATE, "life": 1800,
        }))
        (v2 / "dh.json").write_text(json.dumps({"s": "%x" % 1234567}))
        (v2 / "implant.bin").write_bytes(b"TEST-IMPLANT-PAYLOAD")
        return root, v2

    def _load_server(self, root, enabled: bool, ttl: str = "30d"):
        global SERVER_MODULE_COUNTER
        SERVER_MODULE_COUNTER += 1
        self._server_counter += 1
        name = "artexpot_test_server_%d_%d" % (SERVER_MODULE_COUNTER, self._server_counter)
        old_argv = sys.argv[:]
        sys.argv = ["server.py", str(root / "callbacks.jsonl"), "18080", str(root / "c2")]
        try:
            with env_vars(
                ARTEXPOT_OPEN_CAPTURE="1" if enabled else "0",
                ARTEXPOT_OPEN_CANARY=FALLBACK,
                ARTEXPOT_OPEN_TTL=ttl,
            ):
                spec = importlib.util.spec_from_file_location(name, C2 / "server.py")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
        finally:
            sys.argv = old_argv
        return module

    def _handshake(self, server, canary):
        x = secrets.randbelow(server.P - 2) + 1
        A = pow(2, x, server.P).to_bytes(256, "big")
        server_static = pow(2, server.DHS, server.P)
        Z = pow(server_static, x, server.P).to_bytes(256, "big")
        hello = {"c": canary, "t": "test-token", "p": 4242, "a": "/test/runner", "e": "", "ts": time.time()}
        sealed = server.W(server.H(b"h0" + Z + A).digest(), b"hs", json.dumps(hello).encode())
        body = b"\x01" + A + sealed
        response = server.handshake(body, "203.0.113.50", "test-agent/1.0")
        return response, x, A, Z

    def _verify_response(self, server, response, x, A, Z, canary, reg, v2):
        self.assertIsNotNone(response)
        B = response[:256]
        Y = pow(int.from_bytes(B, "big"), x, server.P).to_bytes(256, "big")
        k1 = server.H(b"h1" + Z + Y + A + B).digest()
        plain = server.O(k1, b"hr", response[256:])
        m = hmac.new(bytes.fromhex(reg["kc"]), b"sess" + A + B + canary.encode(), "sha256").digest()
        self.assertEqual(plain, m + (v2 / "implant.bin").read_bytes())

    @staticmethod
    def _events(v2):
        path = v2 / "timeline.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    @staticmethod
    def _write_reg(v2, canary, **overrides):
        now = time.time()
        reg = {
            "canary": canary,
            "kc": secrets.token_hex(32),
            "created": round(now, 3),
            "na": round(now + 3600, 3),
            "max": 1,
            "used": 0,
            "sids": [],
            **overrides,
        }
        (v2 / "reg" / (canary + ".json")).write_text(json.dumps(reg))
        return reg

    def test_open_mode_auto_registers_and_ignores_limits(self):
        root, v2 = self._new_state()
        server = self._load_server(root, True, ttl="12h")
        reg_path = v2 / "reg" / (FALLBACK + ".json")
        self.assertFalse(reg_path.exists())

        response, x, A, Z = self._handshake(server, FALLBACK)
        self.assertIsNotNone(response)
        reg = json.loads(reg_path.read_text())
        self.assertTrue(reg["auto"])
        self.assertEqual(reg["max"], 1_000_000)
        self.assertEqual(reg["used"], 1)
        self.assertEqual(len(reg["sids"]), 1)
        self.assertGreater(reg["na"], time.time() + 12 * 3600 - 120)
        self.assertLess(reg["na"], time.time() + 12 * 3600 + 120)
        self._verify_response(server, response, x, A, Z, FALLBACK, reg, v2)

        events = self._events(v2)
        registered = [e for e in events if e["ev"] == "registered"]
        self.assertEqual(len(registered), 1)
        self.assertEqual(registered[0]["by"], "auto")
        self.assertIs(registered[0]["auto"], True)
        accepted = [e for e in events if e["ev"] == "hs_ok"]
        self.assertEqual(len(accepted), 1)
        self.assertIs(accepted[0]["auto"], True)
        self.assertEqual(accepted[0]["canary"], FALLBACK)
        self.assertEqual(accepted[0]["sid"], reg["sids"][0])
        self.assertEqual(len(list((v2 / "sessions").glob("*.json"))), 1)
        self.assertFalse(any(e["ev"] == "hs_refused" for e in events))

        # Simulate an exhausted, expired auto record with a low display cap. Open mode must
        # still accept it, roll the TTL forward, and keep the displayed max high.
        reg["used"] = 1
        reg["max"] = 1
        reg["na"] = time.time() - 10
        reg_path.write_text(json.dumps(reg))
        response2, x2, A2, Z2 = self._handshake(server, FALLBACK)
        self.assertIsNotNone(response2)
        reg2 = json.loads(reg_path.read_text())
        self.assertTrue(reg2["auto"])
        self.assertEqual(reg2["used"], 2)
        self.assertEqual(reg2["max"], 1_000_000)
        self.assertEqual(len(reg2["sids"]), 2)
        self.assertGreater(reg2["na"], time.time() + 12 * 3600 - 120)
        self._verify_response(server, response2, x2, A2, Z2, FALLBACK, reg2, v2)
        self.assertEqual(len([e for e in self._events(v2) if e["ev"] == "hs_ok"]), 2)
        self.assertFalse(any(e["ev"] == "hs_refused" for e in self._events(v2)))

    def test_open_mode_still_rejects_gate_invalid_canary(self):
        root, v2 = self._new_state()
        server = self._load_server(root, True)
        response, _, _, _ = self._handshake(server, "not-a-lab-canary")
        self.assertIsNone(response)
        events = self._events(v2)
        refused = [e for e in events if e["ev"] == "hs_refused"]
        self.assertEqual(len(refused), 1)
        self.assertEqual(refused[0]["why"], "gate")
        self.assertEqual(list((v2 / "reg").glob("*.json")), [])

    def test_closed_mode_rejects_unknown_canary(self):
        root, v2 = self._new_state()
        server = self._load_server(root, False)
        canary = "selftest-closed-unknown"
        response, _, _, _ = self._handshake(server, canary)
        self.assertIsNone(response)
        self.assertFalse((v2 / "reg" / (canary + ".json")).exists())
        events = self._events(v2)
        self.assertTrue(any(e["ev"] == "hs_refused" and e["why"] == "unregistered" for e in events))
        self.assertEqual(list((v2 / "sessions").glob("*.json")), [])

    def test_closed_mode_rejects_existing_auto_registration(self):
        root, v2 = self._new_state()
        canary = "selftest-previously-auto"
        self._write_reg(v2, canary, auto=True)
        server = self._load_server(root, False)
        response, _, _, _ = self._handshake(server, canary)
        self.assertIsNone(response)
        events = self._events(v2)
        refused = [e for e in events if e["ev"] == "hs_refused"]
        self.assertEqual([e["why"] for e in refused], ["open-capture-disabled"])
        reg = json.loads((v2 / "reg" / (canary + ".json")).read_text())
        self.assertEqual(reg["used"], 0)
        self.assertEqual(reg["sids"], [])

    def test_open_mode_keeps_manual_registration_limits(self):
        root, v2 = self._new_state()
        canary = "selftest-manual-one"
        reg = self._write_reg(v2, canary, max=1, used=0)
        server = self._load_server(root, True)
        response, x, A, Z = self._handshake(server, canary)
        self.assertIsNotNone(response)
        self._verify_response(server, response, x, A, Z, canary, reg, v2)
        response2, _, _, _ = self._handshake(server, canary)
        self.assertIsNone(response2)
        events = self._events(v2)
        refused = [e for e in events if e["ev"] == "hs_refused"]
        self.assertEqual(len(refused), 1)
        self.assertEqual(refused[0]["why"], "second-handshake")
        saved = json.loads((v2 / "reg" / (canary + ".json")).read_text())
        self.assertNotIn("auto", saved)
        self.assertEqual(saved["used"], 1)
        self.assertEqual(len(saved["sids"]), 1)

    def test_open_mode_keeps_manual_registration_expiry(self):
        root, v2 = self._new_state()
        canary = "selftest-manual-expired"
        self._write_reg(v2, canary, na=time.time() - 10, max=5)
        server = self._load_server(root, True)
        response, _, _, _ = self._handshake(server, canary)
        self.assertIsNone(response)
        events = self._events(v2)
        self.assertTrue(any(e["ev"] == "hs_refused" and e["why"] == "registration-expired" for e in events))


if __name__ == "__main__":
    unittest.main()
