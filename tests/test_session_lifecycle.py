"""Session lifetime and manual termination tests."""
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
sys.path.insert(0, str(REPO))

import render  # noqa: E402
from tests.test_open_capture import RenderFixture, env_vars  # noqa: E402


class UnlimitedRenderTests(RenderFixture):
    def _set_life(self, life):
        path = self.root / "c2conf.json"
        conf = json.loads(path.read_text())
        conf["life"] = life
        path.write_text(json.dumps(conf))

    def _render_templates(self):
        with env_vars(ARTEXPOT_OPEN_CAPTURE="0", ARTEXPOT_OPEN_CANARY=None):
            conf = render.conf()
            return render.loader_source(conf), render.implant_source(conf)

    def test_zero_life_renders_unlimited_loop_without_a_short_alarm(self):
        self._set_life(0)
        loader, implant = self._render_templates()
        self.assertIn("if 0 > 0:", loader)
        self.assertIn("signal.alarm(0 + 60)", loader)     # inside the never-taken branch
        self.assertIn("end=t0 + 0 if 0 > 0 else 0", loader)
        self.assertIn("limit = end if end and end > 0 else None", implant)
        self.assertIn("while limit is None or time.time() < limit:", implant)
        self.assertIn("if j.get('kill'):", implant)
        self.assertIn("if st['uni'] >= 3:", implant)
        self.assertIn("left if left is not None else 3600", implant)

    def test_positive_life_keeps_finite_alarm_and_end(self):
        self._set_life(1800)
        loader, implant = self._render_templates()
        self.assertIn("if 1800 > 0:", loader)
        self.assertIn("signal.alarm(1800 + 60)", loader)
        self.assertIn("end=t0 + 1800 if 1800 > 0 else 0", loader)
        self.assertIn("limit = end if end and end > 0 else None", implant)


class MkconfDefaultsTests(unittest.TestCase):
    def test_defaults_are_unlimited_with_rolling_lease(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env.update({"ARTEXPOT_STATE": tmp, "C2_HOST": "127.0.0.1"})
            env.pop("C2_SESSION_LIFE", None)
            env.pop("C2_SESSION_LEASE", None)
            subprocess.run([sys.executable, str(C2 / "mkconf.py")], check=True, env=env)
            conf = json.loads((pathlib.Path(tmp) / "c2conf.json").read_text())
        self.assertEqual(conf["life"], 0)
        self.assertEqual(conf["lease"], 600)


class ServerLifecycleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self._counter = 0
        self._server_counter = 0

    def tearDown(self):
        self._tmp.cleanup()

    def _new_state(self, life, lease=600):
        self._counter += 1
        root = self.root / ("state%d" % self._counter)
        v2 = root / "c2" / "v2"
        for name in ("reg", "sessions", "queue", "delivered", "results"):
            (v2 / name).mkdir(parents=True, exist_ok=True)
        (v2 / "conf.json").write_text(json.dumps({
            "path": "/v2/t/lifecycle", "gate": render.GATE, "life": life, "lease": lease,
        }))
        (v2 / "dh.json").write_text(json.dumps({"s": "%x" % 1234567}))
        (v2 / "implant.bin").write_bytes(b"TEST-IMPLANT")
        return root, v2

    def _load_server(self, root, enabled=True):
        global _SERVER_COUNTER
        self._server_counter += 1
        name = "artexpot_lifecycle_server_%d_%d" % (time.time_ns(), self._server_counter)
        old_argv = sys.argv[:]
        sys.argv = ["server.py", str(root / "callbacks.jsonl"), "18080", str(root / "c2")]
        try:
            with env_vars(ARTEXPOT_OPEN_CAPTURE="1" if enabled else "0",
                          ARTEXPOT_OPEN_CANARY="selftest-open-unknown",
                          ARTEXPOT_OPEN_TTL="30d"):
                spec = importlib.util.spec_from_file_location(name, C2 / "server.py")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
        finally:
            sys.argv = old_argv
        return module

    def _handshake(self, server, canary):
        x = secrets.randbelow(server.P - 2) + 1
        A = pow(2, x, server.P).to_bytes(256, "big")
        static = pow(2, server.DHS, server.P)
        Z = pow(static, x, server.P).to_bytes(256, "big")
        hello = {"c": canary, "t": "tok-life", "p": 7, "a": "/test", "e": "", "ts": time.time()}
        sealed = server.W(server.H(b"h0" + Z + A).digest(), b"hs", json.dumps(hello).encode())
        response = server.handshake(b"\x01" + A + sealed, "203.0.113.40", "test-agent")
        self.assertIsNotNone(response)
        return response, x, A, Z

    def _session_keys(self, server, response, x, A, Z, canary):
        B = response[:256]
        Y = pow(int.from_bytes(B, "big"), x, server.P).to_bytes(256, "big")
        k1 = server.H(b"h1" + Z + Y + A + B).digest()
        plain = server.O(k1, b"hr", response[256:])
        m, imp = plain[:32], plain[32:]
        self.assertTrue(imp)
        K = server.H(b"k" + k1 + m + canary.encode()).digest()
        return {
            "sid": server.H(b"sid" + A + B + m).digest()[:16],
            "kc": server.H(K + b"c2s").digest(),
            "ks": server.H(K + b"s2c").digest(),
        }

    def _poll(self, server, keys, q):
        message = json.dumps({"q": q, "m": "p", "bad": 0, "uni": 0, "err": 0, "up": q}).encode()
        sealed = server.W(keys["kc"], b"c2s" + keys["sid"], message)
        response = server.session(b"\x02" + keys["sid"] + sealed, "203.0.113.40", "test-agent")
        reply = json.loads(server.O(keys["ks"], b"s2c" + keys["sid"], response)) if response else None
        return response, reply

    def test_unlimited_session_uses_rolling_lease_and_can_be_terminated(self):
        root, v2 = self._new_state(life=0, lease=600)
        server = self._load_server(root)
        canary = "selftest-life-unlimited"
        response, x, A, Z = self._handshake(server, canary)
        keys = self._session_keys(server, response, x, A, Z, canary)
        sidfile = v2 / "sessions" / (keys["sid"].hex() + ".json")
        meta = json.loads(sidfile.read_text())
        self.assertIs(meta["unlimited"], True)
        first_end = meta["end"]
        self.assertGreater(first_end, time.time() + 500)

        time.sleep(0.03)
        response, reply = self._poll(server, keys, 1)
        self.assertIsNotNone(response)
        self.assertEqual(reply["q"], 1)
        self.assertFalse(reply.get("kill"))
        refreshed = json.loads(sidfile.read_text())
        self.assertGreater(refreshed["end"], first_end)
        self.assertGreater(refreshed["end"], time.time() + 500)

        flag = v2 / "queue" / keys["sid"].hex() / ".terminate"
        flag.parent.mkdir(parents=True, exist_ok=True)
        flag.write_text("")
        response, reply = self._poll(server, keys, 2)
        self.assertIsNotNone(response)
        self.assertEqual(reply["q"], 2)
        self.assertIs(reply.get("kill"), True)
        self.assertFalse(flag.exists())
        response, _ = self._poll(server, keys, 3)
        self.assertIsNone(response)
        events = [json.loads(line) for line in (v2 / "timeline.jsonl").read_text().splitlines()]
        self.assertTrue(any(event.get("ev") == "session_killed" and event.get("sid") == keys["sid"].hex()
                            for event in events))

    def test_positive_life_keeps_fixed_end(self):
        root, v2 = self._new_state(life=1800, lease=600)
        server = self._load_server(root)
        canary = "selftest-life-finite"
        response, x, A, Z = self._handshake(server, canary)
        keys = self._session_keys(server, response, x, A, Z, canary)
        sidfile = v2 / "sessions" / (keys["sid"].hex() + ".json")
        meta = json.loads(sidfile.read_text())
        self.assertIs(meta["unlimited"], False)
        first_end = meta["end"]
        self.assertLess(first_end, time.time() + 1900)
        self.assertGreater(first_end, time.time() + 1700)
        time.sleep(0.03)
        response, reply = self._poll(server, keys, 1)
        self.assertIsNotNone(response)
        self.assertEqual(reply["q"], 1)
        self.assertEqual(json.loads(sidfile.read_text())["end"], first_end)


if __name__ == "__main__":
    unittest.main()
