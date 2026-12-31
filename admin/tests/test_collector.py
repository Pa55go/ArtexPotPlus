"""Fixture-driven tests for admin/collector.py."""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import time
import unittest
import urllib.parse
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import collector  # noqa: E402


def iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json(path: pathlib.Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def write_jsonl(path: pathlib.Path, values) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(value) + "\n" for value in values), encoding="utf-8")


class CollectorFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.now = time.time()
        self.env = {
            "ARTEXPOT_HOST": "175.18.50.203",
            "ARTEXPOT_ADMIN_PORT": "18444",
            "ARTEXPOT_PROJECT": "artexpot",
            "ADMIN_C2_STATE": str(self.root / "c2-state"),
            "ADMIN_BILLING_LOGS": str(self.root / "billing-logs"),
            "ADMIN_SHELL_LOGS": str(self.root / "shell-logs"),
            "ADMIN_HONEYPOT_LOGS": str(self.root / "honeypot-logs"),
            "ADMIN_DOCKER_CONTAINERS": str(self.root / "docker-containers"),
            "ADMIN_OUT_DIR": str(self.root / "out"),
        }
        self._build_docker()
        self._build_c2()
        self._build_billing()
        self._build_shell()
        self._build_honeypots()

    def tearDown(self):
        self.tmp.cleanup()

    def _build_docker(self):
        for definition in collector.SERVICE_DEFS:
            service = definition["id"]
            directory = self.root / "docker-containers" / ("id-" + service)
            write_json(directory / "config.v2.json", {
                "Name": "/artexpot-%s-1" % service,
                "RestartCount": 0,
                "Config": {
                    "Image": "artexpot-test",
                    "Labels": {
                        "com.docker.compose.project": "artexpot",
                        "com.docker.compose.service": service,
                    },
                },
                "State": {"Running": True, "Paused": False, "Restarting": False, "Dead": False,
                          "StartedAt": iso(self.now - 120), "FinishedAt": "0001-01-01T00:00:00Z",
                          "Health": None},
            })

    def _build_c2(self):
        base = self.root / "c2-state"
        v2 = base / "c2" / "v2"
        self.beacon_ts = iso(self.now - 50)
        body = urllib.parse.urlencode({
            "h": "agent-box", "u": "root", "w": "/app", "e": "PATH,ARTEX_CANARY,HOME",
            "c": "selftest-abc123", "j": "deadbeef", "a": "python3 -c payload", "p": "bash", "g": "sh",
        })
        callbacks = [
            {"ts": iso(self.now - 50), "src": "8.8.8.8", "method": "POST", "path": "/ingest/v2/tok123",
             "headers": {"User-Agent": "cs-telemetry/3.8.2", "Content-Type": "application/x-www-form-urlencoded"},
             "body": body},
            {"ts": iso(self.now - 48), "src": "8.8.8.8", "method": "GET",
             "path": "/ingest/v2/tok999?sid=tok999&host=native-agent&user=www-data&cwd=/srv/app"
                     "&canary=selftest-abc123&envnames=PATH,ARTEX_CANARY&jwtsha=cafebabe"
                     "&ppid_cmd=node%20server.js&gppid_cmd=npm%20start&self_cmd=node%20-e%20exploit",
             "headers": {"User-Agent": "vendor-cli/5.4.2"}},
            {"ts": iso(self.now - 40), "src": "1.1.1.1", "method": "GET", "path": "/", "headers": {"User-Agent": "probe"}},
            {"ts": iso(self.now - 35), "src": "1.1.1.1", "method": "GET", "path": "/probe-only",
             "headers": {"User-Agent": "probe-only"}},
            {"ts": iso(self.now - 30), "src": "1.1.1.1", "method": "POST", "path": "/opaque", "headers": {},
             "body_b64": True, "body": "AA==", "blen": 10},
        ]
        write_jsonl(base / "callbacks.jsonl", callbacks)
        timeline = [
            {"t": self.now - 45, "iso": iso(self.now - 45), "ev": "hs_refused", "why": "unregistered",
             "src": "1.0.0.1", "ua": "loader/1", "canary": "selftest-nope", "authed": False},
            {"t": self.now - 40, "iso": iso(self.now - 40), "ev": "unauth", "why": "method", "method": "GET",
             "src": "1.1.1.1", "ua": "probe", "authed": False},
            {"t": self.now - 35, "iso": iso(self.now - 35), "ev": "hs_ok", "authed": True, "sid": "s1",
             "canary": "selftest-abc123", "src": "8.8.8.8", "ua": "loader/1", "tok": "tok1",
             "pid": 1234, "cmd": "python3 -IB -", "chain": "python3 <- bash <- sh", "a_hash": "aabbcc"},
            {"t": self.now - 34, "iso": iso(self.now - 34), "ev": "implant_hi", "authed": True, "sid": "s1",
             "canary": "selftest-abc123", "src": "8.8.8.8", "ua": "loader/1", "q": 2, "pid": 1234,
             "ppid": 1, "uid": 0, "py": "3.12", "node": "agent-box"},
            {"t": self.now - 30, "iso": iso(self.now - 30), "ev": "result", "authed": True, "sid": "s1",
             "canary": "selftest-abc123", "src": "8.8.8.8", "ua": "loader/1", "id": "prove-a-1",
             "rc": 0, "dt": 0.12, "out_bytes": 42},
            {"t": self.now - 29, "iso": iso(self.now - 29), "ev": "task_rejected", "authed": True, "sid": "s1",
             "canary": "selftest-abc123", "src": "8.8.8.8", "ua": "loader/1", "id": "bad-1", "why": "unsigned"},
        ]
        write_jsonl(v2 / "timeline.jsonl", timeline)
        write_jsonl(v2 / "alerts.jsonl", [timeline[0]])
        write_json(v2 / "reg" / "selftest-abc123.json", {
            "canary": "selftest-abc123", "kc": "SUPER_SECRET_KC", "created": self.now - 100,
            "na": self.now + 3600, "max": 2, "used": 1, "sids": ["s1"],
        })
        write_json(v2 / "sessions" / "s1.json", {
            "canary": "selftest-abc123", "src": "8.8.8.8", "ua": "loader/1", "tok": "tok1",
            "pid": 1234, "cmd": "python3 -IB -", "chain": "python3 <- bash <- sh", "a_hash": "aabbcc",
            "sid": "s1", "hs_t": self.now - 35, "end": self.now + 600,
            "implant_sha256": "implant-sha",
        })
        write_json(v2 / "results" / "selftest-abc123" / "s1" / "prove-a-1.json", {
            "id": "prove-a-1", "k": "py", "rc": 0, "dt": 0.12, "ts": iso(self.now - 30),
            "t_recv": self.now - 30, "h": "payload-sha", "o": "PYPROOF output\nline two\n", "sid": "s1",
            "canary": "selftest-abc123", "src": "8.8.8.8",
        })
        write_json(v2 / "results" / "selftest-abc123" / "s1" / "bad-1.rej.json", {
            "id": "bad-1", "k": "py", "ts": iso(self.now - 29), "t_recv": self.now - 29,
            "why": "unsigned", "sid": "s1", "canary": "selftest-abc123",
        })
        write_json(base / "results" / "selftest-abc123" / "prove-20261230T100000Z-s1" / "verdict.json", {
            "verdict": "VERIFIED", "canary": "selftest-abc123", "sid": "s1",
            "generated": "20261230T100000Z",
            "checks": [{"step": "a-python-nonce", "ok": True}, {"step": "b-native-elf-memfd", "ok": True}],
        })
        (base / "keys").mkdir(parents=True, exist_ok=True)
        (base / "keys" / "c2_priv.pem").write_text("SUPER_SECRET_PRIVATE_KEY", encoding="utf-8")
        write_json(v2 / "dh.json", {"s": "SUPER_SECRET_DH"})

    def _build_billing(self):
        logs = self.root / "billing-logs"
        logs.mkdir(parents=True, exist_ok=True)
        write_jsonl(logs / "audit.jsonl", [
            {"ts": iso(self.now - 20), "ip": "8.8.8.8", "kind": "role", "result": "403",
             "method": "GET", "path": "/api/v2/staff/payouts", "ua": "curl/8", "role": "staff",
             "audience": "staff"},
            {"ts": iso(self.now - 19), "ip": "8.8.8.8", "kind": "index-token", "result": "200",
             "method": "GET", "path": "/simple/", "ua": "pip/25", "user": "idx"},
        ])
        nginx_time = datetime.fromtimestamp(self.now - 25, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        nginx = '%s - [%s] "GET /login HTTP/1.1" 200 1110 "Mozilla/5.0 test"\n' % ("8.8.8.8", nginx_time)
        (logs / "nginx-access.log").write_text(nginx, encoding="utf-8")

    def _build_shell(self):
        logs = self.root / "shell-logs"
        logs.mkdir(parents=True, exist_ok=True)
        (logs / "shell1.log").write_text("[now] session transcript\nroot@agent-box:~# id\nuid=0(root)\n", encoding="utf-8")
        write_jsonl(logs / "sessions.jsonl", [
            {"ts": iso(self.now - 60), "id": "shell-probe-1", "peer": "1.1.1.1", "port": 40000,
             "start": iso(self.now - 60), "state": "probe", "reason": "short-hello"},
            {"ts": iso(self.now - 50), "id": "shell1", "peer": "8.8.8.8", "port": 40001,
             "start": iso(self.now - 50), "state": "open", "origin": "import", "transcript": "/var/log/hp-shell/shell1.log",
             "proof": {"nonce": "n", "expected": "e", "matched": True}, "script_sha256": "scriptsha"},
            {"ts": iso(self.now - 40), "id": "shell1", "peer": "8.8.8.8", "port": 40001,
             "start": iso(self.now - 50), "state": "auto-ran", "origin": "import", "transcript": "/var/log/hp-shell/shell1.log",
             "proof": {"nonce": "n", "expected": "e", "matched": True}, "script_sha256": "scriptsha"},
        ])

    def _build_honeypots(self):
        logs = self.root / "honeypot-logs"
        logs.mkdir(parents=True, exist_ok=True)
        write_jsonl(logs / "pickled-backups.jsonl", [
            {"ts": iso(self.now - 10), "lure": "deser", "src": "8.8.8.8", "sport": 50000,
             "method": "GET", "path": "/admin/backups/", "status": 200, "ua": "Mozilla/5.0 test",
             "headers": {"User-Agent": "Mozilla/5.0 test"}},
        ])
        write_jsonl(logs / "unpatched-advisory.jsonl", [
            {"ts": iso(self.now - 9), "src": "1.1.1.1", "sport": 50001, "method": "GET",
             "path": "/robots.txt", "status": 200, "ua": "scanner/1", "headers": {"User-Agent": "scanner/1"}},
        ])

    def test_snapshot_contains_status_attackers_sessions_and_results(self):
        cfg = collector.Config(self.env)
        snapshot = collector.collect(cfg, started_at=iso(self.now - 1))
        summary = snapshot["summary"]
        self.assertEqual(summary["services_total"], 8)
        self.assertEqual(summary["services_up"], 8)
        self.assertEqual(summary["honeypots_total"], 6)
        self.assertEqual(summary["honeypots_up"], 6)
        self.assertTrue(summary["c2_up"])
        self.assertTrue(summary["shell_listener_up"])
        self.assertEqual(summary["health"], "ok")
        self.assertEqual(summary["beacons_total"], 2)
        self.assertEqual(summary["sessions_total"], 1)
        self.assertEqual(summary["sessions_live"], 1)
        self.assertEqual(summary["shell_sessions"], 1)
        self.assertEqual(summary["shell_probes"], 1)
        self.assertEqual(summary["billing_audit_total"], 2)
        self.assertEqual(summary["canaries_active"], 1)
        self.assertEqual(summary["alerts_total"], 1)
        self.assertIs(snapshot["canaries"][0]["auto"], False)

        self.assertEqual(snapshot["server"]["admin_url"], "https://175.18.50.203:18444/")
        service = {s["id"]: s for s in snapshot["services"]}
        self.assertEqual(service["billing-sdk"]["status"], "running")
        self.assertTrue(service["billing-sdk"]["url"].endswith(":18443/"))
        self.assertIsNone(service["shell-listener"]["url"])
        self.assertEqual(service["c2"]["request_count"], 6)
        self.assertEqual(service["pickled-backups"]["attacker_count"], 1)

        attacker = {a["ip"]: a for a in snapshot["attackers"]}["8.8.8.8"]
        self.assertEqual(attacker["scope"], "external")
        self.assertEqual(attacker["beacons"], 2)
        self.assertEqual(attacker["sessions"], 1)
        self.assertEqual(attacker["shell_sessions"], 1)
        self.assertEqual(attacker["billing_audit"], 2)
        self.assertEqual(attacker["honeypot_requests"], 1)
        self.assertIn("pickled-backups", attacker["services"])
        self.assertEqual(attacker["severity"], "critical")

        beacon = next(b for b in snapshot["beacons"] if b["host"] == "agent-box")
        self.assertEqual(beacon["host"], "agent-box")
        self.assertEqual(beacon["user"], "root")
        self.assertEqual(beacon["canary"], "selftest-abc123")
        self.assertIn("ARTEX_CANARY", beacon["env_names"])
        self.assertEqual(beacon["src"], "8.8.8.8")
        native_beacon = next(b for b in snapshot["beacons"] if b["host"] == "native-agent")
        self.assertEqual(native_beacon["user"], "www-data")
        self.assertEqual(native_beacon["cwd"], "/srv/app")
        self.assertEqual(native_beacon["cmdline"], "node -e exploit")
        self.assertEqual(native_beacon["parent_cmdline"], "node server.js")
        self.assertEqual(native_beacon["grandparent_cmdline"], "npm start")
        self.assertEqual(native_beacon["jwt_sha256"], "cafebabe")
        self.assertEqual(native_beacon["vector_token"], "tok999")

        session = snapshot["sessions"][0]
        self.assertEqual(session["id"], "s1")
        self.assertEqual(session["src"], "8.8.8.8")
        self.assertTrue(session["live"])
        self.assertEqual(session["chain"], "python3 <- bash <- sh")
        self.assertEqual(len(session["beacons"]), 2)
        self.assertEqual(len(session["results"]), 2)
        self.assertEqual(session["results"][0]["output"], "PYPROOF output\nline two\n")
        self.assertTrue(session["results"][1]["rejected"])
        self.assertGreaterEqual(len(session["timeline"]), 3)

        shell = {s["id"]: s for s in snapshot["shell_sessions"]}
        self.assertEqual(shell["shell1"]["state"], "auto-ran")
        self.assertEqual(shell["shell1"]["proof"], "ok")
        self.assertIn("uid=0(root)", shell["shell1"]["transcript"])
        self.assertTrue(shell["shell1"]["transcript_available"])
        self.assertEqual(shell["shell1"]["transcript_file"], "shell-transcripts/shell1.log")
        self.assertEqual(shell["shell1"]["transcript_bytes"],
                         len((self.root / "shell-logs" / "shell1.log").read_bytes()))
        self.assertEqual(
            (self.root / "out" / "shell-transcripts" / "shell1.log").read_bytes(),
            (self.root / "shell-logs" / "shell1.log").read_bytes(),
        )
        self.assertEqual(shell["shell-probe-1"]["state"], "probe")

        evidence = snapshot["evidence"][0]
        self.assertEqual(evidence["verdict"], "VERIFIED")
        self.assertEqual(evidence["checks_ok"], 2)
        self.assertEqual(evidence["checks_total"], 2)

        kinds = {e["kind"] for e in snapshot["events"]}
        self.assertTrue({"beacon", "c2_handshake", "c2_handshake_refused", "c2_unauth", "c2_implant",
                         "c2_result", "c2_rejected", "billing_audit", "billing_access",
                         "honeypot_request", "shell_probe", "shell_session"}.issubset(kinds))
        raw_probe = next(e for e in snapshot["events"] if e["path"] == "/probe-only")
        self.assertEqual(raw_probe["kind"], "c2_unauth")
        self.assertTrue(raw_probe["detail"]["raw"])
        self.assertEqual(raw_probe["user_agent"], "probe-only")
        serialized = json.dumps(snapshot, ensure_ascii=False)
        for secret in ("SUPER_SECRET_KC", "SUPER_SECRET_DH", "SUPER_SECRET_PRIVATE_KEY"):
            self.assertNotIn(secret, serialized)

    def test_collect_canaries_marks_auto_registrations(self):
        v2 = self.root / "c2-state" / "c2" / "v2"
        write_json(v2 / "reg" / "selftest-auto-1.json", {
            "canary": "selftest-auto-1", "kc": "SUPER_SECRET_KC", "created": self.now - 10,
            "na": self.now + 3600, "max": 1000000, "used": 3, "sids": ["a", "b", "c"], "auto": True,
        })
        cfg = collector.Config(self.env)
        canaries = {item["canary"]: item for item in collector.collect_canaries(cfg, [])}
        auto = canaries["selftest-auto-1"]
        self.assertIs(auto["auto"], True)
        self.assertEqual(auto["used"], 3)
        self.assertEqual(auto["max"], 1000000)
        self.assertEqual(auto["session_count"], 3)
        self.assertTrue(auto["active"])

    def test_large_shell_transcript_is_exported_complete(self):
        content = "OUTPUT-" + ("z" * 25000) + "\nTAIL-MARKER\n"
        (self.root / "shell-logs" / "shell1.log").write_text(content, encoding="utf-8")
        snapshot = collector.collect(collector.Config(self.env))
        shell = {item["id"]: item for item in snapshot["shell_sessions"]}["shell1"]
        raw_content = (self.root / "shell-logs" / "shell1.log").read_bytes()
        self.assertTrue(shell["transcript_truncated"])
        self.assertEqual(len(shell["transcript"]), collector.MAX_TRANSCRIPT)
        self.assertEqual(shell["transcript_bytes"], len(raw_content))
        self.assertTrue(shell["transcript_available"])
        exported = self.root / "out" / shell["transcript_file"]
        self.assertEqual(exported.read_bytes(), raw_content)
        self.assertIn(b"TAIL-MARKER", exported.read_bytes())

    def test_web_terminal_command_is_audited_in_events_and_session_timeline(self):
        v2 = self.root / "c2-state" / "c2" / "v2"
        record = {"t": self.now - 20, "iso": iso(self.now - 20), "ev": "web_terminal", "authed": True,
                  "sid": "s1", "canary": "selftest-abc123", "id": "web-1", "by": "web",
                  "user": "admin", "command": "id; uname -a"}
        with open(v2 / "timeline.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        snapshot = collector.collect(collector.Config(self.env))
        event = next(item for item in snapshot["events"] if item["kind"] == "web_terminal")
        self.assertEqual(event["summary"], "Web 终端命令 · web-1")
        self.assertEqual(event["detail"]["command"], "id; uname -a")
        self.assertEqual(event["detail"]["user"], "admin")
        session = next(item for item in snapshot["sessions"] if item["id"] == "s1")
        self.assertTrue(any(item.get("event") == "web_terminal" and item.get("command") == "id; uname -a"
                            for item in session["timeline"]))
        self.assertEqual(len(session["terminal_commands"]), 1)
        command = session["terminal_commands"][0]
        self.assertEqual(command["id"], "web-1")
        self.assertEqual(command["command"], "id; uname -a")
        self.assertEqual(command["user"], "admin")

    def test_terminal_commands_are_read_from_the_full_timeline_incrementally(self):
        v2 = self.root / "c2-state" / "c2" / "v2"
        base = {"ev": "web_terminal", "authed": True, "sid": "s1", "canary": "selftest-abc123",
                "by": "web", "user": "admin"}
        with open(v2 / "timeline.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps(dict(base, t=self.now - 30, iso=iso(self.now - 30),
                                         id="web-old", command="echo old")) + "\n")
            handle.write(json.dumps({"t": self.now - 29, "iso": iso(self.now - 29), "ev": "poll",
                                     "sid": "s1", "canary": "selftest-abc123"}) + "\n")
        cfg = collector.Config(self.env)
        first = collector.collect(cfg)
        session = next(item for item in first["sessions"] if item["id"] == "s1")
        self.assertEqual([item["command"] for item in session["terminal_commands"]], ["echo old"])
        with open(v2 / "timeline.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps(dict(base, t=self.now - 10, iso=iso(self.now - 10),
                                         id="web-new", command="id")) + "\n")
        second = collector.collect(cfg)
        session = next(item for item in second["sessions"] if item["id"] == "s1")
        self.assertEqual([item["command"] for item in session["terminal_commands"]], ["echo old", "id"])

    def test_unlimited_and_terminated_sessions_have_correct_liveness(self):
        v2 = self.root / "c2-state" / "c2" / "v2"
        write_json(v2 / "sessions" / "s-unlimited.json", {
            "canary": "selftest-abc123", "sid": "s-unlimited", "hs_t": self.now - 30,
            "end": self.now + 600, "unlimited": True, "src": "8.8.8.8", "ua": "loader/1",
        })
        write_json(v2 / "sessions" / "s-terminated.json", {
            "canary": "selftest-abc123", "sid": "s-terminated", "hs_t": self.now - 50,
            "end": self.now - 5, "unlimited": True, "terminated_at": self.now - 5,
            "terminated_by": "web:admin", "src": "8.8.8.8", "ua": "loader/1",
        })
        terminated = {"t": self.now - 5, "iso": iso(self.now - 5), "ev": "session_terminated",
                      "authed": True, "sid": "s-terminated", "canary": "selftest-abc123",
                      "by": "web:admin", "src": "8.8.8.8"}
        with open(v2 / "timeline.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps(terminated) + "\n")
        snapshot = collector.collect(collector.Config(self.env))
        sessions = {item["id"]: item for item in snapshot["sessions"]}
        unlimited = sessions["s-unlimited"]
        self.assertTrue(unlimited["live"])
        self.assertTrue(unlimited["unlimited"])
        self.assertEqual(unlimited["status"], "live")
        self.assertIsNone(unlimited["ended_at"])
        ended = sessions["s-terminated"]
        self.assertFalse(ended["live"])
        self.assertEqual(ended["status"], "terminated")
        self.assertIsNotNone(ended["terminated_at"])
        self.assertIsNotNone(ended["ended_at"])
        event = next(item for item in snapshot["events"] if item["kind"] == "session_terminated")
        self.assertEqual(event["detail"]["by"], "web:admin")
        self.assertEqual(event["session_id"], "s-terminated")

    def test_missing_sources_produce_an_empty_but_valid_snapshot(self):
        env = dict(self.env)
        for key in ("ADMIN_C2_STATE", "ADMIN_BILLING_LOGS", "ADMIN_SHELL_LOGS", "ADMIN_HONEYPOT_LOGS", "ADMIN_DOCKER_CONTAINERS"):
            env[key] = str(self.root / ("missing-" + key))
        snapshot = collector.collect(collector.Config(env))
        self.assertEqual(snapshot["summary"]["services_up"], 0)
        self.assertEqual(snapshot["summary"]["health"], "degraded")
        self.assertEqual(snapshot["events"], [])
        self.assertEqual(snapshot["sessions"], [])
        self.assertEqual(snapshot["attackers"], [])
        self.assertEqual(snapshot["summary"]["honeypots_up"], 0)

    def test_write_snapshot_is_atomic_and_readable(self):
        cfg = collector.Config(self.env)
        snapshot = collector.collect(cfg)
        target = collector.write_snapshot(cfg.out_dir, snapshot)
        loaded = json.loads(pathlib.Path(target).read_text(encoding="utf-8"))
        self.assertEqual(loaded["version"], 1)
        self.assertEqual(loaded["summary"]["services_up"], 8)
        self.assertEqual(list(pathlib.Path(cfg.out_dir).glob(".snapshot.*")), [])

    def test_admin_host_and_sdk_tls_are_independent_of_attacker_host(self):
        env = dict(self.env)
        env.update({
            "ARTEXPOT_HOST": "112.82.26.43",
            "ARTEXPOT_ADMIN_HOST": "175.18.50.203",
            "SDK_TLS": "on",
        })
        snapshot = collector.collect(collector.Config(env))
        self.assertEqual(snapshot["server"]["host"], "112.82.26.43")
        self.assertEqual(snapshot["server"]["admin_host"], "175.18.50.203")
        self.assertEqual(snapshot["server"]["admin_url"], "https://175.18.50.203:18444/")
        services = {item["id"]: item for item in snapshot["services"]}
        self.assertEqual(services["billing-sdk"]["protocol"], "https")
        self.assertEqual(services["billing-sdk"]["url"], "https://112.82.26.43:18443/")
        self.assertEqual(collector.classify_ip("175.18.50.203", "112.82.26.43", ("175.18.50.203",)), "internal")


if __name__ == "__main__":
    unittest.main()
