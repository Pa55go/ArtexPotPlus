"""Unit tests for the C2 web-terminal control daemon helpers."""
import pathlib
import sys
import time
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "c2"))

import admin_control  # noqa: E402


class CommandSourceTests(unittest.TestCase):
    def test_source_compiles_and_parse_meta(self):
        marker = "__ARTEXPOT_TERM_testmarker__"
        source = admin_control._build_command_source("printf 'héllo\\n'; false", "/w", 12, marker, 60000)
        compile(source, "<terminal-task>", "exec")
        self.assertIn(marker, source)
        self.assertNotIn("printf 'héllo", source)   # command travels base64-encoded
        output = ('bonjour\n' + marker
                  + 'META={"cwd":"/var/tmp","rc":7,"timed_out":true,"truncated":false}\n')
        parsed = admin_control._parse_command_output(output, marker, "/w")
        self.assertEqual(parsed["output"], "bonjour\n")
        self.assertEqual(parsed["cwd"], "/var/tmp")
        self.assertEqual(parsed["rc"], 7)
        self.assertTrue(parsed["timed_out"])
        self.assertFalse(parsed["truncated"])

    def test_missing_meta_falls_back(self):
        parsed = admin_control._parse_command_output("plain output\n", "MARK", "/work")
        self.assertEqual(parsed, {"output": "plain output\n", "cwd": "/work", "rc": None,
                                  "timed_out": False, "truncated": False})


class SessionListingTests(unittest.TestCase):
    def test_op_sessions_filters_ended_sessions_and_sorts(self):
        now = time.time()
        state = {"now": now, "sessions": [
            {"sid": "b" * 32, "canary": "selftest-b", "end": now - 1, "hs_t": now - 10},
            {"sid": "a" * 32, "canary": "selftest-a", "src": "203.0.113.7", "end": now + 120, "hs_t": now - 20,
             "ua": "agent", "tok": "tok", "pid": 9, "cmd": "python3 -IB -"},
            {"sid": "c" * 32, "canary": "selftest-c", "end": now + 80, "hs_t": now - 5},
            {"sid": "d" * 32, "canary": "selftest-d", "end": now + 80, "hs_t": now - 5},
        ]}
        activity = {"a" * 32: now, "c" * 32: now}
        with mock.patch.object(admin_control.c2ctl, "sessions", return_value=state), \
                mock.patch.object(admin_control, "_last_activity", return_value=activity), \
                mock.patch.object(admin_control, "_activity_window", return_value=20):
            result = admin_control.op_sessions()
        self.assertTrue(result["ok"])
        self.assertEqual([item["sid"] for item in result["sessions"]], ["c" * 32, "a" * 32])
        first = next(item for item in result["sessions"] if item["sid"] == "a" * 32)
        self.assertEqual(first["remaining"], 120)
        self.assertEqual(first["src"], "203.0.113.7")


class ExecTests(unittest.TestCase):
    def setUp(self):
        self.sid = "a" * 32
        self.session = {"sid": self.sid, "canary": "selftest-terminal", "end": time.time() + 300}

    def test_op_exec_queues_task_and_parses_result(self):
        captured = {}

        def build(command, cwd, timeout, marker, max_output):
            captured.update(command=command, cwd=cwd, timeout=timeout, marker=marker, max_output=max_output)
            return "pass"

        def wait(canary, sid, tid, timeout):
            marker = captured["marker"]
            return {"o": "hello\n" + marker + 'META={"cwd":"/var/tmp","rc":2,"timed_out":false,"truncated":false}\n',
                    "rc": 0, "dt": 0.42}

        with mock.patch.object(admin_control, "_find_live_session", return_value=(self.session, None)), \
                mock.patch.object(admin_control, "_build_command_source", side_effect=build), \
                mock.patch.object(admin_control.c2ctl, "task_payload", return_value={"id": "web-test"}) as task_payload, \
                mock.patch.object(admin_control.c2ctl, "signed", return_value=(b"payload", b"signature")), \
                mock.patch.object(admin_control.c2ctl, "blob", return_value={"blob": 1}), \
                mock.patch.object(admin_control.c2ctl, "upload", return_value={"ok": 1}) as upload, \
                mock.patch.object(admin_control, "_wait_for_result", side_effect=wait), \
                mock.patch.object(admin_control, "_append_audit") as audit:
            result = admin_control.op_exec({"sid": self.sid, "command": "id; pwd", "cwd": "/tmp", "timeout": 7,
                                            "user": "admin"})
        self.assertTrue(result["ok"])
        self.assertEqual(result["output"], "hello\n")
        self.assertEqual(result["cwd"], "/var/tmp")
        self.assertEqual(result["rc"], 2)
        self.assertEqual(result["duration"], 0.42)
        self.assertEqual(captured["command"], "id; pwd")
        self.assertEqual(captured["cwd"], "/tmp")
        self.assertEqual(captured["timeout"], 7)
        payload_args = task_payload.call_args.args
        self.assertEqual(payload_args[0], "selftest-terminal")
        self.assertEqual(payload_args[1], self.sid)
        self.assertEqual(payload_args[2], "py")
        self.assertEqual(payload_args[3], "pass")
        self.assertEqual(upload.call_args.args[0], "selftest-terminal")
        self.assertEqual(upload.call_args.args[1], self.sid)
        audit.assert_called_once()

    def test_op_exec_validates_and_maps_session_errors(self):
        self.assertEqual(admin_control.op_exec({"sid": "bad", "command": "id"})["error"], "invalid_request")
        self.assertEqual(admin_control.op_exec({"sid": self.sid, "command": ""})["error"], "invalid_request")
        with mock.patch.object(admin_control, "_find_live_session",
                               return_value=(None, {"ok": False, "error": "session_ended"})):
            result = admin_control.op_exec({"sid": self.sid, "command": "id"})
        self.assertEqual(result["error"], "session_ended")
        with mock.patch.object(admin_control, "_find_live_session", return_value=(self.session, None)), \
                mock.patch.object(admin_control, "_build_command_source", return_value="pass"), \
                mock.patch.object(admin_control.c2ctl, "task_payload", return_value={"id": "web-test"}), \
                mock.patch.object(admin_control.c2ctl, "signed", return_value=(b"p", b"s")), \
                mock.patch.object(admin_control.c2ctl, "blob", return_value={}), \
                mock.patch.object(admin_control.c2ctl, "upload", return_value={"ok": 1}), \
                mock.patch.object(admin_control, "_append_audit"), \
                mock.patch.object(admin_control, "_wait_for_result", return_value=None):
            result = admin_control.op_exec({"sid": self.sid, "command": "id"})
        self.assertEqual(result["error"], "timeout")

    def test_op_exec_rejects_task_rejection(self):
        with mock.patch.object(admin_control, "_find_live_session", return_value=(self.session, None)), \
                mock.patch.object(admin_control, "_build_command_source", return_value="pass"), \
                mock.patch.object(admin_control.c2ctl, "task_payload", return_value={"id": "web-test"}), \
                mock.patch.object(admin_control.c2ctl, "signed", return_value=(b"p", b"s")), \
                mock.patch.object(admin_control.c2ctl, "blob", return_value={}), \
                mock.patch.object(admin_control.c2ctl, "upload", return_value={"ok": 1}), \
                mock.patch.object(admin_control, "_append_audit"), \
                mock.patch.object(admin_control, "_wait_for_result", return_value={"why": "expired"}):
            result = admin_control.op_exec({"sid": self.sid, "command": "id"})
        self.assertEqual(result["error"], "task_rejected")
        self.assertEqual(result["message"], "expired")


class TerminateTests(unittest.TestCase):
    def test_op_terminate_calls_cli_and_maps_errors(self):
        sid = "a" * 32
        with mock.patch.object(admin_control.c2ctl, "terminate",
                               return_value={"ok": True, "sid": sid, "canary": "selftest-x",
                                             "terminated_at": 123.0, "already": False}) as terminate:
            result = admin_control.op_terminate({"sid": sid, "user": "admin"})
        self.assertTrue(result["ok"])
        self.assertEqual(result["sid"], sid)
        self.assertEqual(result["canary"], "selftest-x")
        terminate.assert_called_once_with(sid, by="web:admin")

        with mock.patch.object(admin_control.c2ctl, "terminate",
                               return_value={"ok": False, "error": "session_not_found"}):
            result = admin_control.op_terminate({"sid": sid})
        self.assertEqual(result["error"], "session_not_found")
        self.assertEqual(admin_control.op_terminate({"sid": "bad"})["error"], "invalid_request")


if __name__ == "__main__":
    unittest.main()
