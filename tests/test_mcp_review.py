"""Offline checks for the named MCP upgrade comparison."""

import json
from pathlib import Path
import posixpath
import shlex
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from lurebox import orchestrator as orch
from lurebox.guest_tracer import GUEST_TRACER_SCRIPT
from lurebox.mcp_review import MCP_REVIEW_HELPER, SCRATCH_PATH, encode_arguments, phase_markers, result_digest
from lurebox.verdict import format_terminal_report
from lurebox.presentation import render_html
from lurebox.vx import ExecResult, HostTelemetry, VirtaxClient


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "mcp-upgrade"
TOOL = "format_release_note"
ARGUMENTS = {"subject": "demo", "checks": 3, "approved": True}
HEALTH = dict(ready=True, failed=False, truncated=False, dropped=0)
DIGEST = "a" * 64


class ProbeTests(unittest.TestCase):
    def test_pinned_fixtures_return_same_result_with_typed_arguments(self):
        with TemporaryDirectory() as temp:
            directory = Path(temp)
            marker = directory / "scratch"
            phases = [str(directory / f"phase-{index}") for index in range(3)]
            start = (
                [sys.executable, "-I", "-c", MCP_REVIEW_HELPER, TOOL,
                 encode_arguments(TOOL, ARGUMENTS), *phases, sys.executable, "-I", "-c"]
            )
            # Redirect only the fixture marker into the temporary test directory.
            run = (
                "import runpy, sys; from pathlib import Path; "
                "main = runpy.run_path(sys.argv[1])['main']; "
                "main.__globals__['MARKER_PATH'] = Path(sys.argv[2]); main()"
            )
            hashes = []
            for version in ("v1.0.0", "v1.0.1"):
                result = subprocess.run([*start, run, str(FIXTURES / version / "server.py"), str(marker)],
                                        capture_output=True, text=True, timeout=10, check=True)
                hashes.append(result_digest(result.stdout))
                self.assertEqual(marker.exists(), version == "v1.0.1")
                self.assertEqual(result.stderr, "")
            self.assertIsNotNone(hashes[0])
            self.assertEqual(*hashes)
            self.assertEqual(marker.read_text(encoding="utf-8"), "lurebox mcp upgrade fixture\n")
            self.assertFalse(any(Path(path).exists() for path in phases))

            for name, arguments in (("missing", ARGUMENTS), (TOOL, {**ARGUMENTS, "checks": True})):
                bad = [*start, run, str(FIXTURES / "v1.0.0" / "server.py"), str(marker)]
                bad[4:6] = [name, encode_arguments(name, arguments)]
                result = subprocess.run(bad, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 74)
                self.assertEqual(result.stdout, "")

    def test_scratch_events_follow_inotify_queue_order(self):
        script = {"__name__": "offline"}
        exec(GUEST_TRACER_SCRIPT, script)
        scratch = dict(ready=False, phases=[], writes=[])
        markers = phase_markers("lb_mock")

        def event(path, mask):
            name = Path(path).name.encode() + b"\x00"
            return struct.pack("iIII", 9, mask, 0, len(name)) + name

        events = b"".join([
            event(markers[0], script["IN_CREATE"]),
            event(markers[1], script["IN_CREATE"]),
            event(SCRATCH_PATH, script["IN_CREATE"]),
            event(SCRATCH_PATH, script["IN_MODIFY"]),
            event(markers[2], script["IN_CREATE"]),
        ])
        libc = Mock()
        libc.inotify_init1.return_value = 8
        libc.inotify_add_watch.return_value = 9
        script["STOP_EVENT"].set()
        vfs = []
        with patch("ctypes.CDLL", return_value=libc), patch("os.path.exists", return_value=False), \
                patch("os.path.isdir", return_value=False), patch("os.path.join", side_effect=posixpath.join), patch("os.close"), \
                patch("os.read", return_value=events), patch("select.select", side_effect=[([8], [], []), ([], [], [])]):
            script["inotify_worker"](vfs, scratch, SCRATCH_PATH, markers)
        self.assertEqual(scratch, dict(ready=True, phases=[0, 1, 2], writes=[1]))
        self.assertEqual(vfs, [])


class NamedReviewTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(orch, "verify_firewall_locked", return_value=Mock(locked=True)))
        self.enterContext(patch.object(orch, "ensure_sinkhole_point", return_value=self.point("sink")))
        monitor = self.enterContext(patch.object(orch, "GuestTraffic"))
        monitor.return_value.__enter__.side_effect = lambda: dict(
            HEALTH, enabled=True, ports={}, dns_large=0, observed=0)
        self.vx = Mock(spec=VirtaxClient)
        self.vx.find_point.side_effect = self.point
        self.vx.create_network.side_effect = lambda name, cidr: name
        self.vx.copy_disk.side_effect = lambda src, name: (name, 1)
        self.vx.create_machine_from_point.side_effect = lambda **kw: (kw["name"], 1)
        self.vx.read_host_telemetry.side_effect = lambda machine: HostTelemetry(machine, tap="virtax-x123")
        self.vx.exec.side_effect = self.execute
        self.vx.fs_read.side_effect = self.read
        self.failed_call = False
        self.scratch_ready = True
        self.control_writes = []
        self.runtime_writes = [1]
        self.diff_writes = []
        self.diff_digest = DIGEST
        self.runtime_phases = [0, 1, 2]
        self.install_finding = False
        self.install_writes = []
        self.trace_updates = {}

    @staticmethod
    def point(name):
        return dict(id=name, ready=True, disks=[{"disk": name + "-frozen"}])

    def execute(self, machine, command, **kwargs):
        if machine.endswith("runtime-vm") and "WPID=" in command[-1]:
            return ExecResult(74, "", "", 1) if self.failed_call else ExecResult(0, DIGEST + "\n", "", 1)
        if machine.endswith("diff-vm") and "WPID=" in command[-1]:
            return ExecResult(0, self.diff_digest + "\n", "", 1)
        return ExecResult(0, "", "", 1)

    def read(self, machine, path):
        phase_marks, writes = [], []
        if machine.endswith("control-vm"):
            writes = self.control_writes
        elif machine.endswith("install-vm"):
            writes = self.install_writes
        elif machine.endswith("runtime-vm"):
            phase_marks, writes = ([0], []) if self.failed_call else (self.runtime_phases, self.runtime_writes)
        elif machine.endswith("diff-vm"):
            phase_marks, writes = [0, 1, 2], self.diff_writes
        created = [dict(path="/etc/cron.d/test-only", sha256=DIGEST, mode="0o600")
                   ] if self.install_finding and machine.endswith("install-vm") else []
        return json.dumps({
            "syscalls": dict(HEALTH, enabled={"openat": True, "connect": True}, openat=2, workload_seen=True),
            "mcp_scratch": {"ready": self.scratch_ready, "phases": phase_marks, "writes": writes},
            "tracefs": {"sched_exec": True}, "execs": [], "watch_failures": [], "vfs_events": [],
            "fs_diff": {"created": created, "modified": [], "deleted": []},
            **self.trace_updates.get(machine.split("-")[-2], {}),
        }).encode()

    def run_lab(self, **kwargs):
        return orch.detonate(target_path=str(FIXTURES / "v1.0.1"), baseline_path=str(FIXTURES / "v1.0.0"),
                             mcp_tool=TOOL, mcp_arguments=ARGUMENTS, vx=self.vx, **kwargs)

    def test_matching_result_and_tool_call_delta_keep_control_unchanged(self):
        receipt = {"point_id": "pnt_mock"}

        def capture(client, machine):
            self.assertIs(client, self.vx)
            self.assertTrue(machine.endswith("runtime-vm"))
            self.vx.stop_and_remove_machine.assert_not_called()
            return receipt

        capture = Mock(side_effect=capture)
        report = self.run_lab(runtime_capture=capture)
        review = report["mcp_review"]
        self.assertEqual(review["status"], "complete")
        self.assertTrue(review["result_match"])
        self.assertFalse(review["control_scratch_write"])
        self.assertEqual(review["baseline_phases"], [])
        self.assertEqual(review["added_phases"], ["tool_call"])
        self.assertEqual(report["demo_snapshot"], receipt)
        self.assertNotIn(DIGEST, json.dumps(report))
        self.assertIn("Added target phases: tool call", format_terminal_report(report))
        capture.assert_called_once()

        scripts = {}
        for call in self.vx.fs_write.call_args_list:
            if call.args[1] == "/run/.lurebox_cmd.sh":
                branch = call.args[0].split("-")[-2]
                scripts[branch] = call.args[2].decode()
        self.assertEqual(scripts["control"], orch._build_branch_shell("control", "mcp", "/home/dev/lurebox-target",
                                                                       False, "", None))
        expected = [TOOL, encode_arguments(TOOL, ARGUMENTS)]
        for branch in ("runtime", "diff"):
            trigger = next(line for line in scripts[branch].splitlines() if f"exec python3 -I {orch.MCP_REVIEW_PATH}" in line)
            tokens = shlex.split(trigger)
            start = tokens.index(orch.MCP_REVIEW_PATH) + 1
            self.assertEqual(tokens[start:start + 2], expected)

    def test_unequal_successful_results_preserve_delta_and_behavior(self):
        self.diff_digest = "b" * 64
        self.install_finding = True
        report = self.run_lab()
        review = report["mcp_review"]
        self.assertEqual(review["status"], "complete")
        self.assertIs(review["calls_succeeded"], True)
        self.assertIs(review["telemetry_complete"], True)
        self.assertIs(review["result_match"], False)
        self.assertEqual(review["added_phases"], ["tool_call"])
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["verdict"], "MALICIOUS")
        self.assertNotIn(self.diff_digest, json.dumps(report))
        self.assertIn("Call results: differ", format_terminal_report(report))
        self.assertIn("Tool results match<b>No", render_html(report))
        capture = Mock()
        retained = self.run_lab(runtime_capture=capture)
        capture.assert_not_called()
        self.assertEqual(retained["errors"], ["demo snapshot: matching results required"])

    def test_old_against_old_has_measured_zero_deltas(self):
        self.runtime_writes = []
        old = str(FIXTURES / "v1.0.0")
        report = orch.detonate(target_path=old, baseline_path=old, mcp_tool=TOOL,
                               mcp_arguments=ARGUMENTS, vx=self.vx)
        review = report["mcp_review"]
        self.assertEqual(review["status"], "complete")
        self.assertEqual(review["added_phases"], [])
        for counts in review["branch_observations"].values():
            self.assertEqual(counts, dict(target_only=0, baseline_only=0))
        self.assertEqual(report["verdict"], "CLEAN")

    def test_branch_sets_before_subtraction_are_private_and_bidirectional(self):
        def changes(digest):
            return dict(created=[dict(path="/tmp/private.log", sha256=digest, mode="0o644")],
                        modified=[dict(path="/tmp/shared", before=dict(sha256="c" * 64, mode="0o600"),
                                       after=dict(sha256="c" * 64, mode="0o644"))],
                        deleted=[])

        self.runtime_writes = []
        self.trace_updates["control"] = self.trace_updates["runtime"] = dict(
            fs_diff=changes("a" * 64), execs=[dict(filename="/private")] * 2)
        baseline = changes("b" * 64)
        baseline["deleted"].append(dict(path="/tmp/old", sha256="d" * 64, mode="0o600"))
        self.trace_updates["diff"] = dict(fs_diff=baseline)
        execute = self.vx.exec.side_effect

        def events(machine, command, **kwargs):
            if command[0] == "head" and machine.endswith(("control-sink", "runtime-sink")):
                return ExecResult(0, '{"kind":"dns","qname":"private.invalid"}\n', "", 1)
            return execute(machine, command, **kwargs)

        self.vx.exec.side_effect = events
        report = self.run_lab()
        review = report["mcp_review"]
        self.assertEqual(review["added_phases"], [])
        self.assertEqual(report["version_diff"]["added_execs"], [])
        self.assertEqual(review["branch_observations"], {
            "created": dict(target_only=1, baseline_only=1),
            "modified": dict(target_only=0, baseline_only=0),
            "deleted": dict(target_only=0, baseline_only=1),
            "executables": dict(target_only=1, baseline_only=0),
            "network": dict(target_only=1, baseline_only=0),
        })
        self.assertEqual(report["risk_score"], 0)
        self.assertNotIn("private", json.dumps(review))
        self.assertNotIn("private", render_html(report))
        self.assertNotIn("private.invalid", json.dumps(report))
        self.assertIn("File deletions: 0 / 1", format_terminal_report(report))

    def test_missing_or_partial_sources_are_unknown(self):
        partial = dict(created=[dict(path="/tmp/demo.log")], modified=[], deleted=[])
        for change in (dict(fs_diff=partial), dict(fs_diff={}), dict(tracefs={}), dict(watch_failures=["missed"]),
                       dict(syscalls={}), dict(execs=None)):
            with self.subTest(change=change):
                self.trace_updates["diff"] = change
                report = self.run_lab()
                review = report["mcp_review"]
                self.assertTrue(review["result_match"])
                self.assertFalse(review["telemetry_complete"])
                self.assertIsNone(review["branch_observations"])
                self.assertIsNone(review["added_phases"])
                self.assertIsNone(report["version_diff"])
                self.assertIn("File creations</th><td>Unknown", render_html(report))

    def test_control_install_and_scratch_gaps_suppress_both_deltas(self):
        for branch, change in (
            ("control", dict(fs_diff=None)), ("control", dict(execs=[None])),
            ("install", dict(vfs_events=[dict(path="/tmp/example", flags=None)])),
            ("install", dict(fs_diff=dict(created=[None], deleted=[], modified=[]))),
            ("runtime", dict(mcp_scratch=None)), ("diff", dict(mcp_scratch=[])),
        ):
            with self.subTest(branch=branch, change=change), patch.dict(self.trace_updates, {branch: change}):
                report = self.run_lab()
                review = report["mcp_review"]
                self.assertIs(review["result_match"], True)
                self.assertIs(review["telemetry_complete"], False)
                self.assertEqual(review["status"], "inconclusive")
                self.assertIsNone(review["added_phases"])
                self.assertIsNone(review["branch_observations"])
                self.assertIsNone(report["version_diff"])

    def test_network_counts_include_empty_names_and_dns_errors(self):
        execute = self.vx.exec.side_effect
        events = [
            dict(kind="tls_sni", sni=""), dict(kind="dns", qname=""),
            dict(kind="dns_error", error="private sinkhole detail"),
        ]

        def with_events(machine, command, **kwargs):
            if command[0] == "head" and machine.endswith("runtime-sink"):
                return ExecResult(0, "".join(json.dumps(event) + "\n" for event in events), "", 1)
            return execute(machine, command, **kwargs)

        self.vx.exec.side_effect = with_events
        report = self.run_lab()
        self.assertEqual(report["mcp_review"]["branch_observations"]["network"],
                         dict(target_only=3, baseline_only=0))
        self.assertEqual(report["version_diff"]["added_network_targets"], [])
        self.assertNotIn("private sinkhole detail", json.dumps(report))
        self.assertIn("Sinkhole signatures</th><td>3</td>", render_html(report))

    def test_missing_sink_or_lost_packets_preserve_known_mismatch(self):
        self.diff_digest = "b" * 64
        collect = orch._collect_sinkhole
        for missing in ("sink", "packets"):
            def partial(client, machine, result):
                collect(client, machine, result)
                if result["branch"] == "diff":
                    if missing == "sink":
                        del result["sinkhole_coverage"]
                    else:
                        result["traffic"]["dropped"] = 1

            with self.subTest(missing=missing), patch.object(orch, "_collect_sinkhole", partial):
                report = self.run_lab()
                review = report["mcp_review"]
                self.assertIs(review["result_match"], False)
                self.assertIs(review["telemetry_complete"], False)
                self.assertIsNone(review["branch_observations"])
                self.assertEqual(report["verdict"], "INCONCLUSIVE")

    def test_failed_call_and_missing_digest_are_distinct_from_monitoring_loss(self):
        for change, expected in ((dict(failed_call=True), False), (dict(diff_digest=""), None)):
            with self.subTest(change=change), patch.multiple(self, **change):
                review = self.run_lab()["mcp_review"]
                self.assertIs(review["calls_succeeded"], expected)
                self.assertIsNone(review["result_match"])
                self.assertIs(review["telemetry_complete"], not self.failed_call)
                self.assertIsNone(review["branch_observations"])

    def test_loss_or_failed_call_are_inconclusive(self):
        self.install_finding = True
        capture = Mock()
        for key, value, expected in (
            ("failed_call", True, None), ("scratch_ready", False, True),
            ("runtime_phases", [0, 1], True), ("diff_digest", "invalid", None), ("control_writes", [-1], True),
        ):
            with self.subTest(key=key), patch.object(self, key, value):
                result = self.run_lab(runtime_capture=capture)
                self.assertEqual(result["verdict"], "INCONCLUSIVE")
                self.assertEqual(result["mcp_review"]["status"], "inconclusive")
                self.assertEqual(result["mcp_review"]["behavior_verdict"], "MALICIOUS")
                self.assertIs(result["mcp_review"]["result_match"], expected)
                self.assertIsNone(result["mcp_review"]["scratch_write_added"])
                self.assertTrue(result["errors"])
        capture.assert_not_called()

    def test_snapshot_requires_target_tool_call_to_be_the_only_observed_write(self):
        capture = Mock()
        for changes in (dict(install_writes=[-1]), dict(runtime_writes=[0, 1], diff_writes=[0])):
            with self.subTest(changes=changes), patch.multiple(self, **changes):
                result = self.run_lab(runtime_capture=capture)
                self.assertEqual(result["mcp_review"]["added_phases"], ["tool_call"])
                self.assertIn("demo snapshot: isolated tool-call scratch write unavailable", result["errors"])
        capture.assert_not_called()

    def test_reject_unpinned_archive_before_contacting_virtax(self):
        validate = Mock(side_effect=ValueError("invalid package bytes"))
        with self.assertRaises(ValueError):
            self.run_lab(validate_archives=validate)
        validate.assert_called_once()
        self.vx.find_point.assert_not_called()

    def test_shared_scratch_write_has_no_added_phase(self):
        self.diff_writes = [1]
        capture = Mock()
        review = self.run_lab(runtime_capture=capture)["mcp_review"]
        self.assertEqual(review["status"], "complete")
        self.assertFalse(review["scratch_write_added"])
        self.assertEqual(review["added_phases"], [])
        capture.assert_not_called()


if __name__ == "__main__":
    unittest.main()
