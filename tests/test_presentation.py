"""CLI and offline summary checks using synthetic reports only."""

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurebox import cli
from lurebox.presentation import Live, render_html


def sample():
    health = dict(failed=False, truncated=False, ready=True, dropped=0)
    branch = dict(exec_returncode=0, exec_duration_ms=123, stdout_tail="PRIVATE",
                  trace=dict(syscalls=dict(health, enabled=dict(openat=True, connect=True),
                                           workload_seen=True, openat=1)),
                  traffic=dict(health, enabled=True),
                  sinkhole_coverage=dict(failed=False, truncated=False))
    return dict(meta=dict(target="PRIVATE", total_wall_ms=3200, baseline="PRIVATE",
                          golden_point_id="PRIVATE", time_jump_days=14),
                verdict="SUSPICIOUS", risk_score=25, errors=[],
                findings=[dict(rule="dns_anomaly", evidence="PRIVATE", summary="PRIVATE")],
                total_noise_subtracted=8, version_diff=dict(added_execs=["PRIVATE"]),
                branches={"install": branch, "time-jump": dict(branch, exec_duration_ms=246,
                                                               clock=dict(actual_s=1209600))})


class Presentation(unittest.TestCase):
    def test_summary_measured_bars_and_missing_values(self):
        report = sample()
        report["branches"]["runtime"] = dict(exec_returncode=None, exec_duration_ms=0)
        html = render_html(report)
        for value in ("3,200 ms", "123 ms", "246 ms", "width:50.00%", "1,209,600 s",
                      "Unknown", "Added executables &middot; 1", "DNS anomaly", "@media print",
                      "aria-label", "time-jump", "SUSPICIOUS"):
            self.assertIn(value, html)
        for value in ("PRIVATE", " ? ", "<script", "http:", "https:", ">0 ms<"):
            self.assertNotIn(value, html)

    def test_reject_untrusted_fields_and_mark_losses(self):
        data = sample()
        text = '"><img src=x onerror=PRIVATE>'
        data.update(verdict=text, risk_score=text, errors=[text], findings=[dict(rule=text)])
        data["branches"]["install"].update(exec_duration_ms=text, exec_returncode=text)
        data["branches"]["install"]["traffic"]["dropped"] = 2
        data["branches"][text] = {}
        html = render_html(data)
        self.assertIn("Partial", html)
        self.assertIn("UNKNOWN", html)
        self.assertNotIn("PRIVATE", html)
        self.assertNotIn("<img", html)

    def test_ansi_rows_and_unknown_events(self):
        out = io.StringIO()
        out.isatty = lambda: True
        with patch.dict(os.environ, TERM="xterm", COLUMNS="80", LINES="24"):
            live = Live(out, True)
            live("install", "network")
            live("PRIVATE", "failed")
            live("time-jump", "PRIVATE")
            live("time-jump", "failed")
        self.assertIn("\033[5F", out.getvalue())
        self.assertEqual(out.getvalue().count("control"), 2)
        self.assertIn("Error", out.getvalue())
        self.assertNotIn("PRIVATE", out.getvalue())


class Command(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "summary.html"
        self.out = self.enterContext(patch("sys.stdout", new=io.StringIO()))
        self.err = self.enterContext(patch("sys.stderr", new=io.StringIO()))
        self.run_lab = self.enterContext(patch.object(cli, "detonate"))

    def invoke(self, *extra):
        return cli.main(["detonate", "demo", "--json", "--report", str(self.path), *extra])

    def test_live_stderr_and_unchanged_json(self):
        data = sample()
        raw = self.folder / "run.json"

        def run(observer, **options):
            observer("runtime", "workload")
            observer("time-jump", "clock")
            return data

        self.run_lab.side_effect = run
        self.assertEqual(self.invoke("--live", "--time-jump", "--json-out", str(raw)), 0)
        self.assertEqual(json.loads(self.out.getvalue()), data)
        self.assertEqual(json.loads(raw.read_text()), data)
        self.assertIn("Running workload", self.err.getvalue())
        self.assertIn("Advancing clock", self.err.getvalue())
        self.assertNotIn("\033", self.err.getvalue())
        self.assertNotIn("PRIVATE", self.err.getvalue())
        self.assertNotIn("PRIVATE", self.path.read_text())

    def test_aborted_run(self):
        self.run_lab.side_effect = RuntimeError("PRIVATE")
        self.assertEqual(self.invoke("--live"), 1)
        self.assertNotIn("PRIVATE", self.err.getvalue())
        self.assertIn("Stopped", self.err.getvalue())
        self.assertFalse(self.path.exists())

    def test_completed_with_errors(self):
        self.run_lab.return_value = dict(sample(), errors=["PRIVATE"], verdict="INCONCLUSIVE")
        self.assertEqual(self.invoke(), 1)
        self.assertIn("INCONCLUSIVE", self.path.read_text())
        self.assertEqual(self.err.getvalue(), "")

    def test_collisions_and_existing_files(self):
        sub = self.folder / "sub"
        sub.mkdir()
        self.assertEqual(self.invoke("--json-out", str(sub / ".." / self.path.name)), 1)
        self.assertFalse(self.path.exists())
        other = self.folder / "run.json"
        other.write_text("keep")
        self.assertEqual(self.invoke("--json-out", str(other)), 1)
        self.assertEqual(other.read_text(), "keep")
        self.path.write_text("keep")
        self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.path.read_text(), "keep")
        self.run_lab.assert_not_called()

    def test_named_mcp_call_keeps_json_argument_types(self):
        self.run_lab.return_value = sample()
        args = '{"subject":"demo","checks":3,"approved":true}'
        self.assertEqual(self.invoke("--mcp-tool", "format_release_note", "--mcp-arguments", args), 0)
        self.assertEqual(self.run_lab.call_args.kwargs["mcp_tool"], "format_release_note")
        self.assertEqual(self.run_lab.call_args.kwargs["mcp_arguments"],
                         {"subject": "demo", "checks": 3, "approved": True})

    def test_invalid_mcp_arguments_do_not_launch_guests(self):
        self.assertEqual(self.invoke("--mcp-tool", "format_release_note", "--mcp-arguments", "[]"), 1)
        self.assertEqual(self.invoke("--mcp-arguments", "{}"), 1)
        self.run_lab.assert_not_called()

    def test_demo_retention_passes_capture_callback_only_after_validation(self):
        self.run_lab.return_value = sample()
        args = ("--retain-demo-snapshot", "--baseline", "baseline", "--mcp-tool", "format_release_note",
                "--mcp-arguments", '{"subject":"demo","checks":3,"approved":true}')
        with patch("lurebox.demo_snapshot.validate_demo_fixture", side_effect=ValueError):
            self.assertEqual(self.invoke(*args), 1)
        self.run_lab.assert_not_called()
        with patch("lurebox.demo_snapshot.validate_demo_fixture") as validate:
            self.assertEqual(self.invoke(*args), 0)
        validate.assert_called_once_with("demo", "baseline", "format_release_note",
                                         {"subject": "demo", "checks": 3, "approved": True})
        self.assertEqual(self.run_lab.call_args.kwargs["runtime_capture"].__name__, "retain_demo_snapshot")

    def test_snapshot_show_and_remove_dispatch(self):
        with patch.object(cli, "VirtaxClient") as client:
            for action, operation, response in (
                ("show", "show_demo_snapshot", "lurebox mcp upgrade fixture"),
                ("remove", "remove_demo_snapshot", "Demo Point removed."),
            ):
                with patch("lurebox.demo_snapshot." + operation, return_value=response) as invoke:
                    self.assertEqual(cli.main(["demo-snapshot", action, "pnt_fixture"]), 0)
                invoke.assert_called_once_with(client.return_value, "pnt_fixture")
        self.assertEqual(self.out.getvalue().splitlines(),
                         ["lurebox mcp upgrade fixture", "Demo Point removed."])

    def test_file_created_during_run(self):
        def race(**kwargs):
            self.path.write_text("keep")
            return sample()

        self.run_lab.side_effect = race
        self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.path.read_text(), "keep")
