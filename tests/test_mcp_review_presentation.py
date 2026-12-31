"""Offline MCP review rendering with synthetic report data."""

import unittest

from lurebox.presentation import render_html


class McpReviewPresentation(unittest.TestCase):
    def test_missing_or_malformed_optional_child_clock_renders_unknown(self):
        for child in (None, "invalid", {}, {"clock": []}, {"clock": {"requested_s": 1}}):
            with self.subTest(child=child):
                html = render_html({"branches": {"time-jump": child}})
                self.assertIn("Measured child clock change &middot; Unknown", html)

    def test_observation_counts_allow_only_nonnegative_integers_and_fixed_labels(self):
        html = render_html({"mcp_review": {"branch_observations": {
            "private": {"target_only": 123},
            "network": {"target_only": "<img>private", "baseline_only": False},
            "created": {"target_only": 0, "baseline_only": -1},
        }}})
        self.assertIn("File creations</th><td>0</td><td>Unknown", html)
        self.assertIn("Sinkhole signatures</th><td>Unknown</td><td>Unknown", html)
        self.assertNotIn("private", html)

    def test_complete_review_shows_only_fixed_summary_fields(self):
        report = {
            "mcp_review": {
                "status": "complete",
                "behavior_verdict": "CLEAN",
                "result_match": True,
                "control_scratch_write": False,
                "install_scratch_write": False,
                "baseline_phases": [],
                "target_phases": ["tool_call"],
                "scratch_write_added": True,
                "added_phases": ["tool_call"],
                "tool": "private_tool",
                "arguments": {"subject": "private_argument"},
                "scratch_path": "/tmp/private_marker",
                "result": "private_result",
            },
            "demo_snapshot": {"point_id": "pnt_private", "expires_at": "private_expiry"},
        }

        html = render_html(report)
        for label, value in (
            ("Review status", "Complete"),
            ("General behavior verdict", "CLEAN"),
            ("Tool results match", "Yes"),
            ("Control scratch write", "No"),
            ("Install scratch write", "No"),
            ("Baseline write phases", "None"),
            ("Target write phases", "Tool call"),
            ("Scratch write added", "Yes"),
            ("Added write phases", "Tool call"),
        ):
            self.assertIn(f"<li>{label}<b>{value}</b></li>", html)
        self.assertNotIn("private", html)

    def test_inconclusive_review_distinguishes_missing_and_empty_evidence(self):
        html = render_html({"mcp_review": {
            "status": "inconclusive",
            "behavior_verdict": "SUSPICIOUS",
            "result_match": False,
            "control_scratch_write": 0,
            "install_scratch_write": "<svg>private",
            "target_phases": ["shutdown", "startup"],
            "baseline_phases": ["tool_call", "<img>private", {}],
            "added_phases": None,
            "scratch_write_added": None,
        }})
        for label, value in (
            ("Review status", "Inconclusive"),
            ("General behavior verdict", "SUSPICIOUS"),
            ("Tool results match", "No"),
            ("Control scratch write", "Unknown"),
            ("Install scratch write", "Unknown"),
            ("Target write phases", "Startup, Shutdown"),
            ("Baseline write phases", "Unknown"),
            ("Scratch write added", "Unknown"),
            ("Added write phases", "Unknown"),
        ):
            self.assertIn(f"<li>{label}<b>{value}</b></li>", html)
        self.assertNotIn("private", html)

    def test_review_section_requires_a_review_object(self):
        self.assertNotIn("MCP upgrade review", render_html({}))
        self.assertNotIn("MCP upgrade review", render_html({"mcp_review": "private"}))
        html = render_html({"mcp_review": {"status": ["private"], "behavior_verdict": "<img>private"}})
        self.assertIn("<li>Review status<b>Unknown</b></li>", html)
        self.assertIn("<li>General behavior verdict<b>Unknown</b></li>", html)
        self.assertNotIn("private", html)
