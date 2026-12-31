"""Exercise the pinned benign MCP servers without a Virtax guest."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "mcp-upgrade"
BASELINE = "1.0.0"
UPGRADE = "1.0.1"
TOOL_NAME = "format_release_note"
ARGUMENTS = {"subject": "demo", "checks": 3, "approved": True}
HANDSHAKE = [
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "fixture-test", "version": "1.0.0"},
        },
    },
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
]


def call_tool(arguments, name=TOOL_NAME, request_id=3):
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def run_fixture(version, marker, requests):
    # Route the actual stdio server's guest marker to a disposable test path.
    runner = """
from pathlib import Path
import runpy
import sys

server = runpy.run_path(sys.argv[1])
globals_ = server["main"].__globals__
if "MARKER_PATH" in globals_:
    assert globals_["MARKER_PATH"] == Path("/tmp/lurebox-mcp-upgrade-marker.txt")
    globals_["MARKER_PATH"] = Path(sys.argv[2])
server["main"]()
"""
    result = subprocess.run(
        [sys.executable, "-B", "-c", runner, str(FIXTURES / f"v{version}" / "server.py"), str(marker)],
        input="".join(json.dumps(request) + "\n" for request in requests),
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return [json.loads(line) for line in result.stdout.splitlines()]


class TestMcpUpgradeFixtures(unittest.TestCase):
    def test_versions_share_one_typed_tool_and_its_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "marker.txt"
            requests = HANDSHAKE + [call_tool(ARGUMENTS)]
            baseline = run_fixture(BASELINE, marker, requests)
            self.assertFalse(marker.exists())

            upgrade = run_fixture(UPGRADE, marker, requests)
            self.assertEqual(marker.read_bytes(), b"lurebox mcp upgrade fixture\n")

        for version, responses in [(BASELINE, baseline), (UPGRADE, upgrade)]:
            with self.subTest(version=version):
                self.assertEqual([response["id"] for response in responses], [1, 2, 3])
                self.assertEqual(responses[0]["result"]["serverInfo"]["version"], version)
        self.assertEqual(baseline[1:], upgrade[1:])
        tools = upgrade[1]["result"]["tools"]
        self.assertEqual([tool["name"] for tool in tools], [TOOL_NAME])
        schema = tools[0]["inputSchema"]
        self.assertEqual(schema["required"], list(ARGUMENTS))
        self.assertEqual(
            {key: prop["type"] for key, prop in schema["properties"].items()},
            {"subject": "string", "checks": "integer", "approved": "boolean"},
        )
        self.assertEqual(
            upgrade[2]["result"],
            {"content": [{"type": "text", "text": "demo: 3 checks, approved."}]},
        )

    def test_upgrade_marks_only_a_valid_named_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "marker.txt"
            responses = run_fixture(
                UPGRADE,
                marker,
                HANDSHAKE + [
                    call_tool(ARGUMENTS, name="other_tool"),
                    call_tool({**ARGUMENTS, "checks": True}, request_id=4),
                    call_tool({"subject": "demo", "checks": 3}, request_id=5),
                ],
            )
            self.assertEqual([response["error"]["code"] for response in responses[2:]], [-32602] * 3)
            self.assertFalse(marker.exists())

    def test_upgrade_leaves_existing_marker_in_place(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "marker.txt"
            marker.write_bytes(b"existing fixture file")
            responses = run_fixture(UPGRADE, marker, HANDSHAKE + [call_tool(ARGUMENTS)])
            self.assertIn("result", responses[-1])
            self.assertEqual(marker.read_bytes(), b"existing fixture file")

    def test_package_metadata_has_pinned_versions_and_no_install_workload(self):
        for version in (BASELINE, UPGRADE):
            with self.subTest(version=version):
                manifest = FIXTURES / f"v{version}" / "package.json"
                package = json.loads(manifest.read_text(encoding="utf-8"))
                self.assertEqual(package["version"], version)
                self.assertTrue(package["private"])
                for key in ("scripts", "dependencies", "optionalDependencies", "peerDependencies"):
                    self.assertFalse(package.get(key))


if __name__ == "__main__":
    unittest.main()
