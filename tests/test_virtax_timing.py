"""Offline coverage for Virtax timing. No real client or firewall commands are invoked."""

import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import compare_virtax_timing as timing


class Sandbox:
    def __init__(self):
        self.resources = {kind: {} for kind in timing.KINDS}
        self.resources["disk"]["base"] = {"id": "base", "name": "local", "ready": True}
        self.calls = []
        self.mismatched_point = False
        self.point_memory_kib = 1000000
        self.fail_creation = None
        self.fail_stop = False

    def allocate(self, kind, name, **metadata):
        self.resources[kind][name] = {"id": name, "name": name, **metadata}
        if self.fail_creation == kind:
            raise TimeoutError(kind)
        return name

    def run_vx_json(self, command):
        kind, operation = command
        assert operation == "list"
        return {"items": list(self.resources[kind].values())}

    def find_disk(self, name):
        assert name in {"lurebox-devbox-base", "local"}
        return self.resources["disk"]["base"]

    def create_network(self, name, cidr):
        assert cidr == timing.CIDR
        return self.allocate("network", name)

    def remove_network(self, network_id):
        del self.resources["network"][network_id]

    def copy_disk(self, disk_id, name):
        source = self.resources["disk"][disk_id]
        self.calls.append(("copy", source["id"]))
        return self.allocate("disk", name, initialized=source.get("initialized", False)), 1

    def remove_disk(self, disk_id):
        del self.resources["disk"][disk_id]

    def create_machine(self, name, disk_id, net_id, ip, egress, cpus, memory, command, args):
        assert (cpus, memory, command, args) == (2, "1G", ["/bin/sleep"], ["infinity"])
        return self.machine(name, disk_id, net_id, ip, egress, "cold")

    def create_machine_from_point(self, name, disk_id, point_id, net_id, ip, egress):
        point = self.resources["point"][point_id]
        assert point["ready"] and self.resources["disk"][disk_id]["initialized"]
        return self.machine(name, disk_id, net_id, ip, egress, "point")

    def machine(self, name, disk_id, net_id, ip, egress, arm):
        assert net_id in self.resources["network"]
        assert (ip, egress) == (timing.IP, "eth0=none")
        assert not self.resources["machine"]  # The builder and arms run sequentially.
        self.calls.append(("boot", arm))
        return self.allocate("machine", name, disk=disk_id, arm=arm), 1

    def stop_and_remove_machine(self, machine_id):
        machine = self.resources["machine"].pop(machine_id)
        self.remove_disk(machine["disk"])
        if self.fail_stop:
            raise RuntimeError("stop failed, remove succeeded")

    def capture_point(self, machine_id, name):
        machine = self.resources["machine"][machine_id]
        assert self.resources["disk"][machine["disk"]]["initialized"]
        disk = self.allocate("disk", f"{name}-frozen", initialized=True)
        return self.allocate("point", name, disks=[{"disk": disk}], ready=True), 1

    def find_point(self, point_id):
        return self.resources["point"][point_id]

    def remove_point(self, point_id):
        point = self.resources["point"].pop(point_id)
        self.remove_disk(point["disks"][0]["disk"])

    def exec(self, machine_id, command, timeout):
        assert timeout == 30 and command[:3] == ["/usr/bin/python3", "-I", "-c"]
        machine = self.resources["machine"][machine_id]
        disk = self.resources["disk"][machine["disk"]]
        if command[3] == timing.INITIALIZE:
            assert machine["arm"] == "cold" and not disk["initialized"]
            disk["initialized"] = True
            self.calls.append(("initialize", machine["arm"]))
            return SimpleNamespace(returncode=0)
        assert command[3] == timing.WORKLOAD and disk["initialized"]
        self.calls.append(("workload", machine["arm"]))
        mem = self.point_memory_kib if machine["arm"] == "point" else 1000000
        return SimpleNamespace(returncode=0, stdout=json.dumps({
            "result": timing.expected_output(), "cpus": 2, "mem_total_kib": mem,
            "python": [3, 11, 2],
        }))

    def fs_read(self, machine_id, path):
        assert path == f"{timing.GUEST_DIR}/result.txt"
        if self.mismatched_point and self.resources["machine"][machine_id]["arm"] == "point":
            return b"wrong"
        return timing.expected_output().encode("ascii")


class TimingTest(unittest.TestCase):
    def setUp(self):
        self.lab = Sandbox()
        self.client = self.enterContext(patch.object(timing, "VirtaxClient", return_value=self.lab))
        self.firewall = self.enterContext(patch.object(timing, "verify_firewall_locked",
                                                       return_value=SimpleNamespace(locked=True)))
        self.enterContext(patch("sys.stderr", new=io.StringIO()))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = root / "timing.json"

    def invoke(self):
        return timing.main(["--out", str(self.output), "--pairs", "2"])

    def result(self):
        return json.loads(self.output.read_text(encoding="utf-8"))

    def assert_no_leaks(self):
        self.assertEqual(timing.inventory(self.lab), {
            "machine": set(), "network": set(), "point": set(), "disk": {"base"},
        })

    def test_same_initialization_and_workload_with_counterbalanced_order(self):
        self.assertEqual(self.invoke(), 0)
        report = self.result()
        self.assertTrue(report["inventory_clean"])
        self.assertEqual(report["status"], "matched")
        self.assertEqual([pair["order"] for pair in report["pairs"]], [["cold", "point"], ["point", "cold"]])
        self.assertEqual([value for op, value in self.lab.calls if op == "workload"],
                         ["cold", "point", "point", "cold"])
        self.assertEqual([op for op, _ in self.lab.calls].count("initialize"), 3)
        copies = [disk for op, disk in self.lab.calls if op == "copy"]
        frozen_disk = copies[2]
        self.assertTrue(frozen_disk.endswith("-point-frozen"))
        self.assertEqual(copies, ["base", "base", frozen_disk, frozen_disk, "base"])
        self.assertGreaterEqual(report["point_build"]["capture_ms"], 0)
        for pair in report["pairs"]:
            self.assertTrue(pair["evidence_equal"])
            for arm in timing.ARMS:
                self.assertTrue(pair["arms"][arm]["evidence"]["valid"])
                for field in timing.PHASES:
                    self.assertGreaterEqual(pair["arms"][arm][field], 0)
                    self.assertGreaterEqual(report["summary"][arm][field]["median"], 0)
        self.assert_no_leaks()

    def test_artifact_mismatch_retains_raw_samples_and_omits_summary(self):
        self.lab.mismatched_point = True
        self.assertEqual(self.invoke(), 1)
        report = self.result()
        self.assertEqual(report["status"], "evidence_mismatch")
        self.assertNotIn("summary", report)
        self.assertFalse(report["pairs"][0]["arms"]["point"]["evidence"]["artifact_matches"])
        self.assert_no_leaks()

    def test_same_artifact_with_different_guest_memory_fails_equivalence(self):
        self.lab.point_memory_kib = 900000
        self.assertEqual(self.invoke(), 1)
        pair = self.result()["pairs"][0]
        self.assertTrue(all(arm["evidence"]["artifact_matches"] for arm in pair["arms"].values()))
        self.assertFalse(pair["evidence_equal"])
        self.assert_no_leaks()

    def test_allocations_are_recovered_after_ambiguous_cli_failures(self):
        for kind in timing.KINDS:
            with self.subTest(kind=kind):
                self.lab.fail_creation = kind
                self.assertEqual(self.invoke(), 2)
                self.assertEqual(self.result()["status"], "aborted")
                self.assertTrue(self.result()["inventory_clean"])
                self.assert_no_leaks()
                self.output.unlink()

    def test_stop_error_after_removal_still_reports_failed_cleanup(self):
        self.lab.fail_stop = True
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.result()["point_build"]["cleanup_errors"], ["machine"])
        self.assert_no_leaks()

    def test_unlocked_firewall_and_existing_output_prevent_provisioning(self):
        self.firewall.return_value.locked = False
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.lab.calls, [])
        original = self.output.read_bytes()
        self.assertEqual(self.invoke(), 2)
        self.client.assert_called_once()
        self.assertEqual(self.output.read_bytes(), original)
        self.assert_no_leaks()

    def test_fixed_guest_workload_produces_the_expected_bytes(self):
        root = self.output.with_suffix("")
        output = io.StringIO()
        with patch("sys.stdout", output):
            for script in (timing.INITIALIZE, timing.WORKLOAD):
                script = script.replace(repr(timing.GUEST_DIR), repr(str(root)))
                script = script.replace('Path("/proc/meminfo")', f"Path({str(self.output)!r})")
                self.output.write_text("MemTotal:      1000000 kB\n", encoding="ascii")
                exec(compile(script, "<fixed guest script>", "exec"), {})
        self.assertEqual(json.loads(output.getvalue())["result"], timing.expected_output())
        self.assertEqual((root / "result.txt").read_bytes(), timing.expected_output().encode("ascii"))


if __name__ == "__main__":
    unittest.main()
