"""Offline tests for the narrowly scoped demo Point lifecycle."""

import io
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, call, patch
from uuid import UUID

from lurebox import demo_snapshot as demo
from lurebox.orchestrator import pack_target_tar_gz
from lurebox.vx import ExecResult, VirtaxError


POINT_ID = "pnt_demo"
RUNTIME_ID = "mch_runtime"
SOURCE_DISK = "dsk_frozen"
TOKEN = UUID("12345678-90ab-cdef-1234-567890abcdef")
POINT_NAME = f"lb-demo-{TOKEN.hex}"
COPY_NAME = f"lb-demo-show-{TOKEN.hex}"


class DemoSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path.cwd())))
        self.state = self.temp / "state"
        self.enterContext(patch.object(demo, "STATE_ROOT", self.state))
        self.enterContext(patch.object(demo, "uuid4", return_value=TOKEN))
        self.clock = self.enterContext(patch.object(demo.time, "time", return_value=1000))
        self.firewall = self.enterContext(patch.object(demo, "verify_firewall_locked", return_value=Mock(locked=True)))
        self.vx = Mock(api="local-lab")
        self.vx.capture_point.return_value = POINT_ID, 5
        self.vx.find_point.return_value = dict(
            id=POINT_ID, name=POINT_NAME, ready=True, disks=[{"disk": SOURCE_DISK}],
        )
        self.vx.create_network.return_value = "net_copy"
        self.vx.copy_disk.return_value = "dsk_copy", 5
        self.vx.create_machine_from_point.return_value = "mch_copy", 5
        self.vx.exec.return_value = ExecResult(0, "", "", 5)
        self.vx.run_vx_json.return_value = []

    def retain(self):
        receipt = demo.retain_demo_snapshot(self.vx, RUNTIME_ID)
        self.vx.capture_point.assert_called_once_with(RUNTIME_ID, POINT_NAME)
        self.vx.reset_mock()
        return receipt

    def test_fixture_requires_real_pinned_directory_contents_and_argument_types(self):
        original = demo.FIXTURE_ROOT
        target = original / "v1.0.1"
        baseline = original / "v1.0.0"
        demo.validate_demo_fixture(target, baseline, demo.DEMO_TOOL, demo.DEMO_ARGUMENTS)
        self.assertFalse(self.state.exists())
        for args in ({"checks": 3.0}, {"approved": 1}, {"subject": "extra"}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                demo.validate_demo_fixture(target, baseline, demo.DEMO_TOOL, {**demo.DEMO_ARGUMENTS, **args})
        alternate = self.temp / "fixture"
        shutil.copytree(original, alternate)
        with self.assertRaises(ValueError):
            demo.validate_demo_fixture(alternate / target.name, baseline, demo.DEMO_TOOL, demo.DEMO_ARGUMENTS)
        with patch.object(demo, "FIXTURE_ROOT", alternate):
            staged_target = alternate / target.name
            staged_baseline = alternate / baseline.name
            marker = staged_target / "extra.txt"
            marker.touch()
            with self.assertRaises(ValueError):
                demo.validate_demo_fixture(staged_target, staged_baseline, demo.DEMO_TOOL, demo.DEMO_ARGUMENTS)
            marker.unlink()
            (staged_baseline / "server.py").write_text("# modified", encoding="utf-8")
            with self.assertRaises(ValueError):
                demo.validate_demo_fixture(staged_target, staged_baseline, demo.DEMO_TOOL, demo.DEMO_ARGUMENTS)

    def test_archive_validation_checks_packed_bytes_and_metadata(self):
        target = demo.FIXTURE_ROOT / "v1.0.1"
        baseline = demo.FIXTURE_ROOT / "v1.0.0"
        upgrade_tar, _, _ = pack_target_tar_gz(target)
        baseline_tar, _, _ = pack_target_tar_gz(baseline)
        demo.validate_demo_archives(upgrade_tar, baseline_tar)
        with self.assertRaises(ValueError):
            demo.validate_demo_archives(baseline_tar, upgrade_tar)

        for attack in ("additional", "duplicate", "modified", "symlink", "setuid"):
            with self.subTest(attack=attack):
                payload = io.BytesIO()
                with tarfile.open(fileobj=payload, mode="w:gz") as archive:
                    archive.add(target / "package.json", arcname="package.json")
                    data = (target / "server.py").read_bytes() if attack != "modified" else b"# modified"
                    entry = tarfile.TarInfo("server.py")
                    entry.size = len(data)
                    if attack == "setuid":
                        entry.mode = 0o4755
                    if attack == "symlink":
                        entry.type = tarfile.SYMTYPE
                        entry.linkname = "/tmp/unrelated"
                        entry.size = 0
                    archive.addfile(entry, io.BytesIO(data))
                    if attack in ("duplicate", "additional"):
                        name = "server.py" if attack == "duplicate" else "extra"
                        archive.addfile(tarfile.TarInfo(name))
                with self.assertRaises(ValueError):
                    demo.validate_demo_archives(payload.getvalue(), baseline_tar)

    def test_cap_expiry_and_explicit_remove(self):
        self.assertEqual(self.retain(), {"point_id": POINT_ID, "expires_at": "1970-01-01T01:16:40+00:00"})
        with self.assertRaises(VirtaxError):
            demo.retain_demo_snapshot(self.vx, RUNTIME_ID)
        self.clock.return_value = 4600
        with self.assertRaises(VirtaxError):
            demo.show_demo_snapshot(self.vx, POINT_ID)
        with self.assertRaises(VirtaxError):
            demo.retain_demo_snapshot(self.vx, RUNTIME_ID)
        self.assertEqual(self.vx.method_calls, [])
        self.assertEqual(demo.remove_demo_snapshot(self.vx, POINT_ID), "Demo Point removed.")
        self.vx.remove_point.assert_called_once_with(POINT_ID)
        self.retain()

    def test_slot_lock_fails_immediately_if_already_in_use(self):
        with demo._locked_state(self.vx), self.assertRaises(OSError):
            demo.retain_demo_snapshot(self.vx, RUNTIME_ID)
        self.vx.capture_point.assert_not_called()

    def test_unknown_or_substituted_point_cannot_be_shown_or_removed(self):
        self.retain()
        for operation in (demo.show_demo_snapshot, demo.remove_demo_snapshot):
            for point_id in ("--unsafe", "pnt_other"):
                with self.subTest(operation=operation, point_id=point_id), self.assertRaises(VirtaxError):
                    operation(self.vx, point_id)
        self.assertEqual(self.vx.method_calls, [])
        self.vx.find_point.return_value["name"] = "other"
        with self.assertRaises(VirtaxError):
            demo.remove_demo_snapshot(self.vx, POINT_ID)
        self.vx.remove_point.assert_not_called()

    def test_remove_recovers_managed_slot_if_point_is_already_absent(self):
        self.retain()
        self.vx.find_point.side_effect = VirtaxError("unavailable")
        self.vx.list_points.return_value = [{"id": "pnt_other", "name": "unrelated"}]
        self.assertEqual(demo.remove_demo_snapshot(self.vx, POINT_ID), "Demo Point removed.")
        self.vx.remove_point.assert_not_called()
        self.assertEqual(list(self.state.glob("*.json")), [])

    def test_show_reads_only_marker_through_exact_disposable_copy(self):
        self.retain()
        self.assertEqual(demo.show_demo_snapshot(self.vx, POINT_ID), demo.MARKER_CONTENT.rstrip("\n"))
        self.assertEqual(self.vx.method_calls, [
            call.find_point(POINT_ID),
            call.create_network(f"{COPY_NAME}-net", "10.70.146.0/24"),
            call.copy_disk(SOURCE_DISK, f"{COPY_NAME}-disk"),
            call.create_machine_from_point(disk_id="dsk_copy", point_id=POINT_ID, name=f"{COPY_NAME}-vm",
                                           net_id="net_copy", ip="10.70.146.10", egress="eth0=none"),
            call.exec("mch_copy", ["/usr/bin/python3", "-I", "-S", "-c", demo.MARKER_CHECK],
                      user="dev", timeout=5),
            call.stop_and_remove_machine("mch_copy"),
            call.remove_network("net_copy"),
        ])

    def test_firewall_failure_prevents_provisioning_or_boot(self):
        self.retain()
        self.firewall.return_value.locked = False
        with self.assertRaises(VirtaxError):
            demo.show_demo_snapshot(self.vx, POINT_ID)
        self.assertEqual(self.vx.method_calls, [])
        self.firewall.side_effect = [Mock(locked=True), Mock(locked=False)]
        with self.assertRaises(VirtaxError):
            demo.show_demo_snapshot(self.vx, POINT_ID)
        self.vx.create_machine_from_point.assert_not_called()
        self.assertEqual(self.vx.method_calls[-2:], [call.remove_disk("dsk_copy"), call.remove_network("net_copy")])

    def test_bad_marker_and_machine_cleanup_failure_still_drain_copy(self):
        self.retain()
        self.vx.exec.return_value = ExecResult(0, "unexpected output", "", 5)
        self.vx.stop_and_remove_machine.side_effect = VirtaxError("remove failed")
        self.vx.run_vx_json.return_value = {"disks": [{"name": f"{COPY_NAME}-disk", "id": "dsk_copy"}]}
        with self.assertRaisesRegex(VirtaxError, "cleanup failed"):
            demo.show_demo_snapshot(self.vx, POINT_ID)
        self.assertEqual(self.vx.method_calls[-4:], [
            call.stop_and_remove_machine("mch_copy"),
            call.run_vx_json(["disk", "list"], timeout=15),
            call.remove_disk("dsk_copy"),
            call.remove_network("net_copy"),
        ])
        self.vx.remove_point.assert_not_called()

    def test_failed_machine_creation_can_be_reconciled_by_exact_name(self):
        self.retain()
        self.vx.create_machine_from_point.side_effect = VirtaxError("wait failed")
        self.vx.run_vx_json.return_value = {"machines": [
            {"name": f"{COPY_NAME}-vm", "id": "mch_copy"},
            {"name": "unrelated", "id": "mch_other"},
        ]}
        with self.assertRaisesRegex(VirtaxError, "wait failed"):
            demo.show_demo_snapshot(self.vx, POINT_ID)
        self.assertEqual(self.vx.method_calls[-3:], [
            call.run_vx_json(["machine", "list"], timeout=15),
            call.stop_and_remove_machine("mch_copy"),
            call.remove_network("net_copy"),
        ])

    def test_failed_capture_cleans_only_the_exact_reserved_point(self):
        self.vx.capture_point.side_effect = VirtaxError("wait failed")
        self.vx.list_points.return_value = [
            self.vx.find_point.return_value, {"name": "unrelated", "id": "pnt_other"},
        ]
        with self.assertRaisesRegex(VirtaxError, "wait failed"):
            demo.retain_demo_snapshot(self.vx, RUNTIME_ID)
        self.vx.remove_point.assert_called_once_with(POINT_ID)
        self.assertEqual(list(self.state.glob("*.json")), [])


if __name__ == "__main__":
    unittest.main()
