"""Synthetic bytes only. No package, VM, container or network execution."""

import hashlib
import io
import json
from pathlib import Path
import shlex
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import prepare_packages as prep, validate_packages as val


def archive(path="package/package.json"):
    data = b'{"name":"chalk","version":"5.4.1"}'
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(path)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def report():
    health = dict(ready=True, dropped=0, truncated=False, failed=False)
    calls = dict(health, enabled={"openat": True, "connect": True}, workload_seen=True, openat=5)
    return dict(meta=dict(firewall_locked=True, total_wall_ms=10), risk_score=0, verdict="CLEAN",
                errors=[], findings=[], branches={
                    name: dict(exec_returncode=0, stdout_tail="PRIVATE", trace={"syscalls": calls},
                               traffic=dict(health, enabled=True), sinkhole_coverage=health)
                    for name in val.BRANCHES})


class Validation(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.tmp / "input"
        self.out = self.tmp / "result.json"
        self.archive = archive()
        self.wheel = "python_dateutil-2.9.0.post0-py2.py3-none-any.whl"
        self.npm = dict(name="chalk", version="5.4.1", kind="npm", module="chalk",
                        files={"package.tgz": hashlib.sha256(self.archive).hexdigest()})
        self.py = dict(name="python-dateutil", version="2.9.0.post0", kind="python", module="dateutil",
                       files={self.wheel: hashlib.sha256(b"opaque").hexdigest()})
        self.source = self.tmp / "manifest.json"
        self.source.write_text(json.dumps([self.npm, self.py]))
        url = "https://files.pythonhosted.org/packages/" + self.wheel
        metadata = json.dumps(dict(urls=[dict(filename=self.wheel, url=url)])).encode()
        with patch.object(prep, "download", side_effect=[self.archive, metadata, b"opaque"]) as get:
            prep.prepare(self.source, self.root)
            self.urls = [c.args[0] for c in get.call_args_list]
        self.vx = self.enterContext(patch.object(val, "VirtaxClient")).return_value
        self.vx.run_vx_json.return_value = []
        self.lock = self.enterContext(patch.object(val.lab, "verify_firewall_locked", return_value=Mock(locked=True)))
        self.run_case = self.enterContext(patch.object(val.lab, "detonate", return_value=report()))
        self.enterContext(patch("sys.stderr", new=io.StringIO()))
        self.enterContext(patch("sys.stdout", new=io.StringIO()))

    def invoke(self, *options):
        return val.main([str(self.root), "--out", str(self.out), *options])

    def test_preparation_and_offline_dry_run(self):
        self.assertEqual(self.urls[:2], ["https://registry.npmjs.org/chalk/-/chalk-5.4.1.tgz",
                                        "https://pypi.org/pypi/python_dateutil/2.9.0.post0/json"])
        self.assertEqual(self.invoke("--dry-run"), 2)  # full suite cannot silently shrink
        self.assertEqual(self.invoke("--only", "chalk", "--only", "python-dateutil", "--dry-run"), 0)
        self.run_case.assert_not_called()
        self.lock.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_hash_before_extraction_and_restricted_paths(self):
        with patch.object(prep, "download", return_value=b"changed"), patch.object(prep, "unpack") as unpack:
            with self.assertRaises(ValueError):
                prep.prepare(self.source, self.tmp / "new")
            unpack.assert_not_called()
        with self.assertRaises(ValueError):
            prep.unpack(archive("package/../outside"), self.tmp)
        with patch.object(prep, "download", return_value=json.dumps(
                {"urls": [{"filename": self.wheel, "url": "https://example.invalid/" + self.wheel}]})):
            with self.assertRaises(ValueError):
                prep.wheel_url(self.wheel)

    def test_drift_or_invalid_module_rejected(self):
        bad = dict(self.npm, module="other")
        with self.assertRaises(ValueError):
            val.verify_package(self.root, bad)
        (self.root / "chalk/package.json").write_text("{}")
        self.assertEqual(self.invoke("--only", "chalk"), 2)
        self.run_case.assert_not_called()

    def test_staging_and_actual_branch_selection(self):
        dest = self.tmp / "staged"
        self.assertIsNone(val.stage(self.root, self.py, dest, "10.9.9"))
        for phase, filename in (("install", "install.py"), ("runtime", "main.py")):
            shell = val.lab._build_branch_shell(phase, "python", val.TARGET, True, "staged", None)
            self.assertIn(val.TARGET + "/" + filename, shell)
            code = (dest / filename).read_text()
            compile(code, filename, "exec")
            self.assertIn("runtime = " + str(phase == "runtime"), code)
            for flag in ("--no-deps", "--no-cache-dir", "--no-index", "--target"):
                self.assertIn(flag, code)
        self.assertFalse((self.root / self.py["name"] / "main.py").exists())

    def test_same_npm_steps_and_nonroot_docker(self):
        steps = val.npm_steps(self.npm, "10.9.9")
        self.assertIn("process.version !== 'v22.24.0'", steps[0][2])
        self.assertIn("execFileSync('npm'", steps[0][2])
        self.assertEqual(steps[0][-1], "10.9.9")
        install = val.lab._build_branch_shell("install", "npm", val.TARGET, True, "", None)
        self.assertIn(shlex.join(steps[1]), install)
        with patch.object(val.subprocess, "run", return_value=Mock(returncode=1, stdout=b"[0,1]\n[0,4]\n[1,2]\n")) as run:
            self.assertEqual(self.invoke("--only", "chalk", "--docker"), 1)
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[cmd.index("--user")+1], "node")
        self.assertEqual(cmd[cmd.index("--network")+1], "none")
        self.assertIn("--pull=never", cmd)
        self.assertIn("--rm", cmd)
        self.assertEqual(json.loads(cmd[-1]), steps)
        self.assertEqual(self.run_case.call_args.kwargs["runtime_cmd"], " && ".join(map(shlex.join, steps)))
        self.assertEqual(json.loads(self.out.read_text())["cases"][0]["docker"]["import"]["rc"], 1)

    def test_suite_exit_is_separate_from_compatibility(self):
        for label, changes in (
            ("clean", {}),
            ("verdict", {"verdict": "SUSPICIOUS"}),
            ("score", {"risk_score": 10}),
            ("rules", {"findings": [{"rule": "dns_anomaly"}]}),
        ):
            with self.subTest(label=label):
                self.out = self.tmp / (label + ".json")
                self.run_case.return_value = {**report(), **changes}
                self.assertEqual(self.invoke("--only", "chalk"), 0 if label == "clean" else 1)
                row = json.loads(self.out.read_text())["cases"][0]
                self.assertEqual(row["status"], "completed")
                self.assertTrue(row["lurebox"]["ok"])

    def test_failed_install_missing_runtime_and_redaction(self):
        data = self.run_case.return_value
        data["branches"]["install"]["exec_returncode"] = 7
        del data["branches"]["runtime"]
        data.update(errors=["PRIVATE"], findings=[dict(rule="dns_anomaly", evidence="PRIVATE")])
        self.assertEqual(self.invoke("--only", "chalk"), 1)
        self.assertNotIn("PRIVATE", self.out.read_text())
        summary = json.loads(self.out.read_text())["cases"][0]["lurebox"]
        self.assertEqual(summary["exits"]["install"], 7)
        self.assertIsNone(summary["exits"]["runtime"])
        self.assertEqual(summary["rules"], ["dns_anomaly"])

    def test_unlocked_aborts_before_work(self):
        self.lock.return_value.locked = False
        self.assertEqual(self.invoke("--only", "chalk"), 2)
        self.run_case.assert_not_called()

    def test_drift_halts_and_keeps_progress(self):
        self.vx.run_vx_json.side_effect = [[]] * 8 + [[dict(id="extra")], [], [], []]
        self.assertEqual(self.invoke("--only", "chalk", "--only", "python-dateutil"), 2)
        data = json.loads(self.out.read_text())
        self.assertFalse(data["complete"])
        self.assertEqual([row["status"] for row in data["cases"]], ["aborted", "pending"])
        self.run_case.assert_called_once()



class RepeatClean(unittest.TestCase):
    def setUp(self):
        from scripts import repeat_clean
        self.qa = repeat_clean
        self.out = Path(self.enterContext(tempfile.TemporaryDirectory())) / "runs.jsonl"
        self.enterContext(patch("sys.stderr", new=io.StringIO()))
        self.enterContext(patch("sys.stdout", new=io.StringIO()))
        self.vx = self.enterContext(patch.object(repeat_clean, "VirtaxClient")).return_value
        self.vx.run_vx_json.return_value = []
        self.fw = self.enterContext(patch.object(repeat_clean, "verify_firewall_locked", return_value=Mock(locked=True)))
        data = report()
        for branch in data["branches"].values():
            branch.update(fork_ms=2, host_telemetry=dict(cow_depth=1, vmm_pss_dirty_kib=12))
        self.run_case = self.enterContext(patch.object(repeat_clean, "detonate", return_value=data))

    def invoke(self, *args):
        return self.qa.main(["--out", str(self.out), *args])

    def test_runs_without_git(self):
        with patch.dict("os.environ", PATH=""), patch("subprocess.Popen", side_effect=FileNotFoundError) as spawn:
            self.assertEqual(self.invoke("--runs", "1"), 0)
        spawn.assert_not_called()
        self.assertTrue(json.loads(self.out.read_text())["pass"])

    def test_default_count_and_exclusive_output(self):
        self.assertEqual(self.invoke(), 0)
        rows = list(map(json.loads, self.out.read_text().splitlines()))
        self.assertEqual(len(rows), 100)
        self.assertEqual(rows[-1], {"trial": 100, "ms": 10, "verdict": "CLEAN", "score": 0,
                         "errors": 0, "branches": 4, "exit_codes": [0]*4, "fork_ms": [2]*4,
                         "dirty_kib": [12]*4, "depth": [1]*4, "drops": [0]*4,
                         "inventory_ok": True, "pass": True})
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.run_case.call_count, 100)

    def test_failures_are_logged_and_continue(self):
        data = self.run_case.return_value
        data["branches"]["install"]["traffic"]["dropped"] = 1
        self.run_case.side_effect = [RuntimeError("PRIVATE"), data]
        self.assertEqual(self.invoke("--runs", "2"), 1)
        self.assertNotIn("PRIVATE", self.out.read_text())
        self.assertEqual([json.loads(line)["pass"] for line in self.out.read_text().splitlines()], [False, False])

    def test_abort_on_drift(self):
        self.vx.run_vx_json.side_effect = [[]]*4 + [[{"id": "new"}], [], [], []]
        self.assertEqual(self.invoke(), 2)
        self.assertFalse(json.loads(self.out.read_text())["inventory_ok"])
        self.run_case.assert_called_once()

    def test_invalid_count_or_unlocked_firewall(self):
        with self.assertRaises(SystemExit):
            self.invoke("--runs", "0")
        self.fw.return_value.locked = False
        self.assertEqual(self.invoke(), 2)
        self.run_case.assert_not_called()
