"""Offline only. No guest commands, host capture or vx processes are executed."""

from contextlib import redirect_stdout
import io
import json
import unittest
import subprocess
import threading
from unittest.mock import Mock, patch, call

from lurebox import cli, orchestrator as orch
from lurebox.guest_tracer import GUEST_TRACER_SCRIPT
from lurebox.traffic import GuestTraffic, LIMIT, PORT_LIMIT
from lurebox.verdict import evaluate_run, format_terminal_report
from lurebox.vx import MachineCleanupError, ExecResult, HostTelemetry, VirtaxClient


HEALTH = dict(ready=True, failed=False, truncated=False, dropped=0)
TAP = HostTelemetry("guest", tap="virtax-x1234567")
IP = "10.70.20.10"


class MonitorTests(unittest.TestCase):
    def test_launcher_kernel_pid_is_required(self):
        script = {"__name__": "offline"}
        exec(GUEST_TRACER_SCRIPT, script)
        row = "  bash-95  [001] ..... 1.370880: tracing_mark_write: lb_abc\n"
        for lines in ([], [row, row], [row.replace("abc", "other")]):
            with self.assertRaises(RuntimeError):
                script["marker_pid"](lines, "lb_abc")
        script["open"] = Mock(return_value=io.StringIO(row))
        writes = script["write_sys"] = Mock(return_value=True)
        with patch("pathlib.Path.read_text", return_value="State:\tT (stopped)"), \
                patch("os.path.exists", return_value=False):
            script["setup_tracefs"](23, "lb_abc")
        writes.assert_any_call("/sys/kernel/tracing/set_event_pid", "95")
        self.assertNotIn(call("/sys/kernel/tracing/set_event_pid", "23"), writes.call_args_list)

    def test_raw_filter_order_counts_and_teardown(self):
        script = {"__name__": "offline"}
        exec(GUEST_TRACER_SCRIPT, script)
        raw = script["RAW"]
        writes = script["write_sys"] = Mock(return_value=True)
        script["open"] = Mock(side_effect=OSError)
        with patch("os.path.exists", return_value=False), patch("platform.machine", return_value="x86_64"):
            self.assertTrue(script["enable_entries"]()["raw"])
            writes.assert_has_calls([call(raw + "/filter", "id == 257 || id == 42"),
                                     call(raw + "/enable", "1")])
            script["teardown_tracefs"]()
            writes.assert_has_calls([call(raw + "/enable", "0"), call(raw + "/filter", "0")])
            writes.reset_mock()
            writes.return_value = False
            self.assertFalse(any(script["enable_entries"]().values()))
            self.assertNotIn(call(raw + "/enable", "1"), writes.call_args_list)
        for nr in (257, 42, 3):
            script["count_entry"](f"  cat-98  [001] ..... 1.370880: sys_enter: NR {nr} (ignored)")
        script["count_entry"]("  cat-98  [001] ..... 1.370880: sys_openat(ignored)")
        result = script["COVERAGE"]
        self.assertEqual((result["openat"], result["connect"]), (2, 1))
        self.assertNotIn("ignored", json.dumps(result))

    @patch("lurebox.traffic.subprocess.Popen")
    def test_guest_only(self, popen):
        for tap in ("any", "lo", "eth0", "virt/other", None):
            with GuestTraffic(HostTelemetry("guest", tap=tap), "guest", IP, 30) as stats:
                self.assertTrue(stats["failed"])
        with GuestTraffic(TAP, "other", IP, 30):
            pass
        popen.assert_not_called()
        proc = popen.return_value
        proc.stdout = io.BytesIO(b"tcpdump: listening on virtax-x1234567, link-type EN10MB\n"
                                 b"IP 10.70.20.10.1000 > 10.70.20.2.53: UDP, length 128\n"
                                 b"1 packet captured\n0 packets dropped by kernel\n")
        proc.poll.return_value = None
        proc.wait.return_value = 0
        with patch("pathlib.Path.read_text", return_value="0x1002"), patch("os.geteuid", create=True, return_value=1):
            with GuestTraffic(TAP, "guest", IP, 30) as stats:
                self.assertTrue(stats["ready"])
        cmd = popen.call_args.args[0]
        self.assertEqual(cmd[cmd.index("-i")+1], TAP.tap)
        self.assertIn("-p", cmd)
        self.assertIn("src host " + IP, cmd[-1])
        self.assertFalse(stats["failed"])
        self.assertEqual(stats["dns_large"], 1)

    def test_limits_and_subtraction(self):
        monitor = GuestTraffic(TAP, "guest", IP, 10)
        for i in range(LIMIT + 2):
            monitor.observe(f"IP {IP}.123 > 10.70.20.2.{1000+i}: tcp 0\n".encode())
        stats = monitor.stats
        self.assertEqual(len(stats["ports"]), PORT_LIMIT)
        self.assertEqual(stats["observed"], LIMIT)
        self.assertTrue(stats["truncated"])
        self.assertNotIn(IP, json.dumps(stats))
        branches = {k: {"traffic": stats} for k in ("control", "install", "runtime", "diff")}
        report = evaluate_run(branches)
        self.assertEqual(report["verdict"], "INCONCLUSIVE")
        self.assertFalse(report["findings"])

    def test_stop_timeout_still_removes_machine(self):
        client = object.__new__(VirtaxClient)
        for removal in (None, RuntimeError()):
            client.run_vx = Mock(side_effect=[subprocess.TimeoutExpired("stop", 30), removal])
            with self.assertRaises(MachineCleanupError) as error:
                client.stop_and_remove_machine("vm")
            self.assertIn("stop", error.exception.failures)
            self.assertEqual("remove" in error.exception.failures, removal is not None)
            client.run_vx.assert_called_with(["machine", "remove", "vm", "--disks", "all"], timeout=30)

    def test_pre_sprint_report(self):
        old = dict(exec_returncode=0, trace={"tracefs": {"sched_exec": True}, "execs": []},
                   sinkhole_events=[], error=None)
        branches = dict.fromkeys(("control", "install", "runtime", "diff"), old)
        self.assertEqual(evaluate_run(branches)["verdict"], "CLEAN")
        branches["runtime"] = dict(old, exec_returncode=1)
        self.assertEqual(evaluate_run(branches)["verdict"], "INCONCLUSIVE")

    def test_partial_watch_registration(self):
        script = {"__name__": "offline"}
        exec(GUEST_TRACER_SCRIPT, script)
        libc = Mock()
        libc.inotify_init1.return_value = 7
        libc.inotify_add_watch.side_effect = [1, -1]
        script["STOP_EVENT"].set()
        with patch("ctypes.CDLL", return_value=libc), patch("os.path.isdir", return_value=False), \
                patch("os.path.exists", side_effect=lambda p: p in ("/home/dev/.bashrc", "/home/dev/.profile")), \
                patch("select.select", return_value=([], [], [])), patch("os.close"):
            script["inotify_worker"]([])
        self.assertFalse(script["VFS_READY"].is_set())
        self.assertEqual(script["WATCH_FAILURES"], ["/home/dev/.profile"])

    def test_wait_failure_rolls_back_only_created_id(self):
        client = object.__new__(VirtaxClient)
        client.run_vx_json = Mock(return_value={"id": "pnt_new"})
        client.run_vx = Mock(side_effect=[TimeoutError, None])
        with self.assertRaises(TimeoutError):
            client.capture_point("machine", "name")
        client.run_vx.assert_called_with(["point", "remove", "pnt_new"])

    @patch("lurebox.cli.VirtaxClient")
    def test_inspect(self, client):
        client.return_value.find_point.return_value = dict(id="pnt_one", name="private", ready=True,
                                                          disks=[{"disk": "private"}], inside="private")
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["inspect", "pnt_one"]), 0)
        self.assertEqual(json.loads(out.getvalue()), dict(id="pnt_one", ready=True, disk_count=1))
        self.assertEqual(client.return_value.method_calls, [call.find_point("pnt_one")])


class BranchTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(orch, "verify_firewall_locked", return_value=Mock(locked=True)))
        self.enterContext(patch.object(orch, "ensure_sinkhole_point", return_value=self.point("sink")))
        monitor = self.enterContext(patch.object(orch, "GuestTraffic"))
        monitor.return_value.__enter__.side_effect = lambda: dict(
            HEALTH, enabled=True, ports={}, dns_large=0, observed=0)
        vx = self.vx = Mock(spec=VirtaxClient)
        vx.find_point.side_effect = self.point
        vx.create_network.side_effect = lambda name, cidr: name
        vx.copy_disk.side_effect = lambda src, name: (name, 1)
        vx.create_machine_from_point.side_effect = lambda **kw: (kw["name"], 1)
        vx.capture_point.side_effect = lambda machine, name: ("pnt_" + name, 1)
        self.log = ""
        self.clock = "1209600"
        vx.exec.side_effect = self.execute
        vx.read_host_telemetry.side_effect = lambda machine: HostTelemetry(machine, tap=TAP.tap)
        vx.fs_read.side_effect = self.read
        self.alerts = set()
        self.calls = dict(HEALTH, enabled=dict(openat=True, connect=True), openat=2, connect=0, workload_seen=True)

    @staticmethod
    def point(name):
        return dict(id=name, ready=True, disks=[{"disk": name + "-frozen"}])

    def execute(self, machine, cmd, **kwargs):
        if cmd[0] == "head":
            data = self.log if machine.endswith("runtime-sink") else ""
            return ExecResult(0, data[:int(cmd[2])], "", 1)
        return ExecResult(0, self.clock, "", 1)

    def read(self, machine, path):
        if machine.endswith("-sink"):
            raise AssertionError("unbounded sinkhole read")
        changed = [{"path": "/home/dev/.bashrc", "added_lines": ["# benign hook", "export TOKEN=private"]}]
        modified = changed if any(machine.endswith(k+"-vm") for k in self.alerts) else []
        return json.dumps(dict(syscalls=self.calls, fs_diff=dict(modified=modified))).encode()

    def run_lab(self, **options):
        return orch.detonate(target_path=__file__, vx=self.vx, **options)

    def test_observer_records_branch_order_and_child(self):
        events = []
        result = self.run_lab(time_jump=True, observer=lambda name, phase: events.append((name, phase)))
        for name in result["branches"]:
            states = [state for branch, state in events if branch == name]
            expected = ["network", "sinkhole", "fork", "setup", "workload", "collect", "collected", "done"]
            if name == "time-jump":
                expected.insert(4, "clock")
                expected.insert(0, "snapshot")
            self.assertEqual(states, expected)
        self.assertLess(events.index(("install", "collected")), events.index(("time-jump", "snapshot")))

    def test_observer_failures_cannot_skip_cleanup(self):
        result = self.run_lab(observer=Mock(side_effect=BrokenPipeError))
        self.assertEqual(result["verdict"], "CLEAN")
        self.assertEqual(self.vx.remove_network.call_count, 4)

    def test_observer_reports_missing_coverage(self):
        self.calls["enabled"]["openat"] = False
        observer = Mock()
        self.run_lab(observer=observer)
        observer.assert_any_call("runtime", "failed")
        self.assertNotIn(call("runtime", "done"), observer.call_args_list)

    def test_default_and_missing_coverage(self):
        result = self.run_lab()
        self.assertEqual(len(result["branches"]), 4)
        self.assertIn("install exit=0  CLEAN", format_terminal_report(result))
        self.assertEqual(result["verdict"], "CLEAN")
        self.vx.capture_point.assert_not_called()
        self.calls["enabled"]["connect"] = False
        self.assertEqual(self.run_lab()["verdict"], "INCONCLUSIVE")

    def test_metadata_and_redaction(self):
        self.log = json.dumps({"kind": "dns", "qname": "example.invalid"}) + "\n"
        report = self.run_lab()
        self.assertNotIn("example.invalid", json.dumps(report))
        self.assertIn("outbound_dns_sinkholed", [f["rule"] for f in report["findings"]])
        branches = self.run_lab()["branches"]
        runtime = branches["runtime"]
        runtime["sinkhole_events"] = []
        runtime["traffic"].update(ports={"tcp/4040": 2}, dns_large=1)
        result = evaluate_run(branches)
        self.assertEqual(result["risk_score"], 20)
        self.assertEqual(result["verdict"], "SUSPICIOUS")

    def test_sinkhole_caps_preserve_complete_lines(self):
        line = '{"kind":"dns","qname":"example.invalid"}\n'
        for data, count in ((line + "x" * orch.SINK_BYTES, 1), (line * (orch.SINK_EVENTS + 1), orch.SINK_EVENTS)):
            self.log = data
            result = self.run_lab()
            runtime = result["branches"]["runtime"]
            self.assertEqual(len(runtime["sinkhole_events"]), count)
            self.assertTrue(runtime["sinkhole_coverage"]["truncated"])
            self.assertIn("runtime: sinkhole log truncated", result["errors"])
        reads = [c.args[1] for c in self.vx.exec.call_args_list if c.args[1][0] == "head"]
        self.assertEqual(reads, [["head", "-c", str(orch.SINK_BYTES + 1), orch.SINKHOLE_LOG_PATH]] * 8)
        self.assertFalse(any(c.args[0].endswith("-sink") for c in self.vx.fs_read.call_args_list))

    def test_timeout_and_missing_trace_still_collect_sinkhole(self):
        self.log = '{"kind":"dns","qname":"example.invalid"}\n'

        def execute(machine, cmd, **kwargs):
            if machine.endswith("runtime-vm") and "WPID=" in cmd[-1]:
                raise subprocess.TimeoutExpired("vx", 20)
            return self.execute(machine, cmd, **kwargs)

        self.vx.exec.side_effect = execute
        self.vx.fs_read.side_effect = FileNotFoundError()
        result = self.run_lab(timeout_s=5)
        self.assertIn("runtime: guest execution timed out", result["errors"])
        self.assertIn("outbound_dns_sinkholed", [f["rule"] for f in result["findings"]])
        wrapper = next(c for c in self.vx.exec.call_args_list if "WPID=" in c.args[1][-1])
        self.assertIn("kill -STOP $$; exec timeout -s KILL 5s su", wrapper.args[1][-1])
        self.assertIn("--session-command", wrapper.args[1][-1])
        self.assertGreater(wrapper.kwargs["timeout"], 5)

    def test_sinkhole_failure_preserves_trace(self):
        def execute(machine, cmd, **kwargs):
            if cmd[0] == "head":
                raise subprocess.TimeoutExpired("head", 10)
            return self.execute(machine, cmd, **kwargs)

        self.vx.exec.side_effect = execute
        self.alerts = {"install"}
        result = self.run_lab()
        self.assertEqual(result["branch_verdicts"]["install"], "MALICIOUS")
        self.assertIn("install: sinkhole log incomplete", result["errors"])

    def test_parallel_ordered_cleanup_before_point_release(self):
        barrier = threading.Barrier(5, timeout=3)
        order = []

        def stop(machine):
            if machine.endswith("-vm"):
                barrier.wait()
            order.append(machine)

        self.vx.stop_and_remove_machine.side_effect = stop
        self.vx.remove_network.side_effect = order.append
        self.vx.remove_point.side_effect = order.append
        result = self.run_lab(time_jump=True)
        self.assertFalse(result["errors"])
        self.assertTrue(order[-1].startswith("pnt_"))
        for (network,), _ in self.vx.remove_network.call_args_list:
            self.assertLess(order.index(network+"-vm"), order.index(network+"-sink"))
            self.assertLess(order.index(network+"-sink"), order.index(network))

    def test_jump_and_retention(self):
        self.alerts = {"install", "time-jump"}
        with patch("time.clock_settime", create=True) as host_clock:
            result = self.run_lab(time_jump=True, freeze_on_alert=True)
            host_clock.assert_not_called()
        self.assertFalse(result["errors"])
        self.assertEqual(set(result["retained_points"]), self.alerts)
        self.assertEqual(self.vx.capture_point.call_count, 2)
        self.vx.remove_point.assert_not_called()
        pid = result["retained_points"]["install"]
        self.assertTrue(any(c.args[0] == pid + "-frozen" for c in self.vx.copy_disk.call_args_list))
        machines = [c.kwargs for c in self.vx.create_machine_from_point.call_args_list]
        self.assertEqual(len({m["net_id"] for m in machines}), 5)
        self.assertTrue(all(m["egress"] == "eth0=none" for m in machines))
        child = next(m["name"] for m in machines if m["point_id"] == pid)
        writes = {m.args[1]: m.args[2] for m in self.vx.fs_write.call_args_list if m.args[0] == child}
        self.assertNotIn("/tmp/.lurebox_payload.tar.gz", writes)
        script = writes["/run/.lurebox_cmd.sh"]
        self.assertIn(b"git status", script)
        self.assertIn(b"bash -i", script)
        self.assertNotIn(b"install", script)
        self.assertIn("# benign hook", format_terminal_report(result))
        self.assertNotIn("TOKEN=private", json.dumps(result))
        self.assertEqual(self.vx.stop_and_remove_machine.call_count, 10)

    def test_control_subtraction_before_retention(self):
        self.alerts = {"control", "runtime"}
        result = self.run_lab(freeze_on_alert=True)
        self.assertEqual(result["verdict"], "CLEAN")
        self.vx.capture_point.assert_not_called()

    def test_failed_install_does_not_seed_child(self):
        for phase in ("install", "runtime", "diff"):
            script = orch._build_branch_shell(phase, "python", "/target", False, "demo.py", None)
            self.assertNotIn("|| true", script)

        def execute(machine, cmd, **kwargs):
            failed = machine.endswith("install-vm") and "WPID=" in cmd[-1]
            return ExecResult(7 if failed else 0, "", "", 1)

        self.vx.exec.side_effect = execute
        observer = Mock()
        result = self.run_lab(time_jump=True, observer=observer)
        for name in ("install", "time-jump"):
            observer.assert_any_call(name, "failed")
            self.assertNotIn(call(name, "done"), observer.call_args_list)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("status 7", format_terminal_report(result))
        self.assertIn("install exit=7  INCONCLUSIVE", format_terminal_report(result))
        self.vx.capture_point.assert_not_called()
        with patch.object(cli, "detonate", return_value=result), redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["detonate", "demo", "--time-jump"]), 1)

    def test_clock_mismatch_and_cleanup_failure(self):
        self.clock = "0"
        self.vx.remove_network.side_effect = RuntimeError
        result = self.run_lab(time_jump=True)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertEqual(result["branches"]["time-jump"]["clock"]["actual_s"], 0)
        self.assertEqual(self.vx.remove_network.call_count, 5)
        self.vx.remove_point.assert_called_once()
        self.assertTrue(any("cleanup" in e for e in result["errors"]))

    def test_evaluation_failure_releases_temporary_point(self):
        with patch.object(orch, "evaluate_run", side_effect=ValueError), self.assertRaises(ValueError):
            self.run_lab(time_jump=True)
        self.vx.remove_point.assert_called_once()
        self.assertEqual(self.vx.remove_network.call_count, 5)
