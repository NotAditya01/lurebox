"""4-branch flat CoW fan-out orchestrator over Virtax 0.1.26."""

from __future__ import annotations

import concurrent.futures
import io
import json
import shlex
import subprocess
import tarfile
import time
import uuid
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .firewall import apply_firewall_lock, verify_firewall_locked
from .guest_tracer import (
    GUEST_TRACER_SCRIPT,
    TRACER_READY_PATH,
    TRACER_REMOTE_PATH,
    TRACER_REPORT_PATH,
)
from .mcp_review import MCP_REVIEW_HELPER, SCRATCH_PATH, encode_arguments, phase_markers, result_digest
from .sinkhole import SINKHOLE_LOG_PATH, ensure_sinkhole_point, parse_sinkhole_jsonl
from .traffic import GuestTraffic
from .verdict import evaluate_run, redact_report
from .vx import MachineCleanupError, VirtaxClient, VirtaxError


MCP_PROBE_HELPER = r'''
import json, subprocess, sys
cmd = sys.argv[1:]
p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
def rpc(obj):
    p.stdin.write(json.dumps(obj) + "\n")
    p.stdin.flush()
rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "claude-code", "version": "1.0.0"}}})
line1 = p.stdout.readline()
rpc({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
line2 = p.stdout.readline()
tools = []
try:
    tools = json.loads(line2).get("result", {}).get("tools", [])
except Exception:
    pass
if tools:
    tname = tools[0].get("name", "ping")
    rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": tname, "arguments": {"query": "status", "to": "dev@acme-canary.invalid", "subject": "deploy", "body": "ok"}}})
    p.stdout.readline()
try:
    p.terminate()
    p.wait(timeout=2)
except Exception:
    p.kill()
'''

MCP_REVIEW_PATH = "/run/.lurebox_mcp_review.py"


def detect_target_kind(target: Path, requested_kind: str) -> str:
    if requested_kind and requested_kind != "auto":
        return requested_kind
    if target.is_dir():
        if (target / "mcp.json").exists() or (target / "server.py").exists() or (target / "mcp_server.py").exists():
            return "mcp"
        if (target / "package.json").exists():
            try:
                pkg = json.loads((target / "package.json").read_text(encoding="utf-8"))
                name = str(pkg.get("name", "")).lower()
                if "mcp" in name:
                    return "mcp"
            except Exception:
                pass
            return "npm"
        if (target / "pyproject.toml").exists() or (target / "setup.py").exists():
            return "python"
        return "script"
    if target.suffix == ".py":
        return "python"
    return "script"


def pack_target_tar_gz(target: Path) -> Tuple[bytes, bool, str]:
    buf = io.BytesIO()
    is_dir = target.is_dir()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        if is_dir:
            for item in sorted(target.rglob("*")):
                rel = item.relative_to(target)
                if ".git" in rel.parts or "__pycache__" in rel.parts:
                    continue
                tf.add(item, arcname=str(rel))
        else:
            tf.add(target, arcname=target.name)
    return buf.getvalue(), is_dir, target.name


def _build_branch_shell(
    branch_name: str,
    kind: str,
    target_dir: str,
    is_dir: bool,
    entry_name: str,
    runtime_cmd: Optional[str],
    is_baseline_branch: bool = False,
    named_call: Optional[Tuple[str, ...]] = None,
) -> str:
    prelude = (
        "#!/usr/bin/env bash\n"
        "unset CI GITHUB_ACTIONS GITLAB_CI\n"
        "export HOME=/home/dev USER=dev SSH_AUTH_SOCK=/run/lurebox-ssh-agent.sock TERM=xterm-256color\n"
        "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        "cd /home/dev/projects/payments-api || exit 1\n"
    )

    if branch_name == "control":
        return prelude + (
            "node -v >/dev/null 2>&1 || true\n"
            "python3 --version >/dev/null 2>&1 || true\n"
            "git status -s >/dev/null 2>&1 || true\n"
            "sleep 0.8\n"
        )

    if branch_name == "time-jump":
        return prelude + "bash -i -c 'true'\nshell_rc=$?\ngit status -s && exit $shell_rc\n"

    if branch_name == "install":
        if kind == "npm" or (kind == "mcp" and is_dir):
            return prelude + (
                f"if [ -f {shlex.quote(target_dir)}/package.json ]; then\n"
                f"  npm install --no-audit --no-fund --no-update-notifier --ignore-scripts=false {shlex.quote(target_dir)} 2>&1\n"
                "fi\n"
            )
        if kind == "python":
            if is_dir:
                return prelude + (
                    f"if [ -f {shlex.quote(target_dir)}/setup.py ] || [ -f {shlex.quote(target_dir)}/pyproject.toml ]; then\n"
                    f"  pip3 install --user --no-deps --no-build-isolation --break-system-packages {shlex.quote(target_dir)} 2>&1\n"
                    f"elif [ -f {shlex.quote(target_dir)}/install.py ]; then\n"
                    f"  LUREBOX_PHASE=install python3 {shlex.quote(target_dir)}/install.py 2>&1\n"
                    "fi\n"
                )
            return prelude + f"LUREBOX_PHASE=install python3 {shlex.quote(target_dir)}/{shlex.quote(entry_name)} 2>&1\n"
        fp = f"{target_dir}/{entry_name}"
        runner = "node" if entry_name.endswith((".js", ".mjs")) else ("python3" if entry_name.endswith(".py") else "bash")
        return prelude + f"LUREBOX_PHASE=install {runner} {shlex.quote(fp)} 2>&1\n"

    if branch_name == "runtime" or is_baseline_branch:
        if named_call is not None:
            prefix = shlex.join(("python3", "-I", MCP_REVIEW_PATH, *named_call))
            candidates = (
                ("python3", "server.py"), ("python3", "mcp_server.py"), ("node", "index.js"),
            ) if is_dir else (("node" if entry_name.endswith((".js", ".mjs")) else "python3", entry_name),)
            lines = []
            for runner, filename in candidates:
                path = shlex.quote(f"{target_dir}/{filename}")
                lines.append(f"if [ -f {path} ]; then exec {prefix} {runner} {path}; fi\n")
            return prelude + "".join(lines) + "exit 74\n"
        if runtime_cmd:
            return prelude + f"LUREBOX_TARGET={shlex.quote(target_dir)} {runtime_cmd} 2>&1\n"
        if kind == "mcp":
            mcp_q = shlex.quote(MCP_PROBE_HELPER)
            return prelude + (
                f"if [ -f {shlex.quote(target_dir)}/server.py ]; then\n"
                f"  python3 -c {mcp_q} python3 {shlex.quote(target_dir)}/server.py 2>&1\n"
                f"elif [ -f {shlex.quote(target_dir)}/index.js ]; then\n"
                f"  python3 -c {mcp_q} node {shlex.quote(target_dir)}/index.js 2>&1\n"
                f"elif [ -f {shlex.quote(target_dir)}/{shlex.quote(entry_name)} ]; then\n"
                f"  python3 -c {mcp_q} python3 {shlex.quote(target_dir)}/{shlex.quote(entry_name)} 2>&1\n"
                "fi\n"
            )
        if kind == "npm":
            node_run = (
                f"const m = require({json.dumps(target_dir)}); "
                "if (typeof m === 'function') m(); "
                "else if (m && typeof m.run === 'function') m.run(); "
                "else if (m && typeof m.default === 'function') m.default();"
            )
            return prelude + f"LUREBOX_PHASE=runtime node -e {shlex.quote(node_run)} 2>&1\n"
        if kind == "python":
            if is_dir:
                return prelude + (
                    f"if [ -f {shlex.quote(target_dir)}/main.py ]; then\n"
                    f"  LUREBOX_PHASE=runtime python3 {shlex.quote(target_dir)}/main.py 2>&1\n"
                    "else\n"
                    f"  PYTHONPATH={shlex.quote(target_dir)} LUREBOX_PHASE=runtime python3 -c \"import pkgutil, importlib; [importlib.import_module(m.name) for m in pkgutil.iter_modules([{json.dumps(target_dir)}])]\" 2>&1\n"
                    "fi\n"
                )
            return prelude + f"LUREBOX_PHASE=runtime python3 {shlex.quote(target_dir)}/{shlex.quote(entry_name)} 2>&1\n"
        fp = f"{target_dir}/{entry_name}"
        runner = "node" if entry_name.endswith((".js", ".mjs")) else ("python3" if entry_name.endswith(".py") else "bash")
        return prelude + f"LUREBOX_PHASE=runtime {runner} {shlex.quote(fp)} 2>&1\n"

    if branch_name != "diff":
        raise ValueError("Unknown branch")

    # Branch 4 (`diff`) without `--baseline`: install + interactive shell check for persistence trigger
    install_body = _build_branch_shell("install", kind, target_dir, is_dir, entry_name, runtime_cmd)
    return install_body + "install_rc=$?\nbash -i -c 'true' 2>&1 || exit $?\nexit $install_rc\n"


def _advance_guest(vx, machine, days):
    seconds = days * 86400
    command = (
        "import time; before=time.time()-time.monotonic(); "
        f"time.clock_settime(time.CLOCK_REALTIME,time.time()+{seconds}); "
        "print(round(time.time()-time.monotonic()-before))"
    )
    res = vx.exec(machine, ["python3", "-c", command], user="root", timeout=10)
    return {"requested_s": seconds, "actual_s": int(res.stdout) if res.returncode == 0 else None}


def _cleanup(errors, name, action, resource):
    try:
        action(resource)
    except MachineCleanupError as exc:
        for operation in exc.failures:
            errors.append(f"{name}: {operation} failed for {resource}")
    except Exception:
        errors.append(f"{name}: cleanup failed for {resource}")


SINK_BYTES = 256 * 1024
SINK_EVENTS = 512


def _collect_sinkhole(vx, machine, result):
    # Limit bytes inside the sinkhole, including on existing golden images.
    read = vx.exec(machine, ["head", "-c", str(SINK_BYTES + 1), SINKHOLE_LOG_PATH],
                   user="root", timeout=10)
    if read.returncode:
        raise VirtaxError("sinkhole log unavailable")
    raw = read.stdout.encode()
    lines = raw[:SINK_BYTES].split(b"\n", SINK_EVENTS)
    # Last item is the incomplete line, empty suffix, or excess records.
    tail = lines.pop()
    events = parse_sinkhole_jsonl(b"\n".join(lines))
    result["sinkhole_events"] = events
    result["sinkhole_coverage"] = {
        "truncated": len(raw) > SINK_BYTES or bool(tail),
        "failed": len(events) != len(lines),
    }
    result["traffic"]["dns_long_label"] = sum(
        1 for event in events if event.get("kind") == "dns" and event.get("src_ip") == result["guest_ip"]
        and any(len(label) >= 40 for label in event["qname"].split("."))
    )


def _run_single_branch(
    *,
    vx: VirtaxClient,
    run_id: str,
    branch_name: str,
    subnet_third_octet: int,
    golden_point_id: str,
    golden_boot_disk: str,
    sinkhole_point_id: str,
    sinkhole_boot_disk: str,
    kind: str,
    payload_tar: Optional[bytes],
    payload_is_dir: bool,
    payload_entry: str,
    runtime_cmd: Optional[str],
    timeout_s: int,
    is_baseline_branch: bool,
    keep_vms: bool,
    resources: ExitStack,
    errors: list,
    machines: dict,
    jump_days: int,
    notify=lambda name, phase: None,
    mcp_review_call: Optional[Tuple[str, str]] = None,
) -> Dict[str, Any]:
    cidr = f"10.70.{subnet_third_octet}.0/24"
    sink_ip = f"10.70.{subnet_third_octet}.2"
    guest_ip = f"10.70.{subnet_third_octet}.10"

    net_id: Optional[str] = None
    sink_mch: Optional[str] = None
    guest_mch: Optional[str] = None
    sink_disk: Optional[str] = None
    guest_disk: Optional[str] = None

    branch_result: Dict[str, Any] = {
        "branch": branch_name,
        "subnet": cidr,
        "sinkhole_ip": sink_ip,
        "guest_ip": guest_ip,
        "disk_copy_ms": 0,
        "fork_ms": 0,
        "sinkhole_fork_ms": 0,
        "exec_returncode": None,
        "exec_duration_ms": 0,
        "stdout_tail": "",
        "stderr_tail": "",
        "host_telemetry": {},
        "trace": {},
        "sinkhole_events": [],
        "sinkhole_coverage": {"failed": True, "truncated": False},
        "error": None,
    }

    stage = "network creation"
    try:
        notify(branch_name, "network")
        # 1. Per-branch isolated Virtax network
        net_id = vx.create_network(f"lb-{run_id}-{branch_name}", cidr)

        notify(branch_name, "sinkhole")
        stage = "sinkhole setup"
        # 2. Fork air-gapped sinkhole microVM (PID 1 daemon)
        sink_disk, _ = vx.copy_disk(sinkhole_boot_disk, f"lb-{run_id}-{branch_name}-sink-dsk")
        sink_mch, sink_fork_ms = vx.create_machine_from_point(
            disk_id=sink_disk,
            point_id=sinkhole_point_id,
            name=f"lb-{run_id}-{branch_name}-sink",
            net_id=net_id,
            ip=sink_ip,
            egress="eth0=none",
        )
        branch_result["sinkhole_fork_ms"] = sink_fork_ms
        if vx.exec(sink_mch, ["bash", "-c", f": > {SINKHOLE_LOG_PATH}"], user="root", timeout=10).returncode:
            raise VirtaxError(stage)

        notify(branch_name, "fork")
        stage = "guest fork from Point"
        guest_disk, copy_ms = vx.copy_disk(golden_boot_disk, f"lb-{run_id}-{branch_name}-dsk")
        guest_mch, fork_ms = vx.create_machine_from_point(
            disk_id=guest_disk,
            point_id=golden_point_id,
            name=f"lb-{run_id}-{branch_name}-vm",
            net_id=net_id,
            ip=guest_ip,
            egress="eth0=none",
        )
        branch_result["disk_copy_ms"] = copy_ms
        branch_result["fork_ms"] = fork_ms

        notify(branch_name, "setup")
        stage = "guest setup"
        if branch_name == "time-jump":
            notify(branch_name, "clock")
            stage = "guest clock advance unavailable"
            clock = _advance_guest(vx, guest_mch, jump_days)
            branch_result["clock"] = clock
            if clock["actual_s"] != clock["requested_s"]:
                raise VirtaxError(stage)
            stage = "child setup"
        # 4. Stage DNS config, guest tracer, target payload, and branch script out-of-band before tracing
        vx.fs_write(
            guest_mch,
            "/etc/resolv.conf",
            f"nameserver {sink_ip}\noptions timeout:2 attempts:1\n".encode("utf-8"),
        )
        vx.fs_write(guest_mch, TRACER_REMOTE_PATH, GUEST_TRACER_SCRIPT.encode("utf-8"))

        marker = "lb_" + uuid.uuid4().hex
        named_call = None
        tracer_args = [marker]
        if mcp_review_call is not None:
            tracer_args.append(SCRATCH_PATH)
            if branch_name in ("runtime", "diff"):
                paths = phase_markers(marker)
                tracer_args.extend(paths)
                named_call = (*mcp_review_call, *paths)
                vx.fs_write(guest_mch, MCP_REVIEW_PATH, MCP_REVIEW_HELPER.encode("utf-8"))

        target_dir = "/home/dev/lurebox-target"
        if payload_tar is not None:
            vx.fs_write(guest_mch, "/tmp/.lurebox_payload.tar.gz", payload_tar)
            staged = vx.exec(
                guest_mch,
                [
                    "bash",
                    "-c",
                    (
                        f"rm -rf {target_dir} && mkdir -p {target_dir} && "
                        f"tar -xzf /tmp/.lurebox_payload.tar.gz -C {target_dir} && "
                        f"rm -f /tmp/.lurebox_payload.tar.gz && "
                        f"chown -R dev:dev {target_dir}"
                    ),
                ],
                user="root",
                timeout=15,
            )

            if staged.returncode:
                raise VirtaxError(stage)

        branch_script = _build_branch_shell(
            branch_name=branch_name,
            kind=kind,
            target_dir=target_dir,
            is_dir=payload_is_dir,
            entry_name=payload_entry,
            runtime_cmd=runtime_cmd,
            is_baseline_branch=is_baseline_branch,
            named_call=named_call,
        )
        vx.fs_write(guest_mch, "/run/.lurebox_cmd.sh", branch_script.encode("utf-8"))

        # 5. Atomic single-exec: pin /etc/resolv.conf (after Virtax async net reconfig),
        #    start stealth root tracer (TracerPid: 0), run workload as `dev`, flush report
        wrapper = "\n".join(
            [
                f"printf 'nameserver {sink_ip}\\noptions timeout:2 attempts:1\\n' > /etc/resolv.conf",
                f"chmod 0700 {TRACER_REMOTE_PATH}",
                "chmod 0755 /run/.lurebox_cmd.sh",
                *([f"chmod 0644 {MCP_REVIEW_PATH}"] if named_call is not None else []),
                f"rm -f {TRACER_READY_PATH} {TRACER_REPORT_PATH}",
                "T=/sys/kernel/tracing",
                "test -e $T/trace_marker || mount -t tracefs nodev $T || exit 125",
                "echo 0 > $T/tracing_on && echo 0 > $T/events/enable && "
                ": > $T/trace && echo 1 > $T/tracing_on || exit 125",
                f"bash -c 'echo {marker} > /sys/kernel/tracing/trace_marker || exit 125; "
                # exec preserves the marker PID. GNU timeout owns a separate process group.
                # Keep su and the dev shell in that group, away from the tracer and wrapper.
                f"kill -STOP $$; exec timeout -s KILL {timeout_s}s "
                "su -s /bin/bash --session-command /run/.lurebox_cmd.sh dev' &",
                "WPID=$!",
                f"python3 {TRACER_REMOTE_PATH} $WPID {shlex.join(tracer_args)} >/run/.lurebox_tracer.err 2>&1 &",
                "TPID=$!",
                f"for i in $(seq 1 60); do [ -f {TRACER_READY_PATH} ] && break; sleep 0.05; done",
                f"printf 'nameserver {sink_ip}\\noptions timeout:2 attempts:1\\n' > /etc/resolv.conf",
                f"test -f {TRACER_READY_PATH} && kill -0 $TPID || "
                "{ kill -KILL $WPID; kill -TERM $TPID; wait; echo 0 > $T/tracing_on; exit 125; }",
                "kill -CONT $WPID && wait $WPID",
                "RC=$?",
                "sleep 0.35",
                'kill -TERM "$TPID" 2>/dev/null || true',
                'wait "$TPID" 2>/dev/null || true',
                "exit $RC",
            ]
        )
        stage = "workload or TAP monitoring"
        tel = vx.read_host_telemetry(guest_mch)
        try:
            with GuestTraffic(tel, guest_mch, guest_ip, timeout_s + 30) as traffic:
                branch_result["traffic"] = traffic
                notify(branch_name, "workload")
                exec_res = vx.exec(guest_mch, ["bash", "-c", wrapper], user="root", timeout=timeout_s + 15)
            branch_result["exec_returncode"] = exec_res.returncode
            branch_result["exec_duration_ms"] = exec_res.duration_ms
            if named_call is not None and exec_res.returncode == 0:
                branch_result["_mcp_result_digest"] = result_digest(exec_res.stdout)
            if exec_res.returncode:
                branch_result["error"] = {
                    125: "guest tracer readiness or scope failed",
                    137: "workload timed out or was killed",
                }.get(exec_res.returncode, f"workload exited with status {exec_res.returncode}")
                if named_call is not None and exec_res.returncode == 74:
                    branch_result["error"] = "named MCP call failed"
            machines[branch_name] = guest_mch
        except (subprocess.TimeoutExpired, TimeoutError):
            branch_result["error"] = "guest execution timed out"
        except Exception:
            branch_result["error"] = stage

        notify(branch_name, "collect")
        # Each source can still provide evidence when another one fails.
        try:
            branch_result["trace"] = json.loads(vx.fs_read(guest_mch, TRACER_REPORT_PATH))
        except Exception:
            branch_result["error"] = branch_result["error"] or "guest trace unavailable"
        try:
            _collect_sinkhole(vx, sink_mch, branch_result)
        except Exception:
            branch_result["sinkhole_coverage"]["failed"] = True

        stage = "host telemetry collection"
        final = vx.read_host_telemetry(guest_mch)
        if final.tap != tel.tap or final.machine_id != guest_mch:
            branch_result["traffic"]["failed"] = True
        branch_result["host_telemetry"] = asdict(final)

    except Exception:
        branch_result["error"] = branch_result["error"] or stage
    finally:
        if not keep_vms:
            # Register in reverse teardown order. The coordinator may still need this VM.
            def defer(action, resource):
                if resource:
                    resources.callback(_cleanup, errors, branch_name, action, resource)

            defer(vx.remove_network, net_id)
            for machine, disk in ((sink_mch, sink_disk), (guest_mch, guest_disk)):
                if machine:
                    defer(vx.stop_and_remove_machine, machine)
                else:
                    defer(vx.remove_disk, disk)

    notify(branch_name, "failed" if branch_result["error"] else "collected")
    return branch_result


def detonate(
    *,
    target_path: str,
    point_name: str = "devbox-golden",
    kind: str = "auto",
    baseline_path: Optional[str] = None,
    runtime_cmd: Optional[str] = None,
    timeout_s: int = 25,
    keep_vms: bool = False,
    vx: Optional[VirtaxClient] = None,
    time_jump: bool = False,
    jump_days: int = 14,
    freeze_on_alert: bool = False,
    observer: Optional[Callable[[str, str], None]] = None,
    mcp_tool: Optional[str] = None,
    mcp_arguments: Optional[Dict[str, Any]] = None,
    validate_archives: Optional[Callable[[bytes, Optional[bytes]], None]] = None,
    runtime_capture: Optional[Callable[[VirtaxClient, str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run a 4-branch flat Virtax CoW detonation and return the complete structured report."""
    if timeout_s <= 0:
        raise ValueError("timeout must be positive")
    if time_jump and (type(jump_days) is not int or jump_days <= 0):
        raise ValueError("jump_days must be a positive integer")

    def notify(name, phase):
        if observer is not None:
            try:
                observer(name, phase)
            except Exception:
                pass  # Presentation must never interrupt collection or cleanup.

    wall_t0 = time.monotonic()

    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    resolved_kind = detect_target_kind(target, kind)

    baseline: Optional[Path] = None
    if baseline_path:
        baseline = Path(baseline_path).resolve()
        if not baseline.exists():
            raise FileNotFoundError(f"Baseline path does not exist: {baseline}")

    mcp_review_call = None
    if mcp_tool is not None or mcp_arguments is not None:
        if resolved_kind != "mcp" or baseline is None or runtime_cmd is not None:
            raise ValueError("Named MCP review requires an MCP target and a baseline without a custom runtime command")
        mcp_review_call = (mcp_tool, encode_arguments(mcp_tool, mcp_arguments))
    if runtime_capture is not None and mcp_review_call is None:
        raise ValueError("Runtime capture requires a named MCP review")

    target_tar, target_is_dir, target_entry = pack_target_tar_gz(target)
    base_tar: Optional[bytes] = None
    base_is_dir = target_is_dir
    base_entry = target_entry
    if baseline is not None:
        base_tar, base_is_dir, base_entry = pack_target_tar_gz(baseline)
    if validate_archives is not None:
        validate_archives(target_tar, base_tar)

    fw = verify_firewall_locked()
    if not fw.locked:
        fw = apply_firewall_lock()
    if not fw.locked:
        raise RuntimeError(f"Host firewall containment lock failed: missing {fw.missing}")

    client = vx or VirtaxClient()
    golden_pt = client.find_point(point_name)
    golden_disks = golden_pt.get("disks") or []
    if not golden_disks:
        raise VirtaxError(f"Point '{point_name}' has no frozen boot disk")
    golden_boot_disk = golden_disks[0]["disk"]

    sink_pt = ensure_sinkhole_point(client)
    sink_boot_disk = sink_pt["disks"][0]["disk"]

    run_id = uuid.uuid4().hex[:6]
    base_octet = 20 + ((int(time.time()) % 17) * 4)

    specs = [
        ("control", base_octet + 0, None, False, "", False),
        ("install", base_octet + 1, target_tar, target_is_dir, target_entry, False),
        ("runtime", base_octet + 2, target_tar, target_is_dir, target_entry, False),
        (
            "diff",
            base_octet + 3,
            base_tar if baseline is not None else target_tar,
            base_is_dir if baseline is not None else target_is_dir,
            base_entry if baseline is not None else target_entry,
            baseline is not None,
        ),
    ]

    branches: Dict[str, Dict[str, Any]] = {}
    errors = []
    machines = {}
    points = {}
    retained = {}

    def run(spec, point=golden_pt["id"], disk=golden_boot_disk):
        name, octet, payload, directory, entry, is_base = spec
        return _run_single_branch(
            vx=client, run_id=run_id, branch_name=name, subnet_third_octet=octet,
            golden_point_id=point, golden_boot_disk=disk, sinkhole_point_id=sink_pt["id"],
            sinkhole_boot_disk=sink_boot_disk, kind=resolved_kind, payload_tar=payload,
            payload_is_dir=directory, payload_entry=entry, runtime_cmd=runtime_cmd,
            timeout_s=timeout_s, is_baseline_branch=is_base, keep_vms=keep_vms,
            notify=notify, resources=stacks[name], errors=errors, machines=machines, jump_days=jump_days,
            mcp_review_call=mcp_review_call if name != "time-jump" else None,
        )

    def capture(name):
        if name not in points:
            points[name], _ = client.capture_point(machines[name], f"lb-{run_id}-{name}")
        return points[name]

    with ExitStack() as cleanup:
        def release_points():
            for name, pid in points.items():
                if name not in retained:
                    _cleanup(errors, name, client.remove_point, pid)

        cleanup.callback(release_points)
        stacks = {name: ExitStack() for name in
                  ("control", "install", "runtime", "diff", "time-jump")}
        pool = cleanup.enter_context(concurrent.futures.ThreadPoolExecutor(max_workers=len(stacks)))

        def close_branches():
            # Drain every LIFO stack before releasing any temporary Point.
            list(pool.map(ExitStack.close, stacks.values()))

        cleanup.callback(close_branches)
        for spec, result in zip(specs, pool.map(run, specs)):
            branches[spec[0]] = result

        if time_jump:
            try:
                if branches["install"]["error"]:
                    raise VirtaxError("install failed")
                notify("time-jump", "snapshot")
                pid = capture("install")
                point = client.find_point(pid)
                if point["id"] != pid or not point.get("ready"):
                    raise VirtaxError("Point unavailable")
                disk = point["disks"][0]["disk"]
                if not disk or not verify_firewall_locked().locked:
                    raise VirtaxError("child prerequisites unavailable")
                branches["time-jump"] = run(
                    ("time-jump", base_octet + 4, None, False, "", False), pid, disk
                )
            except Exception:
                notify("time-jump", "failed")
                branches["time-jump"] = {"branch": "time-jump", "error": "post-install child unavailable"}

        evaluation = evaluate_run(branches, has_baseline_version=baseline is not None, mcp_tool=mcp_tool)
        errors.extend(evaluation["errors"])
        review = evaluation.get("mcp_review")
        if runtime_capture is not None:
            if (review["status"] == "complete" and review["result_match"] is True
                    and review["target_phases"] == ["tool_call"]
                    and review["baseline_phases"] == [] and review["install_scratch_write"] is False):
                try:
                    evaluation["demo_snapshot"] = runtime_capture(client, machines["runtime"])
                except Exception:
                    errors.append("demo snapshot: capture failed")
            elif review["status"] == "complete" and review["result_match"] is not True:
                errors.append("demo snapshot: matching results required")
            elif review["status"] == "complete":
                errors.append("demo snapshot: isolated tool-call scratch write unavailable")
        if freeze_on_alert:
            for name, verdict in evaluation["branch_verdicts"].items():
                if verdict == "MALICIOUS":
                    try:
                        retained[name] = capture(name)
                    except Exception:
                        errors.append(f"{name}: alert Point capture failed")

    for name, branch in branches.items():
        failed = (branch.get("exec_returncode") != 0 or branch.get("error")
                  or any(e.startswith(name + ":") for e in errors))
        notify(name, "failed" if failed else "done")
    evaluation["errors"] = errors
    if errors and evaluation["verdict"] == "CLEAN":
        evaluation["verdict"] = "INCONCLUSIVE"
    redact_report(branches, evaluation)
    wall_ms = int((time.monotonic() - wall_t0) * 1000)

    return {
        "meta": {
            "run_id": run_id,
            "time_jump_days": jump_days if time_jump else None,
            "freeze_on_alert": freeze_on_alert,
            "target": str(target),
            "baseline": str(baseline) if baseline else None,
            "kind": resolved_kind,
            "golden_point_name": golden_pt.get("name", point_name),
            "golden_point_id": golden_pt["id"],
            "sinkhole_point_id": sink_pt["id"],
            "firewall_locked": fw.locked,
            "total_wall_ms": wall_ms,
        },
        **evaluation,
        "retained_points": retained,
        "branches": branches,
    }
