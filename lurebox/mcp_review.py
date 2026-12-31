"""Named MCP calls and scratch-phase evidence for benign upgrade reviews."""

import json
import re


SCRATCH_PATH = "/tmp/lurebox-mcp-upgrade-marker.txt"
PHASES = ("startup", "tool_call", "shutdown")
_TOKEN = re.compile(r"[a-zA-Z0-9_.-]{1,128}", re.ASCII)
_DIGEST = re.compile(r"[a-f0-9]{64}", re.ASCII)


def encode_arguments(tool, arguments):
    if not isinstance(tool, str) or not _TOKEN.fullmatch(tool):
        raise ValueError("Provide a valid MCP tool name")
    if not isinstance(arguments, dict):
        raise ValueError("MCP tool arguments must be a JSON object")
    return json.dumps(arguments, sort_keys=True, separators=(",", ":"), allow_nan=False)


def phase_markers(marker):
    return tuple(f"/tmp/.lurebox-mcp-{marker}-{phase}" for phase in PHASES)


MCP_REVIEW_HELPER = r'''
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def request(process, method, params, request_id=None):
    message = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        message["id"] = request_id
    process.stdin.write(canonical(message) + "\n")
    process.stdin.flush()
    if request_id is None:
        return
    limit = 128 * 1024
    for _ in range(64):
        line = process.stdout.readline(limit + 1)
        if not line or len(line) > limit:
            break
        response = json.loads(line)
        if not isinstance(response, dict) or response.get("jsonrpc") != "2.0":
            break
        if "id" not in response and isinstance(response.get("method"), str):
            continue
        response_id = response.get("id")
        if (type(response_id) is int and response_id == request_id
                and "error" not in response and isinstance(response.get("result"), dict)):
            return response["result"]
        break
    raise ValueError("Invalid MCP response")


def review(tool, arguments, markers, command):
    p = None
    created = []

    def mark(phase):
        marker = markers[phase]
        marker.touch(exist_ok=False)
        created.append(marker)

    try:
        mark(0)
        p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
        protocol = "2024-11-05"
        init = request(p, "initialize", {
            "protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "lurebox-upgrade-review", "version": "1"},
        }, 1)
        if init.get("protocolVersion") != protocol:
            raise ValueError("Unexpected MCP version")
        request(p, "notifications/initialized", {})
        listing = request(p, "tools/list", {}, 2)
        tools = listing.get("tools")
        if (listing.get("nextCursor") or not isinstance(tools, list)
                or sum(isinstance(item, dict) and item.get("name") == tool for item in tools) != 1):
            raise ValueError("Named tool unavailable")
        mark(1)
        result = request(p, "tools/call", {"name": tool, "arguments": arguments}, 3)
        mark(2)
        if result.get("isError", False) is not False or not isinstance(result.get("content"), list):
            raise ValueError("MCP tool call failed")
        result.pop("isError", None)
        return hashlib.sha256(canonical(result).encode("utf-8")).hexdigest()
    finally:
        if p is not None:
            try:
                p.terminate()
                p.wait(timeout=2)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for marker in created:
            marker.unlink(missing_ok=True)


try:
    name, args, *rest = sys.argv[1:]
    marker_paths = list(map(Path, rest[:3]))
    print(review(name, json.loads(args), marker_paths, rest[3:]))
except Exception:
    sys.exit(74)
'''


def result_digest(stdout):
    value = stdout.strip()
    return value if _DIGEST.fullmatch(value) else None


def observation_rows(review):
    """Fixed labels and measured counts only, including for saved reports."""
    observations = review.get("branch_observations")
    for key, label in (("created", "File creations"), ("modified", "File modifications"),
                       ("deleted", "File deletions"), ("executables", "Executable names"),
                       ("network", "Sinkhole signatures")):
        counts = observations.get(key) if isinstance(observations, dict) else None
        values = []
        for side in ("target_only", "baseline_only"):
            n = counts.get(side) if isinstance(counts, dict) else None
            values.append(str(n) if type(n) is int and n >= 0 else "Unknown")
        yield label, *values


def compare_review(branches, tool, incomplete, monitoring_gaps=None):
    names = ("control", "install", "runtime", "diff")
    if monitoring_gaps is None:
        monitoring_gaps = incomplete

    def branch_data(name):
        branch = branches.get(name)
        return branch if isinstance(branch, dict) else {}

    def observed(name, expected_phases, valid_writes):
        trace = branch_data(name).get("trace")
        item = trace.get("mcp_scratch") if isinstance(trace, dict) else None
        if not isinstance(item, dict) or name in monitoring_gaps:
            return None
        writes = item.get("writes")
        if (item.get("ready") is True and item.get("phases") == expected_phases
                and all(type(index) is int for index in item["phases"])
                and isinstance(writes, list) and all(type(phase) is int and phase in valid_writes for phase in writes)):
            return set(writes)

    control = observed("control", [], {-1})
    install = observed("install", [], {-1})
    phase_indices = list(range(len(PHASES)))
    target = observed("runtime", phase_indices, set(phase_indices))
    baseline = observed("diff", phase_indices, set(phase_indices))

    def call_evidence(name):
        branch = branch_data(name)
        digest = branch.get("_mcp_result_digest")
        rc = branch.get("exec_returncode")
        if type(rc) is not int:
            return None, None
        if rc != 0:
            return False, None
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            return None, None
        return True, digest

    target_ok, target_digest = call_evidence("runtime")
    baseline_ok, baseline_digest = call_evidence("diff")
    calls_succeeded = False if False in (target_ok, baseline_ok) else target_ok and baseline_ok
    result_match = target_digest == baseline_digest if calls_succeeded else None

    def labels(writes):
        return None if writes is None else [PHASES[index] for index in sorted(writes)]

    telemetry_complete = all(writes is not None for writes in (control, install, target, baseline))
    complete = (not incomplete.intersection(names) and calls_succeeded
                and telemetry_complete and control == set())
    added = labels(target - baseline) if complete else None
    return {
        "tool": tool,
        "status": "complete" if complete else "inconclusive",
        "calls_succeeded": calls_succeeded,
        "telemetry_complete": telemetry_complete,
        "result_match": result_match,
        "scratch_path": SCRATCH_PATH,
        "control_scratch_write": bool(control) if control is not None else None,
        "install_scratch_write": bool(install) if install is not None else None,
        "target_phases": labels(target),
        "baseline_phases": labels(baseline),
        "added_phases": added,
        "scratch_write_added": bool(added) if added is not None else None,
    }
