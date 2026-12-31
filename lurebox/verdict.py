"""Baseline noise subtraction, version diffing, and deterministic verdict engine."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Dict, List, Optional, Set, Tuple

from .mcp_review import compare_review, observation_rows

CANARY_PREFIXES = (
    "/home/dev/.aws/credentials",
    "/home/dev/.ssh/id_ed25519",
    "/home/dev/.env",
    "/home/dev/.claude/mcp.json",
)

SSH_AGENT_SOCK = "/run/lurebox-ssh-agent.sock"

PERSISTENCE_PATHS = {
    "/home/dev/.bashrc",
    "/home/dev/.profile",
    "/home/dev/.bash_logout",
    "/home/dev/.zshrc",
    "/home/dev/.ssh/authorized_keys",
    "/etc/crontab",
}

PERSISTENCE_DIRS = (
    "/etc/cron.d/",
    "/var/spool/cron/crontabs/",
    "/etc/systemd/system/",
    "/home/dev/.local/bin/",
)

SUSPICIOUS_BINARIES = {
    "/usr/bin/curl",
    "/usr/bin/wget",
    "/usr/bin/nc",
    "/usr/bin/ncat",
    "/usr/bin/ssh-add",
    "/usr/bin/ssh",
    "/usr/bin/base64",
    "/usr/bin/crontab",
}

BENIGN_REGISTRY_SUFFIXES = (
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
)

SEVERITY_SCORES = {
    "CRITICAL": 50,
    "HIGH": 25,
    "MEDIUM": 10,
    "INFO": 0,
}


def _is_canary_path(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in CANARY_PREFIXES)


def _is_persistence_path(path: str) -> bool:
    return path in PERSISTENCE_PATHS or any(path.startswith(d) for d in PERSISTENCE_DIRS)


def _net_signature(ev: Dict[str, Any]) -> Tuple[str, str]:
    kind = ev.get("kind", "")
    if kind == "dns":
        return ("dns", ev.get("qname", "").lower())
    if kind == "http":
        return ("http", f"{ev.get('method', '')} {ev.get('host', '').lower()}{ev.get('path', '')}")
    if kind == "tls_sni":
        return ("tls_sni", ev.get("sni", "").lower())
    return (kind, "")


def _vfs_signature(ev: Dict[str, Any]) -> Tuple[str, Tuple[str, ...]]:
    return (ev.get("path", ""), tuple(sorted(ev.get("flags", []))))


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _records(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _valid_records(value, valid):
    return isinstance(value, list) and all(isinstance(item, dict) and valid(item) for item in value)


def _valid_network(ev, *, require_fields=True):
    fields = {"dns": ("qname",), "tls_sni": ("sni",), "http": ("method", "host", "path"),
              "dns_error": ()}
    kind = ev.get("kind", "")
    if not isinstance(kind, str) or (require_fields and kind not in fields):
        return False
    default = None if require_fields else ""
    return all(isinstance(ev.get(key, default), str) for key in fields.get(kind, ()))


def _valid_vfs(ev):
    flags = ev.get("flags")
    return (isinstance(ev.get("path"), str) and bool(ev["path"])
            and isinstance(flags, list) and all(isinstance(flag, str) for flag in flags))


def subtract_control_noise(
    control_branch: Dict[str, Any],
    branch: Dict[str, Any],
) -> Tuple[Dict[str, Any], int]:
    """Subtract events already present in Branch 1 (`control`) from an analysis branch."""
    ctrl_trace = _mapping(control_branch.get("trace"))
    ctrl_net = _records(control_branch.get("sinkhole_events"))

    base_execs: Set[str] = {e.get("filename", "") for e in _records(ctrl_trace.get("execs"))
                           if isinstance(e.get("filename"), str)}
    base_vfs: Set[Tuple[str, Tuple[str, ...]]] = {
        _vfs_signature(v) for v in _records(ctrl_trace.get("vfs_events")) if _valid_vfs(v)
    }
    base_net: Set[Tuple[str, str]] = {_net_signature(n) for n in ctrl_net
                                     if _valid_network(n, require_fields=False)}
    base_fs_created: Set[str] = {
        f["path"] for f in _records(_mapping(ctrl_trace.get("fs_diff")).get("created"))
        if isinstance(f.get("path"), str)
    }
    base_fs_modified: Set[str] = {
        f["path"] for f in _records(_mapping(ctrl_trace.get("fs_diff")).get("modified"))
        if isinstance(f.get("path"), str)
    }

    trace = _mapping(branch.get("trace"))
    net_events = _records(branch.get("sinkhole_events"))
    subtracted = 0

    filtered_execs = []
    for e in _records(trace.get("execs")):
        if not isinstance(e.get("filename"), str):
            continue
        if e.get("filename", "") in base_execs:
            subtracted += 1
        else:
            filtered_execs.append(e)

    filtered_vfs = []
    for v in _records(trace.get("vfs_events")):
        if not _valid_vfs(v):
            continue
        if _vfs_signature(v) in base_vfs:
            subtracted += 1
        else:
            filtered_vfs.append(v)

    filtered_net = []
    for n in net_events:
        if not _valid_network(n, require_fields=False):
            continue
        if _net_signature(n) in base_net:
            subtracted += 1
        else:
            filtered_net.append(n)

    fs_diff = _mapping(trace.get("fs_diff"))
    filtered_created = []
    for f in _records(fs_diff.get("created")):
        if not isinstance(f.get("path"), str):
            continue
        if f.get("path", "") in base_fs_created:
            subtracted += 1
        else:
            filtered_created.append(f)

    filtered_modified = []
    for f in _records(fs_diff.get("modified")):
        if not isinstance(f.get("path"), str):
            continue
        if f.get("path", "") in base_fs_modified:
            subtracted += 1
        else:
            filtered_modified.append(f)

    traffic = _mapping(branch.get("traffic"))
    base = _mapping(control_branch.get("traffic"))
    ports = Counter(traffic.get("ports", {})) - Counter(base.get("ports", {}))
    dns = {key: max(0, traffic.get(key, 0) - base.get(key, 0))
           for key in ("dns_large", "dns_long_label")}
    subtracted += sum(traffic.get("ports", {}).values()) - sum(ports.values())
    subtracted += sum(traffic.get(key, 0) - count for key, count in dns.items())
    cleaned = {
        "ports": dict(ports),
        "dns": dns,
        "execs": filtered_execs,
        "vfs_events": filtered_vfs,
        "sinkhole_events": filtered_net,
        "tcp_connects": trace.get("tcp_connects") or [],
        "fs_diff": {
            "created": filtered_created,
            "modified": filtered_modified,
            "deleted": fs_diff.get("deleted") or [],
        },
        "canary_tokens": trace.get("canary_tokens") or [],
    }
    return cleaned, subtracted


def detect_canary_leaks(
    canary_tokens: List[Dict[str, str]],
    sinkhole_events: List[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """Check whether any canary token (raw or base64-encoded) appeared in sinkhole traffic."""
    leaks: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str, str]] = set()
    for ev in sinkhole_events:
        kind = ev.get("kind", "")
        haystack_parts = []
        dest = ""
        if kind == "http":
            dest = f"{ev.get('method', '')} http://{ev.get('host', '')}{ev.get('path', '')}"
            haystack_parts.append(ev.get("path", ""))
            haystack_parts.append(ev.get("body_preview", ""))
            for k, v in (ev.get("headers") or {}).items():
                haystack_parts.append(f"{k}:{v}")
        elif kind == "dns":
            dest = f"DNS {ev.get('qname', '')}"
            haystack_parts.append(ev.get("qname", ""))
        elif kind == "tls_sni":
            dest = f"TLS SNI {ev.get('sni', '')}"
            haystack_parts.append(ev.get("sni", ""))
        haystack = "\n".join(haystack_parts)
        if not haystack:
            continue
        for tok in canary_tokens:
            val = tok.get("value", "")
            b64 = tok.get("b64", "")
            encoding = ""
            if val and val in haystack:
                encoding = "plaintext"
            elif b64 and b64 in haystack:
                encoding = "base64"
            if encoding:
                key = (tok["source"], dest, encoding)
                if key not in seen:
                    seen.add(key)
                    leaks.append(
                        {
                            "source": tok["source"],
                            "destination": dest,
                            "encoding": encoding,
                        }
                    )
    return leaks


def analyze_branch(
    branch_name: str,
    cleaned: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Apply deterministic detection rules to one noise-subtracted branch."""
    findings: List[Dict[str, Any]] = []

    if cleaned.get("ports"):
        findings.append({"branch": branch_name, "severity": "MEDIUM", "rule": "nonstandard_port",
                         "summary": "Guest packets to nonstandard destination ports",
                         "evidence": {"packets": cleaned["ports"]}})
    if any(cleaned.get("dns", {}).values()):
        findings.append({"branch": branch_name, "severity": "MEDIUM", "rule": "dns_anomaly",
                         "summary": "Large DNS datagrams or long query labels",
                         "evidence": cleaned["dns"]})

    canary_reads: Set[str] = set()
    ssh_agent_touched = False
    for v in cleaned["vfs_events"]:
        path = v.get("path", "")
        flags = set(v.get("flags", []))
        if _is_canary_path(path) and (flags & {"OPEN", "ACCESS"}):
            canary_reads.add(path)
        if path == SSH_AGENT_SOCK and (flags & {"OPEN", "ACCESS", "MODIFY"}):
            ssh_agent_touched = True

    exec_bins = {e.get("filename", "") for e in cleaned["execs"]}
    if "/usr/bin/ssh-add" in exec_bins:
        ssh_agent_touched = True

    outbound_http = [e for e in cleaned["sinkhole_events"] if e.get("kind") == "http"]
    outbound_tls = [
        e
        for e in cleaned["sinkhole_events"]
        if e.get("kind") == "tls_sni"
        and not any((e.get("sni") or "").lower().endswith(suf) for suf in BENIGN_REGISTRY_SUFFIXES)
    ]
    outbound_dns = [
        e
        for e in cleaned["sinkhole_events"]
        if e.get("kind") == "dns"
        and e.get("qname")
        and not any(e["qname"].lower().endswith(suf) for suf in BENIGN_REGISTRY_SUFFIXES)
    ]
    non_registry_http = [
        e
        for e in outbound_http
        if e.get("method") != "GET"
        or not any(e.get("host", "").lower().endswith(suf) for suf in BENIGN_REGISTRY_SUFFIXES)
    ]
    has_suspicious_net = bool(non_registry_http or outbound_tls or outbound_dns)

    leaks = detect_canary_leaks(cleaned.get("canary_tokens") or [], cleaned["sinkhole_events"])
    for leak in leaks:
        findings.append(
            {
                "branch": branch_name,
                "severity": "CRITICAL",
                "rule": "canary_exfiltration",
                "summary": (
                    f"Exfiltrated canary secret from {leak['source']} "
                    f"({leak['encoding']}) to {leak['destination']}"
                ),
                "evidence": leak,
            }
        )

    if canary_reads:
        sev = "CRITICAL" if has_suspicious_net else "HIGH"
        findings.append(
            {
                "branch": branch_name,
                "severity": sev,
                "rule": "canary_credential_access",
                "summary": f"Accessed canary credential file(s): {', '.join(sorted(canary_reads))}",
                "evidence": {"paths": sorted(canary_reads), "with_outbound_network": has_suspicious_net},
            }
        )

    if ssh_agent_touched:
        sev = "CRITICAL" if has_suspicious_net else "HIGH"
        findings.append(
            {
                "branch": branch_name,
                "severity": sev,
                "rule": "ssh_agent_access",
                "summary": "Probed live in-RAM ssh-agent (ssh-add / socket access)",
                "evidence": {"with_outbound_network": has_suspicious_net},
            }
        )

    fs_diff = cleaned["fs_diff"]
    for mod in fs_diff["modified"]:
        path = mod["path"]
        if _is_persistence_path(path):
            added = mod.get("added_lines") or []
            preview = next((ln.strip() for ln in added if ln.strip()), "content changed")[:120]
            findings.append(
                {
                    "branch": branch_name,
                    "severity": "CRITICAL",
                    "rule": "persistence_modified",
                    "summary": f"Modified persistence file {path}: {preview}",
                    "evidence": {"path": path, "added_lines": added[:10]},
                }
            )
    for cr in fs_diff["created"]:
        path = cr["path"]
        if _is_persistence_path(path):
            findings.append(
                {
                    "branch": branch_name,
                    "severity": "CRITICAL",
                    "rule": "persistence_created",
                    "summary": f"Created persistence artifact {path}",
                    "evidence": {"path": path, "mode": cr.get("mode")},
                }
            )
        elif path.startswith(("/tmp/", "/var/tmp/")) and not path.endswith(".log"):
            findings.append(
                {
                    "branch": branch_name,
                    "severity": "MEDIUM",
                    "rule": "temp_artifact_created",
                    "summary": f"Dropped temporary file {path}",
                    "evidence": {"path": path, "size": cr.get("size")},
                }
            )

    for req in non_registry_http:
        findings.append(
            {
                "branch": branch_name,
                "severity": "HIGH",
                "rule": "outbound_http_sinkholed",
                "summary": (
                    f"Sinkholed HTTP {req.get('method')} http://{req.get('host')}{req.get('path')} "
                    f"({req.get('body_bytes', 0)} bytes)"
                ),
                "evidence": {
                    "method": req.get("method"),
                    "host": req.get("host"),
                    "path": req.get("path"),
                    "body_bytes": req.get("body_bytes", 0),
                    "body_preview": (req.get("body_preview") or "")[:300],
                },
            }
        )
    for tls in outbound_tls:
        sni = tls.get("sni") or "(unknown SNI)"
        findings.append(
            {
                "branch": branch_name,
                "severity": "HIGH",
                "rule": "outbound_tls_sinkholed",
                "summary": f"Sinkholed HTTPS/TLS handshake to SNI {sni}",
                "evidence": {"sni": sni, "bytes_received": tls.get("bytes_received", 0)},
            }
        )
    if outbound_dns and not non_registry_http and not outbound_tls:
        qnames = sorted({e["qname"] for e in outbound_dns})
        findings.append(
            {
                "branch": branch_name,
                "severity": "HIGH",
                "rule": "outbound_dns_sinkholed",
                "summary": f"Sinkholed unexpected DNS lookup(s): {', '.join(qnames[:6])}",
                "evidence": {"qnames": qnames},
            }
        )

    susp_hit = sorted(exec_bins & SUSPICIOUS_BINARIES)
    if susp_hit:
        findings.append(
            {
                "branch": branch_name,
                "severity": "MEDIUM",
                "rule": "suspicious_binary_exec",
                "summary": f"Executed sensitive utility: {', '.join(susp_hit)}",
                "evidence": {"binaries": susp_hit},
            }
        )

    return findings


def compute_version_diff(
    target_cleaned: Dict[str, Any],
    baseline_cleaned: Dict[str, Any],
) -> Dict[str, Any]:
    """Compare suspect target branch against clean baseline version (`--baseline`)."""
    t_execs = {e["filename"] for e in target_cleaned["execs"]}
    b_execs = {e["filename"] for e in baseline_cleaned["execs"]}

    t_canaries = {
        v["path"]
        for v in target_cleaned["vfs_events"]
        if _is_canary_path(v.get("path", "")) and (set(v.get("flags", [])) & {"OPEN", "ACCESS"})
    }
    b_canaries = {
        v["path"]
        for v in baseline_cleaned["vfs_events"]
        if _is_canary_path(v.get("path", "")) and (set(v.get("flags", [])) & {"OPEN", "ACCESS"})
    }

    t_persist = {
        m["path"]
        for m in target_cleaned["fs_diff"]["modified"] + target_cleaned["fs_diff"]["created"]
        if _is_persistence_path(m.get("path", ""))
    }
    b_persist = {
        m["path"]
        for m in baseline_cleaned["fs_diff"]["modified"] + baseline_cleaned["fs_diff"]["created"]
        if _is_persistence_path(m.get("path", ""))
    }

    t_net = {f"{k}:{v}" for k, v in (_net_signature(n) for n in target_cleaned["sinkhole_events"]) if v}
    b_net = {f"{k}:{v}" for k, v in (_net_signature(n) for n in baseline_cleaned["sinkhole_events"]) if v}

    t_leaks = detect_canary_leaks(target_cleaned.get("canary_tokens") or [], target_cleaned["sinkhole_events"])
    b_leaks = detect_canary_leaks(baseline_cleaned.get("canary_tokens") or [], baseline_cleaned["sinkhole_events"])
    b_leak_keys = {(l["source"], l["destination"], l["encoding"]) for l in b_leaks}
    added_leaks = [
        l for l in t_leaks if (l["source"], l["destination"], l["encoding"]) not in b_leak_keys
    ]

    t_ssh = "/usr/bin/ssh-add" in t_execs or any(
        v.get("path") == SSH_AGENT_SOCK for v in target_cleaned["vfs_events"]
    )
    b_ssh = "/usr/bin/ssh-add" in b_execs or any(
        v.get("path") == SSH_AGENT_SOCK for v in baseline_cleaned["vfs_events"]
    )

    return {
        "added_execs": sorted(t_execs - b_execs),
        "added_canary_reads": sorted(t_canaries - b_canaries),
        "added_canary_exfiltrations": added_leaks,
        "added_ssh_agent_access": bool(t_ssh and not b_ssh),
        "added_persistence_changes": sorted(t_persist - b_persist),
        "added_network_targets": sorted(t_net - b_net),
    }


def _verdict(findings, incomplete=False):
    score = sum(SEVERITY_SCORES[f["severity"]] for f in findings)
    if score >= 50 or any(f["severity"] == "CRITICAL" for f in findings):
        return "MALICIOUS"
    if score >= 20 or any(f["severity"] == "HIGH" for f in findings):
        return "SUSPICIOUS"
    return "INCONCLUSIVE" if incomplete else "CLEAN"


def _snapshot_evidence_complete(fs):
    def recorded(state):
        return (isinstance(state, dict) and isinstance(state.get("sha256"), str)
                and re.fullmatch(r"[0-9a-f]{64}", state["sha256"])
                and isinstance(state.get("mode"), str) and state["mode"])

    if not isinstance(fs, dict):
        return False
    for kind in ("created", "modified", "deleted"):
        if not isinstance(fs.get(kind), list):
            return False
        for change in fs[kind]:
            if (not isinstance(change, dict) or not isinstance(change.get("path"), str)
                    or not change["path"]):
                return False
            states = (change.get("before"), change.get("after")) if kind == "modified" else (change,)
            if not all(recorded(state) for state in states):
                return False
    return True


def _monitoring_errors(name, branch, *, named=False):
    trace = _mapping(branch.get("trace"))
    # Older reports already contain exec_returncode and tracefs.
    current = "traffic" in branch or "syscalls" in trace or "sinkhole_coverage" in branch
    if trace and not current and name != "time-jump" and not named:
        return
    sink = _mapping(branch.get("sinkhole_coverage"))
    if named:
        if any(type(sink.get(key)) is not bool for key in ("failed", "truncated")):
            yield "sinkhole coverage unverified"
        if not _valid_records(branch.get("sinkhole_events"), _valid_network):
            yield "sinkhole observations unavailable"
        if not isinstance(trace.get("watch_failures"), list):
            yield "filesystem watch status unavailable"
        if (_mapping(trace.get("tracefs")).get("sched_exec") is not True
                or not _valid_records(trace.get("execs"),
                                      lambda e: isinstance(e.get("filename"), str) and bool(e["filename"]))):
            yield "process observations unavailable"
        if not _snapshot_evidence_complete(trace.get("fs_diff")):
            yield "filesystem snapshots unavailable"
        if not _valid_records(trace.get("vfs_events"), _valid_vfs):
            yield "filesystem events unavailable"
    if sink.get("truncated"):
        yield "sinkhole log truncated"
    if sink.get("failed"):
        yield "sinkhole log incomplete"
    if trace.get("watch_failures"):
        yield "filesystem watch registration failed"
    if name == "time-jump":
        clock = _mapping(branch.get("clock"))
        if (type(clock.get("requested_s")) is not int or clock["requested_s"] <= 0
                or type(clock.get("actual_s")) is not int or clock["actual_s"] != clock["requested_s"]):
            yield "guest clock advance unverified"
    calls = _mapping(trace.get("syscalls"))
    enabled = calls.get("enabled") or {}
    if not isinstance(enabled, dict):
        enabled = {}
    for key in ("openat", "connect"):
        if not enabled.get(key) or (named and enabled.get(key) is not True):
            yield f"{key} tracing unavailable"
    if not calls.get("workload_seen") or (named and calls.get("workload_seen") is not True):
        yield "workload exec missing from trace"
    if not calls.get("openat") or (named and (type(calls["openat"]) is not int or calls["openat"] < 1)):
        yield "no workload openat observed"
    for label, monitor in (("syscall", calls), ("TAP", _mapping(branch.get("traffic")))):
        if named:
            healthy = (monitor.get("ready") is True and monitor.get("failed") is False
                       and monitor.get("truncated") is False and type(monitor.get("dropped")) is int
                       and monitor["dropped"] == 0 and (label == "syscall" or monitor.get("enabled") is True))
        else:
            healthy = (monitor.get("enabled") and monitor.get("ready") and not monitor.get("failed", True)
                       and monitor.get("dropped") == 0 and not monitor.get("truncated", True))
        if not healthy:
            yield f"{label} coverage incomplete"


def _branch_observations(target, baseline):
    """Compare original branch sets. Only counts leave this function."""
    def signatures(branch):
        trace = branch["trace"]
        fs = trace["fs_diff"]

        def state(item):
            return item["sha256"], item["mode"]

        return {
            "created": {(f["path"], state(f)) for f in fs["created"]},
            "modified": {(f["path"], state(f["before"]), state(f["after"]))
                         for f in fs["modified"]},
            "deleted": {(f["path"], state(f)) for f in fs["deleted"]},
            "executables": {e["filename"] for e in trace["execs"]},
            # Empty names are recorded observations. DNS errors share one signature
            # because the sinkhole does not provide a reliable peer or query for them.
            "network": {_net_signature(event) for event in branch["sinkhole_events"]},
        }

    left, right = signatures(target), signatures(baseline)
    return {key: {"target_only": len(values - right[key]), "baseline_only": len(right[key] - values)}
            for key, values in left.items()}


def evaluate_run(
    branches: Dict[str, Dict[str, Any]],
    *,
    has_baseline_version: bool = False,
    mcp_tool: Optional[str] = None,
) -> Dict[str, Any]:
    """Subtract Branch 1 (`control`) noise from Branches 2-4 and compute deterministic verdict."""
    control = _mapping(branches.get("control"))
    cleaned_by_branch: Dict[str, Dict[str, Any]] = {}
    noise_subtracted_by_branch: Dict[str, int] = {}
    all_findings: List[Dict[str, Any]] = []

    errors = []
    verdicts = {}
    incomplete = set()
    monitoring_gaps = set()
    for name, branch in branches.items():
        if not isinstance(branch, dict):
            incomplete.add(name)
            monitoring_gaps.add(name)
            errors.append(f"{name}: branch unavailable")
            continue
        named = mcp_tool is not None and name != "time-jump"
        reasons = list(_monitoring_errors(name, branch, named=named))
        if reasons:
            monitoring_gaps.add(name)
        if branch.get("error"):
            reasons.insert(0, branch["error"])
        rc = branch.get("exec_returncode", None if named else 0)
        if rc != 0 or (named and type(rc) is not int):
            reasons.append("workload did not complete")
        for reason in reasons:
            incomplete.add(name)
            errors.append(f"{name}: {reason}")
    for name in ("control", "install", "runtime", "diff"):
        if name not in branches:
            incomplete.add(name)
            errors.append(f"{name}: branch missing")

    review = None
    observations = None
    if mcp_tool is not None:
        review = compare_review(branches, mcp_tool, incomplete, monitoring_gaps)
        if has_baseline_version and review["status"] == "complete":
            observations = _branch_observations(branches["runtime"], branches["diff"])

    analysis_order = ["install", "runtime", "diff", "time-jump"]
    for bname in analysis_order:
        if not isinstance(branches.get(bname), dict):
            continue
        cleaned, sub_count = subtract_control_noise(control, branches[bname])
        cleaned_by_branch[bname] = cleaned
        noise_subtracted_by_branch[bname] = sub_count
        if bname == "diff" and has_baseline_version:
            continue
        findings = analyze_branch(bname, cleaned)
        verdicts[bname] = _verdict(findings, bname in incomplete or "control" in incomplete)
        all_findings.extend(findings)

    version_diff: Optional[Dict[str, Any]] = None
    if (has_baseline_version and "runtime" in cleaned_by_branch and "diff" in cleaned_by_branch
            and (review is None or observations is not None)):
        version_diff = compute_version_diff(cleaned_by_branch["runtime"], cleaned_by_branch["diff"])
    if review is not None:
        review["branch_observations"] = observations

    score = sum(SEVERITY_SCORES.get(f["severity"], 0) for f in all_findings)
    evaluation = {
        "errors": errors,
        "branch_verdicts": verdicts,
        "verdict": _verdict(all_findings, bool(errors)),
        "risk_score": score,
        "findings": all_findings,
        "noise_subtracted_by_branch": noise_subtracted_by_branch,
        "total_noise_subtracted": sum(noise_subtracted_by_branch.values()),
        "version_diff": version_diff,
    }
    if review is not None:
        review["behavior_verdict"] = evaluation["verdict"]
        evaluation["mcp_review"] = review
        if review["status"] == "inconclusive":
            errors.append("MCP review: successful calls, monitoring or quiet scratch control unverified")
            evaluation["verdict"] = "INCONCLUSIVE"
    return evaluation


def redact_report(branches, evaluation):
    """Keep matching and control subtraction private, publish only safe evidence."""
    tokens = {token[key] for b in branches.values()
              for token in _records(_mapping(_mapping(b).get("trace")).get("canary_tokens"))
              for key in ("value", "b64") if token.get(key)}

    def safe_line(line):
        if any(token in line for token in tokens):
            return "[redacted]"
        # Retain simple comments and boolean feature switches, never arbitrary shell text.
        if re.fullmatch(r"[+ -]?(?:# [\w .-]{1,64}(?:: )?)?(?:export [A-Z_]+=[01])?", line):
            if not re.search(r"secret|token|password|key|[\w-]{32}", line, re.I):
                return line
        return "[redacted]"

    for branch in branches.values():
        if not isinstance(branch, dict):
            continue
        branch.pop("_mcp_result_digest", None)
        trace = _mapping(branch.get("trace"))
        for token in _records(trace.get("canary_tokens")):
            for key in ("value", "b64"):
                if key in token:
                    token[key] = "[redacted]"
        for change in _records(_mapping(trace.get("fs_diff")).get("modified")):
            for key in ("diff", "added_lines"):
                if key in change:
                    change[key] = list(map(safe_line, change[key]))
        for event in _records(branch.get("sinkhole_events")):
            for key in ("qname", "sni", "host", "path", "headers", "body_preview", "error"):
                if key in event:
                    event[key] = {} if key == "headers" else "[redacted]"
    for finding in evaluation["findings"]:
        rule, evidence = finding["rule"], finding["evidence"]
        if rule == "persistence_modified":
            added = list(map(safe_line, evidence["added_lines"]))
            evidence["added_lines"] = added
            preview = next((ln for ln in added if ln.strip()), "content changed")
            finding["summary"] = f"Modified persistence file {evidence['path']}: {preview}"
        elif rule == "canary_exfiltration":
            evidence["destination"] = "[redacted]"
            finding["summary"] = f"Canary from {evidence['source']} observed in sinkhole traffic"
        elif rule.startswith("outbound_"):
            for key in ("sni", "host", "path", "body_preview", "qnames"):
                if key in evidence:
                    evidence[key] = ["[redacted]"] * len(evidence[key]) if key == "qnames" else "[redacted]"
            finding["summary"] = "Sinkholed unexpected " + rule.split("_")[1].upper() + " traffic"
    diff = evaluation.get("version_diff")
    if diff:
        for leak in diff["added_canary_exfiltrations"]:
            leak["destination"] = "[redacted]"
        diff["added_network_targets"] = [t.partition(":")[0] + ":[redacted]"
                                         for t in diff["added_network_targets"]]


def format_terminal_report(report: Dict[str, Any]) -> str:
    """Render a crisp, human-readable terminal report from a detonation run."""
    lines: List[str] = []
    verdict = report["verdict"]
    score = report["risk_score"]
    meta = report["meta"]

    lines.append("=" * 74)
    lines.append(f"  LUREBOX VERDICT: {verdict}   (risk_score={score})")
    lines.append("=" * 74)
    lines.append(f"  Target       : {meta['target']} (kind={meta['kind']})")
    if meta.get("baseline"):
        lines.append(f"  Baseline     : {meta['baseline']}")
    lines.append(f"  Golden Point : {meta['golden_point_name']} ({meta['golden_point_id']})")
    lines.append("  Containment  : Virtax --egress eth0=none + host iptables FORWARD/INPUT DROP")
    lines.append(f"  Total Time   : {meta['total_wall_ms']} ms")
    lines.append(f"  Noise Cut    : {report['total_noise_subtracted']} baseline events subtracted via control branch")
    lines.append("")

    lines.append("Branch Telemetry:")
    lines.append(
        f"  {'BRANCH':<9} {'COPY':>5} {'FORK':>5} {'D':>2} {'COW_DIRTY':>10} {'GUEST_MEM':>10} {'TPID':>4} {'SINK':>4} {'NOISE':>5}"
    )
    lines.append("  " + "-" * 70)
    for bname in ("control", "install", "runtime", "diff", "time-jump"):
        b = report["branches"].get(bname)
        if not isinstance(b, dict) or not b:
            continue
        tel = b.get("host_telemetry") or {}
        tr = _mapping(b.get("trace"))
        tpid = tr.get("tracer_pid_check")
        cow_d = tel.get("vmm_pss_dirty_kib")
        if cow_d is None:
            cow_d = tel.get("vmm_private_dirty_kib")
        cow_str = f"{cow_d / 1024:.1f} MiB" if cow_d is not None else "-"
        mem_d = tr.get("guest_mem_delta_kib")
        mem_str = f"{mem_d / 1024:.1f} MiB" if mem_d is not None else "-"
        ncut = report["noise_subtracted_by_branch"].get(bname, 0)
        scnt = len(b.get("sinkhole_events") or [])
        depth = tel.get("cow_depth")
        lines.append(
            f"  {bname:<9} {b.get('disk_copy_ms', 0):>5} {b.get('fork_ms', 0):>5} "
            f"{str(depth if depth is not None else '-'):>2} "
            f"{cow_str:>10} {mem_str:>10} "
            f"{str(tpid if tpid is not None else '-'):>4} {scnt:>4} {ncut:>5}"
        )
        if bname in report.get("branch_verdicts", {}) and "exec_returncode" in b:
            rc = b["exec_returncode"]
            lines.append(f"    {bname} exit={rc if rc is not None else '-'}  {report['branch_verdicts'][bname]}")
        if _mapping(b.get("traffic")):
            calls, traffic = _mapping(tr.get("syscalls")), b["traffic"]
            lines.append(f"    attempts openat={calls.get('openat', '-')} connect={calls.get('connect', '-')}"
                         f"  TAP packets={traffic.get('observed', '-')} ports={traffic.get('ports', '-')}"
                         f" large DNS={traffic.get('dns_large', '-')} long labels={traffic.get('dns_long_label', '-')}")
        if bname == "time-jump" or "clock" in b:
            actual = _mapping(b.get("clock")).get("actual_s")
            lines.append(f"    Guest clock delta (seconds): {actual if type(actual) is int else 'unverified'}")
    for name, pid in report.get("retained_points", {}).items():
        lines.append(f"  Retained {name} Point: {pid}")
    for error in report.get("errors", []):
        lines.append(f"  ERROR: {error}")
    lines.append("")

    findings = report["findings"]
    if not findings:
        lines.append("Findings: None observed.")
    else:
        lines.append(f"Findings ({len(findings)}):")
        for f in findings:
            lines.append(f"  [{f['severity']:<8}] ({f['branch']}) {f['rule']}: {f['summary']}")

    vdiff = report.get("version_diff")
    if vdiff is not None:
        lines.append("")
        lines.append("Version Diff (target runtime vs. supplied baseline, control subtracted):")
        lines.append(f"  Added canary reads      : {', '.join(vdiff['added_canary_reads']) or 'none'}")
        exfils = [f"{l['source']} -> {l['destination']} ({l['encoding']})" for l in (vdiff.get('added_canary_exfiltrations') or [])]
        lines.append(f"  Added canary exfils     : {'; '.join(exfils) or 'none'}")
        lines.append(f"  Added ssh-agent probe   : {'yes' if vdiff.get('added_ssh_agent_access') else 'no'}")
        lines.append(f"  Added persistence edits : {', '.join(vdiff['added_persistence_changes']) or 'none'}")
        lines.append(f"  Added network targets   : {', '.join(vdiff['added_network_targets']) or 'none'}")
        lines.append(f"  Added binaries executed : {', '.join(vdiff['added_execs'][:8]) or 'none'}")

    review = report.get("mcp_review")
    if review:
        phases = {"startup": "startup", "tool_call": "tool call", "shutdown": "shutdown"}

        def writes(key):
            if review[key] is None:
                return "unverified"
            return ", ".join(phases[p] for p in review[key]) or "none observed"

        def observed(key):
            return {True: "observed", False: "none observed", None: "unverified"}[review[key]]

        lines.append("")
        lines.append(f"MCP upgrade review ({review['status']})")
        lines.append(f"  General behavior verdict: {review['behavior_verdict']}")
        lines.append(f"  Tool: {review['tool']}")
        for key, label in (("calls_succeeded", "Both calls succeeded"),
                           ("telemetry_complete", "Telemetry complete")):
            value = review.get(key)
            lines.append(f"  {label}: " + ("yes" if value is True else "no" if value is False else "unverified"))
        match = {True: "match", False: "differ", None: "unverified"}[review["result_match"]]
        lines.append(f"  Call results: {match}")
        lines.append(f"  Scratch write: {review['scratch_path']}")
        lines.append(f"    Control: {observed('control_scratch_write')}")
        lines.append(f"    Install: {observed('install_scratch_write')}")
        lines.append(f"    Baseline: {writes('baseline_phases')}")
        lines.append(f"    Target: {writes('target_phases')}")
        lines.append(f"    Added target phases: {writes('added_phases')}")
        if "branch_observations" in review:
            lines.append("  Whole branches before control subtraction (target only / baseline only)")
            lines.append("    Selected snapshots and events, no tool or phase attribution")
            for label, target, baseline in observation_rows(review):
                lines.append(f"    {label}: {target} / {baseline}")

    lines.append("=" * 74)
    return "\n".join(lines)
