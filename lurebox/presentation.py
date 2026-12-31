"""Local summary views. Only fixed labels and numeric measurements leave this module."""

from collections import Counter
from html import escape
import os
import shutil
from threading import Lock

from .mcp_review import observation_rows

BRANCHES = ("control", "install", "runtime", "diff", "time-jump")
PHASES = {
    "waiting": "Waiting", "network": "Creating network", "sinkhole": "Starting sinkhole",
    "fork": "Forking guest", "setup": "Preparing guest", "clock": "Advancing clock",
    "snapshot": "Capturing install", "workload": "Running workload", "collect": "Reading telemetry",
    "collected": "Collected", "failed": "Error", "done": "Complete", "stopped": "Stopped",
}


class Live:
    def __init__(self, stream, time_jump):
        self.stream = stream
        self.lock = Lock()
        self.states = dict.fromkeys(BRANCHES if time_jump else BRANCHES[:-1], "waiting")
        try:
            size = os.get_terminal_size(stream.fileno())
        except (AttributeError, OSError, ValueError):
            size = shutil.get_terminal_size()
        self.tty = (stream.isatty() and os.environ.get("TERM") != "dumb"
                    and size.columns >= 38 and size.lines > len(self.states) + 1)
        self.drawn = False

    def __call__(self, name, phase):
        with self.lock:
            if name not in self.states or phase not in PHASES or self.states[name] == phase:
                return
            self.states[name] = phase
            if not self.tty:
                print(f"LureBox  {name:<10}  {PHASES[phase]}", file=self.stream, flush=True)
                return
            start = (f"\033[{len(self.states)}F" if self.drawn
                     else "\033[1;36m  LUREBOX     BRANCH PROGRESS\033[0m\n")
            rows = []
            for branch, state in self.states.items():
                color = {"failed": 31, "done": 32, "waiting": 90, "stopped": 33}.get(state, 36)
                rows.append(f"\033[2K  {branch:<10}  \033[{color}m{PHASES[state]}\033[0m\n")
            self.stream.write(start + "".join(rows))
            self.stream.flush()
            self.drawn = True

    def stop(self):
        for name, state in self.states.items():
            if state not in ("done", "failed"):
                self(name, "stopped")


RULES = set("""nonstandard_port dns_anomaly canary_exfiltration canary_credential_access
ssh_agent_access persistence_modified persistence_created temp_artifact_created
outbound_http_sinkholed outbound_tls_sinkholed outbound_dns_sinkholed suspicious_binary_exec""".split())
VERDICTS = ("CLEAN", "INCONCLUSIVE", "SUSPICIOUS", "MALICIOUS")
MCP_REVIEW_STATUSES = {"complete": "Complete", "inconclusive": "Inconclusive"}
MCP_PHASE_LABELS = {"startup": "Startup", "tool_call": "Tool call", "shutdown": "Shutdown"}


def number(value, suffix=""):
    return f"{value:,}{suffix}" if type(value) is int else "Unknown"


def _mapping(value):
    return value if isinstance(value, dict) else {}


def coverage(branch):
    trace = _mapping(branch.get("trace"))
    calls = _mapping(trace.get("syscalls"))
    tap = _mapping(branch.get("traffic"))
    sink = _mapping(branch.get("sinkhole_coverage"))

    def status(monitor, *checks):
        if not monitor:
            return "Unknown"
        if monitor.get("failed") or monitor.get("truncated") or any(v is False for v in checks):
            return "Partial"
        if (monitor.get("failed") is not False or monitor.get("truncated") is not False
                or any(v is not True for v in checks)):
            return "Unknown"
        return "OK"

    def reader(monitor, *checks):
        dropped = monitor.get("dropped")
        return status(monitor, monitor.get("ready"), None if dropped is None else dropped == 0, *checks)

    enabled = calls.get("enabled") if isinstance(calls.get("enabled"), dict) else {}
    opens = calls.get("openat")
    trace_state = reader(calls, enabled.get("openat"), enabled.get("connect"),
                         calls.get("workload_seen"), None if opens is None else bool(opens),
                         not trace.get("watch_failures"))
    return trace_state, reader(tap, tap.get("enabled")), status(sink)


def render_mcp_review(review):
    if not isinstance(review, dict):
        return ""

    def boolean(key):
        value = review.get(key)
        if value is True:
            return "Yes"
        if value is False:
            return "No"
        return "Unknown"

    def phases(key):
        values = review.get(key)
        if not isinstance(values, list) or any(
                not isinstance(value, str) or value not in MCP_PHASE_LABELS for value in values):
            return "Unknown"
        return ", ".join(label for phase, label in MCP_PHASE_LABELS.items() if phase in values) or "None"

    status = review.get("status")
    status_label = MCP_REVIEW_STATUSES.get(status, "Unknown") if isinstance(status, str) else "Unknown"
    behavior = review.get("behavior_verdict")
    behavior_label = behavior if isinstance(behavior, str) and behavior in VERDICTS else "Unknown"
    rows = (
        ("Review status", status_label),
        ("General behavior verdict", behavior_label),
        ("Both calls succeeded", boolean("calls_succeeded")),
        ("Tool results match", boolean("result_match")),
        ("Telemetry complete", boolean("telemetry_complete")),
        ("Control scratch write", boolean("control_scratch_write")),
        ("Install scratch write", boolean("install_scratch_write")),
        ("Baseline write phases", phases("baseline_phases")),
        ("Target write phases", phases("target_phases")),
        ("Scratch write added", boolean("scratch_write_added")),
        ("Added write phases", phases("added_phases")),
    )
    items = "".join(f"<li>{label}<b>{value}</b></li>" for label, value in rows)
    comparison = ""
    if "branch_observations" in review:
        counts = "".join(f"<tr><th>{label}</th><td>{target}</td><td>{baseline}</td></tr>"
                         for label, target, baseline in observation_rows(review))
        comparison = (
            "<h3>Branch observations before control subtraction</h3>"
            "<p>Distinct observations across each entire run. Only the fixture scratch marker "
            "has phase information. File changes cover selected snapshots.</p>"
            "<table><thead><tr><th>Observation</th><th>Target only</th><th>Baseline only</th>"
            f"</tr></thead><tbody>{counts}</tbody></table>")
    return f"<section><h2>MCP upgrade review</h2><ul>{items}</ul>{comparison}</section>"


STYLE = """
*{box-sizing:border-box}
body{margin:0;background:#e9f0f2;color:#102941;font:16px/1.5 system-ui,sans-serif;font-variant-numeric:tabular-nums}
main{max-width:1040px;margin:3vw auto;background:white;box-shadow:0 16px 52px #112e4614}
header,section,footer{padding:clamp(20px,4vw,46px)}
header{background:#102941;color:white;border-top:6px solid #25bcaa}
.brand,small,th{font:600 .78rem/1.5 ui-monospace,monospace;letter-spacing:.07em;text-transform:uppercase}
.brand{color:#89e8dc;display:flex;justify-content:space-between;gap:1em;flex-wrap:wrap}
h1,h2,p{margin:0}h1{font-size:clamp(1.6rem,6.5vw,4rem);line-height:1.15;letter-spacing:-.04em}
h2{font-size:1.35rem;letter-spacing:-.025em;margin-bottom:6px}
.stats{display:flex;flex-wrap:wrap;gap:16px 32px;align-items:end;margin-top:30px}
.stats div:first-child{margin-right:auto}small{display:block;color:#b8cddf}
strong{font-size:1.65rem;font-weight:600}
section,footer{border-bottom:1px solid #d7e2e6}
p,footer{color:#475e70;font-size:.94rem}
.chart{margin-top:22px}
.row{display:grid;grid-template-columns:7em 1fr 8em;gap:12px;align-items:center;padding:9px 0}
.row span:last-child,td{text-align:right}
.track{background:#edf3f4;height:14px;border-radius:2px}
.bar{background:#06796f;height:100%;border-radius:2px}
.row:first-child .bar{background:#476783}
table{width:100%;border-collapse:collapse;margin:16px 0}
th,td{padding:10px 0;border-bottom:1px solid #e1e9eb;text-align:right}
th:first-child{text-align:left}tbody th{text-transform:none;letter-spacing:0;font:600 1rem system-ui}
.ok{color:#00665d}.warn{color:#9d3915}
.split{display:grid;grid-template-columns:1fr 1fr;gap:32px}
ul{list-style:none;padding:0;margin:12px 0 0}li{display:flex;justify-content:space-between;gap:1em;border-top:1px solid #d7e2e6;padding:8px 0}
footer{background:#f4f8f9}
@media(max-width:610px){main{margin:0}.split{grid-template-columns:1fr}.row{grid-template-columns:1fr auto;gap:4px}
.track{grid-column:1/-1;grid-row:2}td,th,tbody th{font-size:.76rem;letter-spacing:0}th,td{padding:8px 2px}
section{overflow:auto}}
@media print{body,header,footer{background:white;color:#102941}main{margin:0;box-shadow:none}
header,section,footer{padding:14px}small,.brand{color:#00665d}section,tr,.row{break-inside:avoid}
.bar,.track{print-color-adjust:exact}body{font-size:12px}}
"""


def render_html(report):
    meta = report.get("meta") or {}
    branches = report.get("branches") or {}
    names = BRANCHES if "time-jump" in branches or meta.get("time_jump_days") else BRANCHES[:-1]
    verdict = report.get("verdict")
    verdict = verdict if verdict in VERDICTS else "UNKNOWN"
    findings = report.get("findings")
    keys = (f.get("rule") for f in findings or [] if isinstance(f, dict))
    counts = Counter(key if isinstance(key, str) and key in RULES else "other" for key in keys)
    labels = {"dns_anomaly": "DNS anomaly", "outbound_dns_sinkholed": "Sinkholed DNS",
              "outbound_http_sinkholed": "Sinkholed HTTP", "outbound_tls_sinkholed": "Sinkholed TLS",
              "ssh_agent_access": "SSH agent access"}
    rules = "".join(f'<li>{escape(labels.get(key, key.replace("_", " ").capitalize()))}<b>{n}</b></li>'
                    for key, n in counts.most_common())
    durations = {}
    rows = []
    for name in names:
        branch = _mapping(branches.get(name))
        rc = branch.get("exec_returncode")
        ms = branch.get("exec_duration_ms")
        durations[name] = ms if type(ms) is int and ms >= 0 and type(rc) is int else None
        cells = "".join(f'<td class="{"ok" if state == "OK" else "warn"}">{state}</td>'
                        for state in coverage(branch))
        rows.append(f'<tr><th scope="row">{escape(name)}</th><td>{number(rc)}</td>{cells}</tr>')
    longest = max([1] + [ms for ms in durations.values() if ms is not None])
    bars = "".join(
        f'<div class="row"><span>{escape(name)}</span><div class="track" aria-hidden="true">'
        f'<div class="bar" style="width:{100*(ms or 0)/longest:.2f}%"></div></div>'
        f'<span>{number(ms, " ms")}</span></div>' for name, ms in durations.items())
    diff = report.get("version_diff")
    baseline = "Diff repeats install and starts an interactive shell."
    if meta.get("baseline") or diff is not None:
        baseline = "Runtime compared with the supplied baseline."
        if diff is None:
            baseline += " Comparison unavailable."
        else:
            for key, label in (("added_execs", "Added executables"), ("added_network_targets", "Added network targets"),
                               ("added_persistence_changes", "Added persistence changes")):
                values = diff.get(key)
                baseline += f"<br>{label} &middot; {len(values) if isinstance(values, list) else 'Unknown'}"
    if "time-jump" in names:
        clock = _mapping(_mapping(branches.get("time-jump")).get("clock"))
        baseline += "<br>Measured child clock change &middot; " + number(clock.get("actual_s"), " s")
    errors = report.get("errors")
    error_count = number(len(errors) if isinstance(errors, list) else None)
    count = number(len(findings) if isinstance(findings, list) else None)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>LureBox &middot; Run summary</title><style>{STYLE}</style></head>
<body><main><header><div class="brand"><span>LureBox / Run summary</span><span>{len(names)} branches</span></div>
<div class="stats"><div><small>Verdict</small><h1>{escape(verdict)}</h1></div>
<div><small>Risk score</small><strong>{number(report.get("risk_score"))}</strong></div>
<div><small>Wall time</small><strong>{number(meta.get("total_wall_ms"), " ms")}</strong></div>
<div><small>Errors</small><strong>{error_count}</strong></div></div></header>
<section><h2>Guest wrapper time</h2><p>Each bar includes tracer setup, workload and shutdown. The longest measured call sets the scale.
Parallel durations overlap. Wall time includes setup and cleanup.</p>
<div class="chart">{bars}</div></section>
<section><h2>Monitor health</h2><p>These badges summarize syscall recording, IPv4 packet capture and sinkhole log collection.
The MCP review checks filesystem snapshots and scratch phase records separately.</p>
<table aria-label="Exit status and monitor health"><thead><tr><th>Branch</th><th>Exit</th><th>Syscall attempts</th><th>IPv4 TAP</th><th>Sinkhole log</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table><p>Partial indicates a failed check or data loss. Unknown means the report lacks a measurement.</p></section>
<section class="split"><div><h2>Findings by rule &middot; {count}</h2>
{"<ul>" + rules + "</ul>" if rules else "<p>No recorded rule counts.</p>"}</div>
<div><h2>Baseline</h2><p>Control events subtracted &middot; {number(report.get("total_noise_subtracted"))}</p>
<p>{baseline}</p></div></section>
{render_mcp_review(report.get("mcp_review"))}
<footer>Results describe this run only. Review coverage and errors before interpreting the verdict.</footer>
</main></body></html>
"""
