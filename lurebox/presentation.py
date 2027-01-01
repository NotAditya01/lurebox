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
            "<div class=\"mcp-col\">"
            "<h3>Branch observations before control subtraction</h3>"
            "<p>Distinct observations across each entire run. Only the fixture scratch marker "
            "has phase information. File changes cover selected snapshots.</p>"
            "<table><thead><tr><th>Observation</th><th>Target only</th><th>Baseline only</th>"
            f"</tr></thead><tbody>{counts}</tbody></table></div>")
    body = (f"<div class=\"mcp-grid\"><ul class=\"kv\">{items}</ul>{comparison}</div>"
            if comparison else f"<ul class=\"kv\">{items}</ul>")
    return f"<section class=\"band\" id=\"mcp-upgrade-review\"><h2>MCP upgrade review</h2>{body}</section>"


STYLE = """
*{box-sizing:border-box}
:root{--bg:#090b0f;--sheet:#0d1016;--line:#1b212c;--line-2:#262e3d;--fg:#e6edf3;--fg-2:#8b949e;--fg-3:#6e7681;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--bar:#2dd4bf;--bar-base:#484f58;--mono:"JetBrains Mono","Cascadia Code",ui-monospace,SFMono-Regular,Consolas,monospace;--sans:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 var(--sans);font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
main{max-width:1240px;margin:28px auto;background:var(--sheet);border:1px solid var(--line)}
header{border-bottom:1px solid var(--line)}
.brand{padding:14px 28px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:1em;flex-wrap:wrap;font:500 12px/1 var(--mono);letter-spacing:.04em;text-transform:uppercase;color:var(--fg-2)}
.brand span:first-child{color:var(--fg);font-weight:600;letter-spacing:.02em;text-transform:none;font-size:13.5px}
.stats{display:grid;grid-template-columns:1.45fr 1fr 1fr 1fr}
.stats>div{padding:22px 28px;border-right:1px solid var(--line)}
.stats>div:last-child{border-right:none}
small{display:block;font:500 11px/1.2 var(--mono);letter-spacing:.07em;text-transform:uppercase;color:var(--fg-3);margin-bottom:8px}
h1,h2,h3,p{margin:0}
h1{font-size:28px;font-weight:600;line-height:1.1;letter-spacing:-.025em}
.v-clean{color:var(--ok)}.v-suspicious{color:var(--warn)}.v-malicious{color:var(--bad)}.v-inconclusive,.v-unknown{color:var(--fg-2)}
strong{font:600 24px/1.1 var(--mono);letter-spacing:-.02em;color:var(--fg)}
.band{padding:24px 28px;border-bottom:1px solid var(--line)}
.split{display:grid;grid-template-columns:1fr 1fr;border-bottom:1px solid var(--line)}
.split.wide{grid-template-columns:1fr 1.15fr}
.split>div{padding:24px 28px}
.split>div:first-child{border-right:1px solid var(--line)}
h2{font-size:14px;font-weight:600;letter-spacing:-.01em;color:var(--fg);margin-bottom:6px}
h3{font:600 11.5px/1.3 var(--mono);letter-spacing:.06em;text-transform:uppercase;color:var(--fg-2);margin-bottom:6px}
p,footer{color:var(--fg-2);font-size:12.5px;line-height:1.5}
.chart{margin-top:18px;display:flex;flex-direction:column;gap:11px}
.row{display:grid;grid-template-columns:6.5em 1fr 6.5em;gap:14px;align-items:center}
.row span{font:500 12.5px/1 var(--mono);color:var(--fg-2)}
.row span:last-child{text-align:right;color:var(--fg)}
.track{background:#141922;height:6px}
.bar{background:var(--bar);height:100%}
.row:first-child .bar{background:var(--bar-base)}
table{width:100%;border-collapse:collapse;margin:14px 0 8px}
th,td{padding:9px 8px;border-bottom:1px solid var(--line);text-align:right;font:500 12.5px/1.2 var(--mono)}
thead th{font-size:10.5px;letter-spacing:.07em;text-transform:uppercase;color:var(--fg-3);padding-top:2px;padding-bottom:10px}
th:first-child,td:first-child{text-align:left;padding-left:0}
th:last-child,td:last-child{padding-right:0}
tbody tr:last-child th,tbody tr:last-child td{border-bottom:none}
tbody th{color:var(--fg);font-weight:500}
.ok{color:var(--ok)}
.warn{color:var(--warn)}
.note{margin-top:8px;color:var(--fg-3);font-size:11.5px}
ul{list-style:none;padding:0;margin:10px 0 0}
li{display:flex;justify-content:space-between;align-items:center;gap:1em;border-top:1px solid var(--line);padding:9px 0;font-size:13px;color:var(--fg-2)}
li:first-child{border-top:none}
li b{font:600 12.5px/1 var(--mono);color:var(--fg)}
.baseline p+p{margin-top:10px;font:400 12.5px/1.8 var(--mono);color:var(--fg-2)}
.mcp-grid{display:grid;grid-template-columns:1fr 1.05fr;gap:36px;margin-top:10px;align-items:start}
.mcp-col{padding-left:28px;border-left:1px solid var(--line)}
footer{padding:14px 28px;color:var(--fg-3);font-size:12px;display:flex;justify-content:space-between;gap:1em;flex-wrap:wrap}
@media(max-width:820px){main{margin:0;border-left:none;border-right:none}.stats{grid-template-columns:1fr 1fr}.stats>div{border-bottom:1px solid var(--line)}.split,.split.wide,.mcp-grid{grid-template-columns:1fr}.split>div:first-child{border-right:none;border-bottom:1px solid var(--line)}.mcp-col{padding-left:0;border-left:none;padding-top:16px;border-top:1px solid var(--line)}}
@media(max-width:560px){.stats{grid-template-columns:1fr}.stats>div{border-right:none}.row{grid-template-columns:1fr auto;gap:6px}.track{grid-column:1/-1;grid-row:2}th,td{font-size:11.5px;padding:8px 3px}}
@media print{body,main{background:#fff;color:#111;border-color:#d0d7de}main{margin:0}header,.brand,.stats>div,.band,.split,.split>div,.mcp-col,li,th,td{border-color:#d0d7de}.brand,.brand span:first-child,h1,h2,h3,strong,tbody th,li b,.row span:last-child{color:#111}p,small,footer,li,.row span,thead th,.note,.baseline p+p{color:#4b5563}.ok{color:#116329}.warn{color:#9a6700}.v-clean{color:#116329}.v-suspicious{color:#9a6700}.v-malicious{color:#cf222e}.track{background:#eaeef2}.bar,.track{print-color-adjust:exact}section,tr,.row{break-inside:avoid}body{font-size:12px}}
"""


def render_html(report):
    meta = report.get("meta") or {}
    branches = report.get("branches") or {}
    names = BRANCHES if "time-jump" in branches or meta.get("time_jump_days") else BRANCHES[:-1]
    verdict = report.get("verdict")
    verdict = verdict if verdict in VERDICTS else "UNKNOWN"
    verdict_cls = f"v-{verdict.lower()}"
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
<div class="stats"><div><small>Verdict</small><h1 class="{verdict_cls}">{escape(verdict)}</h1></div>
<div><small>Risk score</small><strong>{number(report.get("risk_score"))}</strong></div>
<div><small>Wall time</small><strong>{number(meta.get("total_wall_ms"), " ms")}</strong></div>
<div><small>Errors</small><strong>{error_count}</strong></div></div></header>
<section class="split wide"><div><h2>Guest wrapper time</h2><p>Each bar includes tracer setup, workload and shutdown. The longest measured call sets the scale.
Parallel durations overlap. Wall time includes setup and cleanup.</p>
<div class="chart">{bars}</div></div>
<div><h2>Monitor health</h2><p>These badges summarize syscall recording, IPv4 packet capture and sinkhole log collection.
The MCP review checks filesystem snapshots and scratch phase records separately.</p>
<table aria-label="Exit status and monitor health"><thead><tr><th>Branch</th><th>Exit</th><th>Syscall attempts</th><th>IPv4 TAP</th><th>Sinkhole log</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table><p class="note">Partial indicates a failed check or data loss. Unknown means the report lacks a measurement.</p></div></section>
<section class="split"><div><h2>Findings by rule &middot; {count}</h2>
{"<ul>" + rules + "</ul>" if rules else "<p>No recorded rule counts.</p>"}</div>
<div class="baseline"><h2>Baseline</h2><p>Control events subtracted &middot; {number(report.get("total_noise_subtracted"))}</p>
<p>{baseline}</p></div></section>
{render_mcp_review(report.get("mcp_review"))}
<footer><span>Results describe this run only. Review coverage and errors before interpreting the verdict.</span><span>Offline report</span></footer>
</main></body></html>
"""
