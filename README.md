# LureBox

LureBox checks what an MCP server does when you call a tool before and after an upgrade. It runs both versions in an isolated Virtax lab and shows whether the responses match and whether either version writes to disk.

![Demo replay showing matching MCP tool responses and a scratch file written during the v1.0.1 call](docs/images/mcp-upgrade-replay.png)

## What the upgrade changed

We called `format_release_note` with `{"subject":"demo","checks":3,"approved":true}` in both versions of a pinned demo fixture. Both calls succeeded and returned the same result. LureBox traced a new scratch-file write to the v1.0.1 tool call.

| Comparison | Tool response | Scratch-file writes |
| --- | --- | --- |
| v1.0.0 → v1.0.1 | Matched | Added during the v1.0.1 tool call |
| v1.0.0 → v1.0.0 | Matched | None observed |

We also opened a disposable copy of the retained Point, checked that the file contained the expected fixture marker, then removed both the copy and the Point. [Run the same comparison and inspect the snapshot](docs/sprint-d.md#mcp-upgrade-review).

The [sample HTML report](docs/mcp-upgrade-sample.html) presents the tool-call write using recorded results from the original fixture demo.

## Check the fixture locally

Run this from the repository root with Python 3.11 or newer. The check needs no Virtax host or third-party packages.

```sh
python -m unittest discover -s tests -p "test_mcp_upgrade_fixtures.py" -v
```

The test starts both pinned MCP servers over stdio and calls `format_release_note`. Both return `demo: 3 checks, approved.` Only v1.0.1 writes the marker in the temporary test directory. This checks the fixture itself. The [live lab procedure](docs/sprint-d.md#mcp-upgrade-review) checks whether LureBox detects and attributes that write inside a Virtax guest.

[Fixture source](fixtures/mcp-upgrade) · [Test source](tests/test_mcp_upgrade_fixtures.py)

## Live Virtax test on an upstream MCP server

We also ran LureBox on two pinned releases of the official [`@modelcontextprotocol/server-memory`](https://www.npmjs.com/package/@modelcontextprotocol/server-memory) package (`2.2.2` and `2.2.4`, Node v24.24.0) on a prepared Virtax 0.1.26 lab. Each run forked four isolated branches from the same initialized workstation Point and called `create_relations` with a relation that was already in the graph (`demo-a -[links_to]-> demo-b`).

| Comparison | Tool response | Filesystem, executable and sinkhole diffs | Offline HTML report |
| --- | --- | --- | --- |
| `2.2.2` → `2.2.4` | Different | None observed | [upgrade-node24.html](benchmarks/mcp-server-memory/upgrade-node24.html) |
| `2.2.2` → `2.2.2` (control) | Matched | None observed | [unchanged-node24.html](benchmarks/mcp-server-memory/unchanged-node24.html) |

Both runs completed all four branches with full required monitoring. On the duplicate `create_relations` call, `2.2.2` returns an empty `relations` list while `2.2.4` also reports the skipped duplicate:

| `server-memory@2.2.2` | `server-memory@2.2.4` |
| --- | --- |
| `{"content": [{"type": "text", "text": "[]"}], "structuredContent": {"relations": []}}` | `{"content": [{"type": "text", "text": "[]"}, {"type": "text", "text": "Skipped 1 relation that already exists: demo-a -[links_to]-> demo-b. It is already in the graph, so nothing was added for it."}], "structuredContent": {"relations": [], "skipped": [{"from": "demo-a", "to": "demo-b", "relationType": "links_to"}]}}` |

This difference is benign. The persisted graph file matched byte for byte across both versions and the unchanged control, and LureBox observed no version-specific filesystem, process, or sinkhole changes. The Virtax HTML reports compare response digests without embedding full response bodies; the canonical `2.2.4` duplicate payload is saved in [expected-duplicate.json](benchmarks/mcp-server-memory/expected-duplicate.json).

[Full upstream validation notes](benchmarks/mcp-server-memory/README.md) · [Package SHA-256 pins](benchmarks/mcp-server-memory/pins.sha256) · [Node binary hashes](benchmarks/mcp-server-memory/node24.sha256) · [Lab setup](benchmarks/mcp-server-memory/virtax-prepare.sh) · [Run script](benchmarks/mcp-server-memory/virtax-run.sh)

## What Virtax does

A Virtax Point saves a running developer workstation with its project checkout, shell configuration and SSH agent loaded with a synthetic key. LureBox forks four guests from that Point so the checks can run in parallel with separate disks, networks and sinkholes.

We measured Virtax reuse in two separate five-pair benchmarks on Virtax 0.1.26:

| Benchmark (5 alternating pairs) | Cold median | Prepared Point median | Scope and one-time setup cost |
| --- | ---: | ---: | --- |
| Synthetic guest lifecycle ([Sprint D](docs/sprint-d.md#virtax-lifecycle-timing)) | **2.52 s** | **0.81 s** | Equivalent synthetic evidence; excludes one-time Point capture |
| `server-memory@2.2.4` single-guest workload ([timing-node24.json](benchmarks/mcp-server-memory/timing-node24.json)) | **7.07 s** (setup 6.31 s, exec 0.37 s, cleanup 0.33 s) | **1.72 s** (setup 0.26 s, exec 1.18 s, cleanup 0.30 s) | Cold setup stages Node 24 and the locked package. One-time Point capture took **0.38 s** (**7.01 s** total build and source cleanup, reported separately). Single guest without full LureBox monitoring; every pair matched response digest, graph digest, CPU count, memory and Node version |

[Timing script](benchmarks/mcp-server-memory/virtax-mcp-timing.py) · [Try the benign package demo](docs/demo.md) · [See the architecture](#how-it-works) · [Run offline checks](#offline-checks)

## How it works

The standard lab runs local npm, Python and script workloads. It compares install and runtime activity with a control guest. An optional clock check forks from the install Point to revisit the same installed filesystem.

In an MCP upgrade review, Runtime calls the tool in the target version and Diff calls it in the baseline version. The report separates response equality from monitoring completeness. It compares selected file snapshots, executable names and sinkhole observations across whole branches. Only the demo scratch marker has phase information.

```mermaid
flowchart LR
    G["Warm devbox Point"] --> C["Control"]
    G --> I["Install"]
    G --> R["Runtime"]
    G --> D["Diff"]
    I -. optional Point .-> T["Clock child"]
    C --> A["Control subtraction and scoring"]
    I --> A
    R --> A
    D --> A
    T -.-> A
    A --> H["CLI, JSON and offline HTML"]
```

Each solid fork from the warm Point is a flat copy with a private disk copy, network and sinkhole. Only the clock child forks from the install branch.

## Try it in a prepared lab

Use a dedicated Linux host with Python 3.11+, Virtax 0.1.26, a configured local `vx` client, and a ready `devbox-golden` Point. The lab image needs the dev account, project, package runtimes, GNU timeout, tracefs and inotify support. Use synthetic canaries only. The host needs noninteractive access to the firewall tools, Virtax worker metadata, process memory statistics and tcpdump through GNU timeout.

Run from the repository root. Stop if either preflight fails. Check that the isolated sinkhole Point is provisioned before running the demo.

```sh
python -m lurebox firewall-lock --check
python -m lurebox point-status
python -m lurebox detonate pocs/clean-pkg --live --report clean.html
```

The preflight commands above check firewall rules and golden Point metadata. Detonation can apply missing host firewall rules and build a missing sinkhole from `lurebox-devbox-base`. Provision these deliberately on a lab host. The command `python -m lurebox point-status --ensure-sinkhole` checks or builds the sinkhole. The lab combines Virtax egress restrictions with host firewall rules and a separate sinkhole per guest. These controls do not establish containment against every threat.

## Read a run

- `--live` writes progress to stderr. An ANSI terminal updates fixed branch rows. Pipes, small terminals and dumb terminals get one line per change. Complete means the branch finished without a reported execution or coverage error. Check the verdict separately.
- `--report FILE` creates a self-contained HTML summary with measured guest wrapper times, exit codes, coverage, baseline counts and findings by rule. Branches overlap. Adding the bar lengths does not give total wall time. The report uses no scripts or remote assets.
- `--json` prints the structured result on stdout. `--json-out FILE` writes it to disk. Choose separate new files in existing directories for JSON and HTML. Treat the full result and terminal report as sensitive. They can include paths, process names and resource identifiers.
- `--timeout N` sets the guest workload deadline in seconds, excluding setup and evidence collection. The default is 25. A failed workload, missing required coverage or cleanup error produces exit status 1. A completed run can exit 0 with a suspicious or malicious verdict. Check both the status and the verdict.

## Branches and evidence

The standard run forks four guests in parallel from a warm developer workstation Point. Each guest gets a separate network and sinkhole. The workstation can include a project history, synthetic credential files and a running SSH agent.

| Branch | What runs |
| --- | --- |
| Control | Common runtime and Git checks to measure background activity |
| Install | The target's installation step |
| Runtime | An import, script, MCP stdio probe or supplied runtime command in a separate guest |
| Diff | Install and interactive shell startup, or the comparison version's runtime with `--baseline PATH` |

The verdict engine subtracts matching control events before scoring findings. A supplied baseline is compared with runtime and excluded from the target score. A matching control event can hide a relevant difference. A missing trigger, short deadline or unavailable dependency can also limit what runs.

**Post-install clock check.** `--time-jump` creates a fifth guest from a successful install Point. It uses its own network and sinkhole, verifies the child clock advance (14 days by default, adjustable with `--jump-days N`), then starts interactive Bash and runs Git status as dev. It reuses the installed filesystem. Advancing the wall clock does not simulate days of continuous execution.

**Retention.** `--freeze-on-alert` keeps post-workload Points for branches individually scored MALICIOUS. A combined run score can reach that threshold even if no individual branch does. `python -m lurebox inspect POINT` reads metadata without booting the Point. Retained guest memory and disks are sensitive. `--keep-vms` also leaves lab resources running for debugging.

**Coverage limits.** Guest tracefs counts openat and connect attempts in the workload tree. An entry alone cannot prove a successful read or connection. Filesystem monitoring uses selected inotify watches and before/after snapshots. The guest TAP monitor counts outbound IPv4 TCP/UDP traffic, with limits of 4,096 packets, 64 nonstandard port keys and 300 seconds. Large UDP/53 datagrams and long DNS labels are indicators only. Each sinkhole read is capped at 256 KiB plus one overflow byte and 512 complete records. Encrypted HTTPS bodies are outside the inspection scope.

CLEAN describes the evidence observed under those conditions. Missing required checks turn an otherwise clean result into INCONCLUSIVE. Positive findings can still produce SUSPICIOUS or MALICIOUS alongside errors. Guest memory and host process dirty-page statistics alone cannot establish physical RAM sharing or savings.

## Virtax 0.1.26 field notes

- **Resolver reset.** Virtax can rewrite the resolver asynchronously after attaching a network. The guest wrapper sets the branch sinkhole as DNS again just before the workload.
- **Shared identity.** Forks can inherit the same machine ID and boot history. Separate networks do not give them distinct workstation identities.
- **Depth and teardown.** The four standard guests ran at copy-on-write depth one in the recorded trials. The clock child adds a layer. Cleanup runs concurrently across branches and uses forced stop with a wait before removal to avoid the default grace delay. Temporary Points are released after branch cleanup.
- **Timing.** Guest wrapper time includes tracer startup and shutdown. Total wall time also includes forks and cleanup. Neither measurement isolates application CPU time.

## Recorded Sprint B results

These measurements predate the live and HTML presentation changes. They describe one lab and the pinned inputs.

| Check | Observed result |
| --- | --- |
| [Sequential clean fixture trials](benchmarks/sprint-b/trials.jsonl) | 100/100 passed. Median 5,662.5 ms, nearest-rank p95 5,990 ms including cleanup |
| [Pinned package validation](benchmarks/sprint-b/packages-run.json) | 12/12 completed with CLEAN and score 0. Six npm and six Python packages |
| [Docker compatibility](benchmarks/sprint-b/packages-run.json) | 6/6 npm install and import checks passed |
| [Clock observation](benchmarks/sprint-b/clock.json) | Child file age exceeded the parent's by 1,209,600 seconds. Observed host shift 0.0 seconds |

The Docker comparison times individual workload steps in a disposable container. LureBox times a full multi-guest run. These timings cover different operations. The checks do not compare detection rates or establish a universal false-positive rate. See the [Sprint B procedure](docs/sprint-b.md) for versions, pass criteria and reproduction commands.

## Offline checks

The presentation tests use synthetic reports. The branch tests use mocked Virtax and monitoring calls.

```sh
python -m unittest discover -s tests -v
python -m unittest -q test_demo_report test_synthetic_counts
```
