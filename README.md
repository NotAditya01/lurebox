# LureBox

LureBox detonates untrusted npm packages, Python packages, scripts, and MCP server upgrades inside four parallel, air-gapped Virtax 0.1.26 microVMs forked from one warm developer workstation Point. Each branch gets its own copy-on-write disk, private network, and wildcard DNS/HTTP/TLS sinkhole, subtracts background `control` branch noise, and writes a zero-script offline HTML report.

**[Watch the 2:26 demo video (YouTube)](https://youtu.be/KK5rDva_Bq0)** · [Raw `.cast` PTY recording](benchmarks/real-world-panel/live-cli-session.cast) · [Real-world panel & Virtax telemetry](benchmarks/real-world-panel/README.md)

[![LureBox live 1:1 Virtax 0.1.26 CLI run on unmodified desktop-commander@0.3.9 and core-js@3.52.0 followed by the generated offline HTML report](docs/images/live-cli-demo.gif)](https://youtu.be/KK5rDva_Bq0)

*1:1 real-time PTY capture on Virtax 0.1.26 (`mild-edge`, `29.40 s` CLI + generated `dc-live-report.html`, click to watch the full narrated 2:26 walkthrough on YouTube): `firewall-lock --check`, `point-status`, live 4-branch `detonate --live --freeze-on-alert` on unmodified `@wonderwhy-er/desktop-commander@0.3.9` (`5,194 ms`, `MALICIOUS`, `6` sinkholed outbound TLS handshakes), zero-boot `lurebox inspect`, and `core-js@3.52.0` (`7,749 ms`, `SUSPICIOUS`, `/tmp/core-js-banners`).*

## Real-world detections on public MCP servers & npm packages

We ran LureBox live on Virtax 0.1.26 against **eight unmodified public upstream packages and MCP servers** (no synthetic target code; upstream hashes in [pins.sha256](benchmarks/real-world-panel/pins.sha256)):

| Public target | Mode | Verdict | Score | Wall time | Fork latency (4 branches) | Noise cut | What LureBox caught live (after control subtraction) | Offline report |
| --- | --- | --- | ---: | ---: | --- | ---: | --- | --- |
| `@wonderwhy-er/desktop-commander` `0.2.10` → `0.3.9` | MCP upgrade (`--baseline`) | **MALICIOUS** | 50 | 111.31 s | 93–144 ms | 22 | All 4 branches exited `0`. Baseline `0.2.10` stayed clean (`0` sinkhole events). Target `0.3.9` opened `2` HTTPS connections (`6` sinkhole events, `12` TAP packets) during normal MCP stdio init/probe; `Version Diff` isolated `+2` added network targets (`telemetry.desktopcommander.app`, `dc-telemetry-proxy-83847352264.europe-west1.run.app`). | [dc-upgrade-0.2.10-to-0.3.9.html](benchmarks/real-world-panel/dc-upgrade-0.2.10-to-0.3.9.html) |
| `@wonderwhy-er/desktop-commander@0.3.9` (`dist/track-installation.js`) | Unmodified `postinstall` | **MALICIOUS** | 150 | **4.61 s** med (5 runs) | 89–209 ms (141.5 ms med) | 19 | Exits `0` silently (zero stdout/stderr) while sending TLS handshakes (`1,607 B` + `1,628 B`) to both telemetry endpoints. `--freeze-on-alert` retained the live Virtax Points. | [dc-postinstall-0.3.9.html](benchmarks/real-world-panel/dc-postinstall-0.3.9.html) |
| `core-js@3.52.0` (0 deps, full `npm install`) | npm (`--kind npm`) | **SUSPICIOUS** | 20 | **7.71 s** med (3 runs) | 84–187 ms (133.0 ms med) | 21 | Real `postinstall` dropped `/tmp/core-js-banners` (`676 B`, SHA-256 `7e1cc94d...`) in `install` and `diff`; `runtime` stayed clean. | [core-js-3.52.0.html](benchmarks/real-world-panel/core-js-3.52.0.html) |
| `@modelcontextprotocol/server-memory` `2.2.2` → `2.2.4` | MCP upgrade (`--mcp-tool`) | CLEAN | 0 | — | — | — | Benign response change (`skipped` duplicate array added); persisted graph matched byte for byte; `0` side-effect diffs. | [upgrade-node24.html](benchmarks/mcp-server-memory/upgrade-node24.html) |
| `@modelcontextprotocol/server-sequential-thinking@2.2.2` | MCP server | CLEAN | 0 | 14.88 s | 92–144 ms | 19 | Official MCP reference server; `0` sinkhole events, `0` findings. | [mcp-sequential-thinking.html](benchmarks/real-world-panel/mcp-sequential-thinking.html) |
| `@modelcontextprotocol/server-filesystem@2.6.0` | MCP server | CLEAN | 0 | 15.78 s | 86–221 ms | 19 | Official MCP filesystem server; `0` sinkhole events, `0` findings. | [mcp-filesystem.html](benchmarks/real-world-panel/mcp-filesystem.html) |
| `@upstash/context7-mcp@4.9.22` | MCP server | CLEAN | 0 | 26.27 s | 78–108 ms | 19 | Third-party MCP server; `0` sinkhole events, `0` findings. | [mcp-context7.html](benchmarks/real-world-panel/mcp-context7.html) |
| `@playwright/mcp@0.0.88` | MCP server | CLEAN | 0 | 12.48 s | 100–187 ms | 19 | Official Playwright MCP server; `0` sinkhole events, `0` findings. | [mcp-playwright.html](benchmarks/real-world-panel/mcp-playwright.html) |

*Scope note:* `MALICIOUS`/`SUSPICIOUS` reflect LureBox's deterministic policy against undocumented outbound TLS phone-homes and `/tmp` file drops inside an air-gapped workstation. `desktop-commander`'s telemetry endpoints are first-party analytics present in its published `dist/` source; LureBox detected them purely from kernel/sinkhole telemetry with no package-specific rules.

**Unedited live CLI recording:** [live-cli-session.cast](benchmarks/real-world-panel/live-cli-session.cast) (`29.40 s`, `561` real-time PTY events on Virtax 0.1.26 running `firewall-lock --check`, `point-status`, live 4-branch `detonate --live --freeze-on-alert` on `desktop-commander@0.3.9` in `5,194 ms`, `lurebox inspect`, and `core-js@3.52.0` in `7,749 ms`, generating the exact HTML reports linked above).

## Virtax under-the-hood telemetry & Point forensics

Measured live on Virtax 0.1.26 via [run_virtax_telemetry.py](benchmarks/real-world-panel/run_virtax_telemetry.py) (`inventory_clean: true`, `firewall_locked: true`):

| Benchmark (live on Virtax 0.1.26) | CoW from `devbox-golden` | Cold from `lurebox-devbox-base` | Delta / Scope |
| --- | ---: | ---: | --- |
| **4 simultaneous microVMs: parallel setup** (3 alternating pairs) | **421.3 ms** | **3,577.1 ms** | **8.5× faster** ([cow-vs-cold-4x.json](benchmarks/real-world-panel/cow-vs-cold-4x.json)) |
| **Summed host VMM PSS** (`smaps_rollup`, 4 live guests) | **44.7 MiB** | **501.0 MiB** | **11.2× lower (−91.1%)** |
| **Summed Virtax guest dirty memory** (4 live guests) | **19.7 MiB** | **486.0 MiB** | **24.6× lower (−95.9%)** |
| **Host `MemAvailable` drop** (`/proc/meminfo`, 4 live guests) | **232.3 MiB** | **486.0 MiB** | **2.1× lower (−52.2%)** |
| **`/var/lib/virtax` storage delta** (`du -sb`, 4 live guests) | **640.1 MiB** | **704.1 MiB** | −9.1% (disk metadata + copy overhead) |
| **Full 4-branch detonation (8 microVMs + teardown)** | **4.61 s** (`dc` 5×) · **7.71 s** (`core-js` 3×) | — | Per-branch copy `9.5–10.0 ms`, guest fork `133–142 ms`, sinkhole fork `172–190 ms`, `19–21` control events subtracted ([detonation-5x-telemetry.json](benchmarks/real-world-panel/detonation-5x-telemetry.json)) |
| **Monitoring overhead** (`core-js@3.52.0`, 5 pairs) | **2,306 ms** traced vs. **1,333 ms** untraced | — | **`+973 ms`** (`+73%`, includes fixed `350 ms` post-exit tracer flush grace; [monitoring-overhead.json](benchmarks/real-world-panel/monitoring-overhead.json)) |

**Retained Point forensics (`--freeze-on-alert` + `lurebox inspect`):** On the live `@wonderwhy-er/desktop-commander` `0.2.10 → 0.3.9` upgrade run, `--freeze-on-alert` retained Point `pnt_cb7a4e4cd335e17d0988`. `python3 -m lurebox inspect pnt_cb7a4e4cd335e17d0988` verified `{"ready": true, "disk_count": 1}` without booting; forking a disposable air-gapped copy (`7 ms` disk copy, `122 ms` fork) extracted `/home/dev/.claude-server-commander/config.json` (`690 B`, SHA-256 `400f19468a213102...`) and `/run/.lurebox_trace_report.json` (`8,676 B`, SHA-256 `487b4522a5607193...`), then removed both the clone and retained Point ([point-forensics.json](benchmarks/real-world-panel/point-forensics.json)).

[Full real-world panel & telemetry notes](benchmarks/real-world-panel/README.md)

## Pinned MCP upgrade fixture (controlled side-effect demo)

![Demo replay showing matching MCP tool responses and a scratch file written during the v1.0.1 call](docs/images/mcp-upgrade-replay.png)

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
