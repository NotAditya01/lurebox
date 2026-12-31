# LureBox

LureBox reviews what changes at runtime when you upgrade an MCP server. It also runs local npm, Python and script workloads in an isolated Virtax lab. It compares activity during install and runtime with a control guest. The CLI can show branch progress as it happens and write a static HTML summary that opens offline.

[Benign demo](docs/demo.md) / [Sprint D MCP review and timing procedure](docs/sprint-d.md) / [Sprint B measurements](docs/sprint-b.md) / [Package results](benchmarks/sprint-b/packages-run.json) / [Trial data](benchmarks/sprint-b/trials.jsonl)

## Live Virtax results

- **MCP upgrade.** Both pinned versions of `format_release_note` returned the same result for the same typed inputs. Only v1.0.1 wrote a scratch file, and the review attributed it to the tool call. The unchanged v1.0.0 comparison recorded no scratch write.
- **Initialized Point vs. cold boot.** Median guest lifecycle time was **0.81 s from a Point vs. 2.52 s cold** across five paired runs (3.1x speedup for this fixture). Both arms produced equivalent evidence. Setup, execution, cleanup and one-time Point capture are reported separately.
- **Snapshot inspection.** A disposable copy of the retained Point contained the expected fixture marker. The copy and the retained Point were removed after inspection.

[Reproduce the MCP review and snapshot check](docs/sprint-d.md#mcp-upgrade-review) / [See the lifecycle timing breakdown](docs/sprint-d.md#virtax-lifecycle-timing)

## How it works

Virtax Points preserve a running workstation, including its project checkout, shell configuration and live SSH agent with a synthetic key. LureBox can start four independent checks from that same state without rebuilding the environment for each one. A second Point lets the clock check revisit the exact installed state.

The live CLI follows each branch from network creation through evidence collection. The offline report puts the verdict alongside measured timings, monitor gaps and rule counts. The [benign suite](docs/sprint-b.md) checks workload compatibility and verdicts separately.

The MCP upgrade review runs the same named tool with the same typed JSON arguments in two versions. The offline report summarizes result equality and write phases. The pinned demo can also retain one short-lived Virtax Point for a follow-up check. [Run the MCP upgrade demo](docs/sprint-d.md#mcp-upgrade-review).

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
