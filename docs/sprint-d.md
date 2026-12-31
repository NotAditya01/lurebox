# Sprint D lab reproduction

Run from the repository root in the [prepared Linux lab](../README.md#try-it-in-a-prepared-lab), with a configured local Virtax client, a locked firewall and ready devbox and sinkhole Points. Check the prerequisites before running, and use new output paths. Keep the full JSON and Point receipt private.

## MCP upgrade review

```sh
private=$(mktemp -d) || exit 1
python -m lurebox firewall-lock --check > "$private/firewall.json" || exit 1
python -m lurebox point-status > "$private/points.json" || exit 1
python -m lurebox detonate fixtures/mcp-upgrade/v1.0.1 \
  --kind mcp --baseline fixtures/mcp-upgrade/v1.0.0 \
  --mcp-tool format_release_note \
  --mcp-arguments '{"subject":"demo","checks":3,"approved":true}' \
  --live --json --report mcp-upgrade.html > "$private/mcp-upgrade.json"
```

Runtime calls the named tool in v1.0.1. Diff calls it in v1.0.0 using the same arguments. Open the HTML locally and check the exit codes, coverage and **MCP upgrade review** section. The expected complete review shows matching tool results, no scratch writes in control, install or baseline, and an added scratch write in **Tool call**. The section uses fixed labels for the three phases. Unknown indicates unavailable comparison evidence. This outcome was verified live on Virtax 0.1.26. Both calls succeeded with no workload or monitoring errors.

For the unchanged control, run the same command with `fixtures/mcp-upgrade/v1.0.0` as both the target and the baseline. Use new JSON and HTML output paths. Both calls should return the same result and the report should show no scratch write.

Two verified successful calls can complete a review even when their results differ. A mismatch alone adds no risk or error. Optional demo retention still requires matching results and the isolated fixture write. Missing call evidence, incomplete monitoring or a scratch write in control makes the review inconclusive and sets the overall verdict to INCONCLUSIVE. **General behavior verdict** preserves the standard behavior checks and findings.

In JSON, `mcp_review.calls_succeeded` records verified success for both calls, false for a nonzero exit and null for missing proof. `result_match` is null unless both results were verified. `telemetry_complete` covers the required branch monitors and scratch phase records independently of equality.

`mcp_review.branch_observations` compares Runtime and Diff before control subtraction. Each row counts distinct signatures seen only on the target or only on the baseline. Zero means no difference observed for that row. Both named deltas require verified calls, required evidence from all four branches, full ordered scratch markers in Runtime and Diff, and a quiet scratch control. An aborted helper can leave only a prefix, such as the startup marker when the named tool is unavailable. The existing `version_diff` summarizes control-adjusted evidence separately. HTML monitor badges summarize the syscall, TAP and sinkhole monitors.

File signatures use the path and recorded content hash and mode for creations, modifications and deletions. Different states of the same path can count on both sides. Snapshots cover selected locations and can miss temporary changes or unreadable files. Executable names and sinkhole signatures describe the entire branch, including startup and shutdown. Root DNS queries and TLS records without SNI count as observed signatures. DNS errors share one signature per branch because peer and query details are unavailable. Counts omit repeated signatures. They establish neither tool causation nor syscall success and add no risk score. Only the fixture marker has phase observations.

### Retain and inspect the demo Point

For the closing clip, add `--retain-demo-snapshot` to the detonation command. If you already ran the demo, use a new private directory and HTML filename for the retained run. Retention requires the pinned fixtures and arguments and a locked lab. The JSON records a successful capture in `demo_snapshot` with `point_id` and `expires_at` in UTC. Use the same local account and Virtax endpoint throughout. Run the receipt commands in Bash with the same `private` directory variable.

```sh
point=$(python -c 'import json, sys; print(json.load(sys.stdin)["demo_snapshot"]["point_id"])' \
  < "$private/mcp-upgrade.json") || exit 1
python -m lurebox demo-snapshot show "$point"
python -m lurebox demo-snapshot remove "$point"
```

`show` verifies the marker in a disposable isolated copy and prints `lurebox mcp upgrade fixture` on success. One demo Point can be retained per local account and Virtax API endpoint. The inspection window expires after one hour. Use `remove` to release the Point and its retention slot even after expiry.

## Virtax lifecycle timing

Use a dedicated single-node Linux Virtax lab with the existing firewall lock, a trusted local base disk, exclusive access to the Virtax inventory and zero existing Virtax networks. The base disk needs Python 3 and `/bin/sleep`.

```sh
python -m scripts.compare_virtax_timing --out virtax-timing.json --pairs 5 --base-disk lurebox-devbox-base
```

The command defaults to five pairs and the `lurebox-devbox-base` disk. Each alternating pair measures one guest lifecycle per arm using the same synthetic workload. The cold arm boots and initializes a fresh guest. The Point arm restores an initialized Point whose preparation and capture are timed separately. The report compares the artifact and observed guest CPU count, memory and Python version before summarizing setup, execution, cleanup and total times. It also checks final inventory and firewall status.

The live run on Virtax 0.1.26 matched evidence and guest profiles in all five pairs.

| Phase | Cold median | Initialized Point median |
| --- | ---: | ---: |
| Setup | 2,128.22 ms | 263.61 ms |
| Execution | 90.25 ms | 286.88 ms |
| Cleanup | 302.52 ms | 267.73 ms |
| Total lifecycle | 2,523.92 ms | 810.66 ms |

The one-time Point capture took 176.69 ms and is outside the per-trial totals. The total row is the median of per-trial totals. Restored guests spent longer in execution, and the setup savings drove the 3.1x total speedup on this workload.

The [recorded Sprint B trials](sprint-b.md) describe a separate workload and lab run.

## Offline checks

From the repository root, run these checks for the pinned fixtures, MCP comparison, report rendering, demo retention and timing harness.

```sh
python -m unittest discover -s tests -p "test_mcp*.py" -v
python -m unittest discover -s tests -p "test_demo_snapshot.py" -v
python -m unittest discover -s tests -p "test_virtax_timing.py" -v
python -m unittest discover -s tests -p "test_presentation.py" -v
```
