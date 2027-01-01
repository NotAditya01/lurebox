# Live Virtax validation of a third-party MCP upgrade

The case ran on the prepared Virtax 0.1.26 lab using local LureBox commit `65a2d6c`. The target was the official `@modelcontextprotocol/server-memory` npm package. Artifact hashes in [pins.sha256](pins.sha256) match the package entry points and lockfiles in the independent Docker evidence. The tests used Node v24.24.0. [Node binary hashes](node24.sha256).

## Upgrade review

Each run used four isolated branches from the same initialized synthetic workstation Point. The named call was `create_relations`, with an identical synthetic relation already in each version's graph. All four workloads exited successfully and the required monitoring completed for both runs.

| Run | Tool responses | Selected branch observation differences |
| --- | --- | --- |
| [2.2.2 → 2.2.4](upgrade-node24.html) | Different | No differences in the reported filesystem, executable or sinkhole signatures |
| [2.2.2 → 2.2.2](unchanged-node24.html) | Matched | No differences in the reported signatures |

The independent Docker transcript shows the actual response data. On a duplicate relation, 2.2.2 returns an empty `relations` array. Version 2.2.4 also identifies the duplicate in `skipped`. The Virtax HTML uses the named probe's response comparison. It does not include full response bodies. The timing probe independently verified the canonical 2.2.4 response digest and persisted graph against the Docker observations.

## Cold versus prepared Point

This is a separate single-guest lifecycle benchmark on the pinned 2.2.4 case. Five pairs alternated arm order. Both arms created isolated guests with the same configured CPU count and memory. The cold setup included transferring and extracting Node 24 and the locked package, staging the MCP helper and preparing the guest user. The Point arm restored that prepared state. Both arms still launched a fresh MCP server for the call. Execution time includes reading back the graph and the guest profile.

| Median phase | Cold | Prepared Point |
| --- | ---: | ---: |
| Setup | 6.313 s | 0.264 s |
| Execution and evidence readback | 0.371 s | 1.176 s |
| Cleanup | 0.335 s | 0.305 s |
| Total guest lifecycle | 7.070 s | 1.722 s |

Each pair matched the exact MCP response digest, graph digest, CPU count, guest-visible memory, and Node version. One-time Point capture took 0.378 s, with 7.006 s for the complete one-time Point build and source cleanup. That build cost is separate from the per-guest timings. The performance comparison describes prepared-workload reuse, and does not isolate the cost of booting or include full LureBox monitoring. [Five paired trials](timing-node24.json).

The final guest, disk, network and Point inventory matched the benchmark's starting inventory. The firewall remained locked. The outer lab VM was stopped after copying this evidence.
