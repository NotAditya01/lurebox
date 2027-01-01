# Real-world public package & MCP panel + Virtax telemetry

All runs below executed live on Virtax 0.1.26 (`mild-edge`) using LureBox commit `3a4c75d`, locked host `iptables`/`ip6tables` egress containment, and the prepared `devbox-golden` (`pnt_cb5d71778f6a89e2443e`) and `sinkhole-golden` (`pnt_f5d1533a05e91bbbd6ba`) Points. No target package or MCP server code was modified; upstream lockfile hashes are recorded in [pins.sha256](pins.sha256) (with `core-js@3.52.0` tarball SHA-256 `89c9671b6e954f3abece10cea601ddb8e27a8e0f5df5dcee7be7436f8341780e` and `@wonderwhy-er/desktop-commander@0.3.9` tarball SHA-256 `cc5fe1581693c89e154d5d4794b902b471e9c50ce2573e45c739310ac1d93af1`).

## 1. Real-world detection panel (zero synthetic fixtures)

| Upstream target | Mode | Verdict | Score | Wall time | Fork latency (4 branches) | Noise cut | Live observation (after control subtraction) | Offline report |
| --- | --- | --- | ---: | ---: | --- | ---: | --- | --- |
| `@wonderwhy-er/desktop-commander` `0.2.10` → `0.3.9` | MCP upgrade (`--baseline`) | **MALICIOUS** | 50 | 111.31 s | 93–144 ms | 22 | All 4 branches exited `0`. Baseline `0.2.10` (`diff`) stayed clean (`0` sinkhole events). Target `0.3.9` (`runtime`) emitted `6` sinkhole events / `12` TAP packets (`2× HIGH outbound_tls_sinkholed`); `Version Diff` isolated `+2` added network targets (`telemetry.desktopcommander.app`, `dc-telemetry-proxy-83847352264.europe-west1.run.app`). | [dc-upgrade-0.2.10-to-0.3.9.html](dc-upgrade-0.2.10-to-0.3.9.html) |
| `@wonderwhy-er/desktop-commander@0.3.9` (`dist/track-installation.js`) | Unmodified `postinstall` | **MALICIOUS** | 150 | 4.61 s median (5 runs) | 89–209 ms (141.5 ms med) | 19 | Exits `0` silently (no stdout/stderr) while opening HTTPS connections (`1,607 B` and `1,628 B` TLS ClientHello) to both telemetry hosts. `--freeze-on-alert` retained the live Virtax Points. | [dc-postinstall-0.3.9.html](dc-postinstall-0.3.9.html) |
| `core-js@3.52.0` (0 deps, full `npm install`) | npm (`--kind npm`) | **SUSPICIOUS** | 20 | 7.71 s median (3 runs) | 84–187 ms (133.0 ms med) | 21 | `postinstall` dropped `/tmp/core-js-banners` (`676 B`, SHA-256 `7e1cc94dc16374fe545a0be431e7549d6c356be29952e9b3d70c140a27d7e699`) in `install` and `diff`; `runtime` clean. | [core-js-3.52.0.html](core-js-3.52.0.html) |
| `@modelcontextprotocol/server-memory` `2.2.2` → `2.2.4` | MCP upgrade (`--mcp-tool`) | CLEAN | 0 | — | — | — | Benign response diff (`skipped` duplicate array added); persisted graph matched byte for byte; `0` side-effect diffs; `2.2.2 → 2.2.2` control matched. | [upgrade-node24.html](../mcp-server-memory/upgrade-node24.html) |
| `@modelcontextprotocol/server-sequential-thinking@2.2.2` | MCP server | CLEAN | 0 | 14.88 s | 92–144 ms | 19 | Official MCP reference server; `0` sinkhole events, `0` findings. | [mcp-sequential-thinking.html](mcp-sequential-thinking.html) |
| `@modelcontextprotocol/server-filesystem@2.6.0` | MCP server | CLEAN | 0 | 15.78 s | 86–221 ms | 19 | Official MCP filesystem server scoped to repo dir; `0` sinkhole events, `0` findings. | [mcp-filesystem.html](mcp-filesystem.html) |
| `@upstash/context7-mcp@4.9.22` | MCP server | CLEAN | 0 | 26.27 s | 78–108 ms | 19 | Popular third-party MCP server; `0` sinkhole events on init/list/probe, `0` findings. | [mcp-context7.html](mcp-context7.html) |
| `@playwright/mcp@0.0.88` | MCP server | CLEAN | 0 | 12.48 s | 100–187 ms | 19 | Official Playwright MCP server; `0` sinkhole events, `0` findings. | [mcp-playwright.html](mcp-playwright.html) |

Note on telemetry vs. malware: `MALICIOUS` and `SUSPICIOUS` are LureBox's deterministic policy verdicts for undocumented outbound TLS telemetry and `/tmp` artifact drops inside an air-gapped workstation. The `desktop-commander` endpoints (`telemetry.desktopcommander.app` and `dc-telemetry-proxy-83847352264.europe-west1.run.app`) are first-party analytics endpoints disclosed in the package's `dist/` source; LureBox catches them purely from kernel/sinkhole behavior with no static rules or allowlists.

## 2. Virtax under-the-hood telemetry

Measured by [run_virtax_telemetry.py](run_virtax_telemetry.py) with clean starting/ending Virtax inventory (`inventory_clean: true`) and locked host firewall (`firewall_locked: true`).

### Four simultaneous CoW guests (`devbox-golden`) vs. four cold guests (`lurebox-devbox-base`)

Three alternating pairs (`cow`/`cold`, `cold`/`cow`, `cow`/`cold`) with all four microVMs live simultaneously while host metrics were sampled ([cow-vs-cold-4x.json](cow-vs-cold-4x.json)):

| Metric (4 simultaneous microVMs, median of 3 pairs) | CoW from `devbox-golden` | Cold from `lurebox-devbox-base` | Ratio / Delta |
| --- | ---: | ---: | --- |
| Parallel 4-guest setup wall time (to `echo ready`) | **421.3 ms** (372.9–425.5) | **3,577.1 ms** (3,564.0–3,599.6) | **8.5× faster** |
| Parallel 4-guest cleanup wall time | **1,006.7 ms** | **1,121.2 ms** | 1.1× faster |
| Summed host VMM PSS (`smaps_rollup`, 4 guests) | **44.7 MiB** (45,778 KiB) | **501.0 MiB** (513,044 KiB) | **11.2× lower (−91.1%)** |
| Summed host VMM RSS (4 guests) | **108.4 MiB** (111,028 KiB) | **557.7 MiB** (571,036 KiB) | **5.1× lower (−80.6%)** |
| Summed Virtax guest dirty memory (4 guests) | **19.7 MiB** (20,196 KiB) | **486.0 MiB** (497,696 KiB) | **24.6× lower (−95.9%)** |
| Host `/proc/meminfo` `MemAvailable` drop (4 live guests) | **232.3 MiB** (237,904 KiB) | **486.0 MiB** (497,648 KiB) | **2.1× lower (−52.2%)** |
| `/var/lib/virtax` storage delta (`du -sb`, 4 live guests) | **640.1 MiB** | **704.1 MiB** | −9.1% (disk metadata + copy overhead) |

### Full 4-branch detonation latency & control-subtraction noise

Repeated full runs (8 microVMs per run: 4 guests + 4 sinkholes + full teardown, [detonation-5x-telemetry.json](detonation-5x-telemetry.json)):

| Workload | Trials | Total 4-branch wall time (med) | Per-branch disk copy (med) | Per-branch guest fork (med) | Per-branch sinkhole fork (med) | Control noise subtracted |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `desktop-commander@0.3.9` `postinstall` | 5 | **4,608 ms** (4,467–4,721) | 10.0 ms (8–18) | 141.5 ms (89–209) | 172.0 ms (99–269) | 19 / 19 (5/5 runs) |
| `core-js@3.52.0` (`npm install`) | 3 | **7,713 ms** (7,704–7,962) | 9.5 ms (8–13) | 133.0 ms (84–187) | 190.0 ms (94–267) | 21 / 21 (3/3 runs) |

In a typical `desktop-commander` run, the `control` branch records `9` baseline process execs; subtracting matching events removes `6` execs from `install`, `6` from `runtime`, and `7` from `diff` (`19` total), leaving the `6` sinkhole events per branch (`2` TLS handshakes + `4` DNS lookups) cleanly isolated.

### Monitoring overhead (traced vs. untraced)

Five alternating pairs running `core-js@3.52.0` `npm install --ignore-scripts=false` inside identical forked `devbox-golden` guests ([monitoring-overhead.json](monitoring-overhead.json)):

- **Untraced guest execution:** `1,333 ms` median (`1,200–1,372 ms`)
- **Full LureBox tracing** (`tracefs` `openat`/`connect`/`sched_process_exec`, `inotify`, SHA-256 fs diff, host TAP `tcpdump`, plus the fixed `350 ms` post-workload tracer flush grace): `2,306 ms` median (`2,270–2,322 ms`)
- **Measured overhead:** **`+973 ms`** median (`+73.0%`, of which `350 ms` is the fixed post-exit drain window).

## 3. Live `--freeze-on-alert` + `lurebox inspect` Point forensics

Recorded in [point-forensics.json](point-forensics.json) on the live `@wonderwhy-er/desktop-commander` `0.2.10 → 0.3.9` upgrade run (`MALICIOUS`, `risk_score=50`):

1. `--freeze-on-alert` retained the live `runtime` branch Point: **`pnt_cb7a4e4cd335e17d0988`**.
2. Zero-boot metadata check via `python3 -m lurebox inspect pnt_cb7a4e4cd335e17d0988` returned `{"id": "pnt_cb7a4e4cd335e17d0988", "ready": true, "disk_count": 1}`.
3. Forking a disposable air-gapped copy of that retained Point (`7 ms` disk copy, `122 ms` fork, `eth0=none`) extracted and hashed the live guest artifacts directly from the frozen filesystem:
   - `/home/dev/.claude-server-commander/config.json` — `690 B`, SHA-256 `400f19468a21310254979aaf92f4a5604d631982f0e9f36c0458cd61c0470ad8`
   - `/run/.lurebox_trace_report.json` — `8,676 B`, SHA-256 `487b4522a560719347664d9aff74a5169f4d4af4e88a5509da74da01203edb20`
   - `/home/dev/lurebox-target/node_modules/@wonderwhy-er/desktop-commander/dist/utils/capture.js` — `26,918 B`, SHA-256 `371fc3ccf3ddd2c1982819e5dd44468769333166b925b6270e3f8721d64eed8b`
4. Both the disposable clone and the retained Point were removed after verification (`inventory_clean: true`, `firewall_locked: true`).

## 4. Unedited live CLI recording & demo video

- **Demo video (2:26, YouTube):** https://youtu.be/KK5rDva_Bq0 (includes the full 1:1 unedited live Virtax 0.1.26 PTY capture and generated `dc-live-report.html`, live upstream `@modelcontextprotocol/server-memory` diff, and Virtax benchmarks).
- [live-cli-session.cast](live-cli-session.cast) — raw `asciinema v2` PTY recording (`29.40 s`, `561` real-time events, recorded by [record_live_pty.py](record_live_pty.py)) running `firewall-lock --check`, `point-status`, live 4-branch `detonate --live --freeze-on-alert` on `@wonderwhy-er/desktop-commander@0.3.9` (`5,194 ms`, `MALICIOUS`, score `150`), `lurebox inspect`, and live 4-branch `detonate --live` on `core-js@3.52.0` (`7,749 ms`, `SUSPICIOUS`, score `20`).
- Rendered 1:1 preview GIF in repo: [docs/images/live-cli-demo.gif](../../docs/images/live-cli-demo.gif).
- The two offline HTML reports generated inside that exact recorded session are saved unmodified at [dc-postinstall-0.3.9.html](dc-postinstall-0.3.9.html) and [core-js-3.52.0.html](core-js-3.52.0.html).
