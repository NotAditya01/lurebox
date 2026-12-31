# Benign LureBox demo

Use the [prepared Linux lab](../README.md#try-it-in-a-prepared-lab) with both golden Points ready. Run from the repository root. Use a fresh shell and new HTML filenames. The commands create a private directory for full results. Stop if a preflight check fails.

```sh
private=$(mktemp -d) || exit 1
python -m lurebox firewall-lock --check > "$private/firewall.json" || exit 1
python -m lurebox point-status > "$private/points.json" || exit 1
python -m lurebox detonate pocs/clean-pkg --live --json --report clean.html > "$private/clean.json"
```

Watch control, install, runtime and diff on stderr. The terminal updates each row as the guest moves through setup, execution and collection. Redirected stderr gives a line log. The private JSON files can contain identifiers and local paths. Keep them off screen.

Open `clean.html` locally. Check the error count, four exit codes and monitor coverage before reading the verdict. The longest measured guest wrapper call fills its bar. The branches run concurrently, and total wall time includes provisioning and cleanup. Print from the browser for a paper copy.

For a separate clock demonstration, run

```sh
python -m lurebox detonate pocs/clean-pkg --time-jump --live --json --report clock-demo.html > "$private/clock.json"
```

The fifth row waits for the install Point. The child checks shell startup and Git status after advancing its own clock. Look for the measured clock change in the baseline section. This demo uses the clean npm fixture. The [recorded Python timestamp check](sprint-b.md#clock-proof) used a separate observer.

If a check fails, keep the error status with the report. Unknown means a measurement was unavailable. A completed branch can still have findings. Avoid sharing the full terminal log or JSON as a public summary.

## MCP upgrade closing clip

Follow the [pinned MCP upgrade procedure](sprint-d.md#mcp-upgrade-review) with optional demo Point retention enabled. Keep the full JSON and receipt off screen.

1. Show the v1.0.0 → v1.0.1 upgrade and the live control, install, runtime and diff rows.
2. Open the offline HTML at **MCP upgrade review**. On a complete run, show matching tool results, no writes in control, install or baseline, and **Tool call** as the added write phase.
3. Run the snapshot check with the Point ID out of frame. Show the fixed output `lurebox mcp upgrade fixture`, then remove the demo Point and show the confirmation.

Record these shots after a successful live lab run. The [Virtax lifecycle timing procedure](sprint-d.md#virtax-lifecycle-timing) records the separate live comparison and its phase breakdown.
