# Sprint B lab reproduction

Run from the repository root with Python 3.11+ and a fresh output path per command. Keep the checked-in measurements unchanged. The measured Linux lab used Node v22.24.0 and npm 10.9.9 in both environments, with Python 3.11.2 and pip 23.0.1 in the guest.

## Package compatibility

Only the first command needs internet access. Run it on a separate acquisition machine with the trusted [manifest](../benchmarks/sprint-b/manifest.json). It fetches official HTTPS artifacts, checks each SHA256 before npm extraction, and executes no package code. Transfer the resulting directory intact to the isolated lab.

```sh
python scripts/prepare_packages.py inputs
python -m scripts.validate_packages inputs --dry-run
python -m scripts.validate_packages inputs --out compatibility.json --docker
```

The lab needs the existing locked firewall, ready devbox-golden and sinkhole-golden Points, and exclusive use of the Virtax inventory. The optional `--docker` comparison covers npm packages only and requires a local `node:22-bookworm-slim` image. The npm runtime command checks Node v22.24.0 and npm 10.9.9 in the guest and Docker. Use `--npm-version` to change the npm pin. Use repeated `--only chalk --only requests` for a pilot. Without a filter all twelve packages are required.

The harness verifies the extracted npm files against the pinned archives and checks every wheel. Only the package folder enters the guest. Install and runtime use separate guests, so runtime repeats setup. Python installs the entire wheel set offline into a temporary project directory and verifies the local distribution version and import location. npm imports by name and checks the resolved path and version.

Docker runs the same npm install and import steps in one disposable nonroot container per npm package with a read-only input mount and networking disabled. Its step times exclude container startup. LureBox wall time includes four branches, tracing and cleanup. These measure different costs. Docker provides a workload compatibility check only.

The [recorded package run](../benchmarks/sprint-b/packages-run.json) completed **12/12 benign packages** in LureBox. Each received a CLEAN verdict with risk score 0. Docker passed **6/6 npm** install and import checks. Compatibility means the workload completed with the required coverage. CLEAN is a separate verdict. These results apply only to the pinned versions and workloads and cannot establish a universal false-positive rate.

JSON is checkpointed after each case. Check `complete`, case status, branch exits, coverage and verdict separately. A case can retain `completed` status and still fail the benign suite. Exit 0 requires every case to complete with a CLEAN verdict, zero score and no finding rules. Exit 1 indicates a failed check and exit 2 an aborted run.

## Clean fixture trials

The [original trials](../benchmarks/sprint-b/trials.jsonl) used base revision `26e0d05`. **100/100 passed** with a median wall time of **5,662.5 ms** and a nearest-rank p95 of **5,990 ms** (95th smallest time).

Run from the current checkout with zero Virtax networks and the same lab prerequisites. The trial command requires no Git executable or revision metadata.

```sh
python -m scripts.repeat_clean --runs 100 --out clean-trials.jsonl
```

The default is 100 sequential trials. Each trial writes one flushed JSON line. Passing requires unchanged machine, disk, Point and network IDs, CLEAN, zero score and errors, four zero exits, four depth-one guests and zero TAP drops. Failed trials are recorded and the run continues unless inventory drifts or the firewall check fails. Exit 1 means at least one failed trial. Exit 2 indicates an abort.

## Clock proof

An inert Python install.py wrote a Unix timestamp text file inside the guest project. Immediately after the child checks, an external observer used vx.exec to read its age in both the install parent and the time-jump child. The [recorded result](../benchmarks/sprint-b/clock.json) shows 4 seconds in the parent and 1,209,604 seconds in the child, a difference of 1,209,600 seconds. Host clock shift was 0.0 seconds and no alert fired. This was a separate observation from the clean trials.
