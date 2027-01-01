#!/usr/bin/env python3
"""Collect verified Virtax under-the-hood engineering telemetry for LureBox."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import shlex
import statistics
import subprocess
import sys
import time
import uuid
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path.home() / "lurebox-final"))

from lurebox.firewall import verify_firewall_locked
from lurebox.guest_tracer import GUEST_TRACER_SCRIPT, TRACER_READY_PATH, TRACER_REMOTE_PATH, TRACER_REPORT_PATH
from lurebox.orchestrator import detonate, pack_target_tar_gz
from lurebox.traffic import GuestTraffic
from lurebox.vx import VirtaxClient

OUT = Path.home() / "lurebox-panel" / "telemetry"
OUT.mkdir(parents=True, exist_ok=True)


def list_ids(vx: VirtaxClient, kind: str) -> set[str]:
    data = vx.run_vx_json([kind, "list"])
    if isinstance(data, dict):
        data = data.get(kind + "s", data.get("items", []))
    return {row["id"] for row in data if isinstance(row, dict) and "id" in row}


def inventory(vx: VirtaxClient) -> dict[str, set[str]]:
    return {k: list_ids(vx, k) for k in ("machine", "disk", "network", "point")}


def mem_available_kib() -> int:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1])
    return 0


def virtax_disk_bytes() -> int | None:
    try:
        res = subprocess.run(["du", "-sb", "/var/lib/virtax"], capture_output=True, text=True, timeout=15)
        if res.returncode == 0:
            return int(res.stdout.split()[0])
    except Exception:
        pass
    return None


def stats(vals: list[float]) -> dict[str, float]:
    return {
        "min": round(min(vals), 2),
        "median": round(statistics.median(vals), 2),
        "max": round(max(vals), 2),
    }


def raw_branch_events(b: dict) -> dict[str, int]:
    tr = b.get("trace") or {}
    fs = tr.get("fs_diff") or {}
    return {
        "execs": len(tr.get("execs") or []),
        "vfs_events": len(tr.get("vfs_events") or []),
        "fs_created": len(fs.get("created") or []),
        "fs_modified": len(fs.get("modified") or []),
        "sinkhole_events": len(b.get("sinkhole_events") or []),
        "openat_attempts": int((tr.get("syscall_counts") or {}).get("openat", 0)),
        "connect_attempts": int((tr.get("syscall_counts") or {}).get("connect", 0)),
    }


def run_detonation_benchmarks(vx: VirtaxClient) -> dict:
    print("[1/4] Running 5x desktop-commander postinstall + 3x core-js 4-branch detonations...", flush=True)
    results = {}
    targets = [
        ("desktop-commander-postinstall", str(Path.home() / "lurebox-panel/work/dc-raw/dist/track-installation.js"), "script", 5),
        ("core-js-3.52.0", str(Path.home() / "lurebox-panel/work/core-js"), "npm", 3),
    ]
    for label, path, kind, n in targets:
        runs = []
        for i in range(n):
            rep = detonate(target_path=path, kind=kind, vx=vx)
            per_branch = {}
            for bn, b in rep["branches"].items():
                ht = b.get("host_telemetry") or {}
                per_branch[bn] = {
                    "disk_copy_ms": b["disk_copy_ms"],
                    "fork_ms": b["fork_ms"],
                    "sinkhole_fork_ms": b["sinkhole_fork_ms"],
                    "exec_duration_ms": b["exec_duration_ms"],
                    "exec_returncode": b["exec_returncode"],
                    "cow_depth": ht.get("cow_depth"),
                    "vmm_rss_kib": ht.get("vmm_rss_kib"),
                    "vmm_pss_kib": ht.get("vmm_pss_kib"),
                    "vmm_private_dirty_kib": ht.get("vmm_private_dirty_kib"),
                    "virtax_mem_rss_kib": ht.get("virtax_mem_rss_kib"),
                    "virtax_mem_dirty_kib": ht.get("virtax_mem_dirty_kib"),
                    "raw_events": raw_branch_events(b),
                    "noise_subtracted": rep.get("noise_subtracted_by_branch", {}).get(bn, 0),
                }
            runs.append({
                "trial": i + 1,
                "verdict": rep["verdict"],
                "risk_score": rep["risk_score"],
                "total_wall_ms": rep["meta"]["total_wall_ms"],
                "total_noise_subtracted": rep["total_noise_subtracted"],
                "findings_count": len(rep["findings"]),
                "errors": rep["errors"],
                "branches": per_branch,
            })
            print(f"  {label} #{i+1}: {rep['verdict']} score={rep['risk_score']} wall={rep['meta']['total_wall_ms']}ms noise={rep['total_noise_subtracted']}", flush=True)
        all_forks = [b["fork_ms"] for r in runs for b in r["branches"].values()]
        all_copies = [b["disk_copy_ms"] for r in runs for b in r["branches"].values()]
        all_sink_forks = [b["sinkhole_fork_ms"] for r in runs for b in r["branches"].values()]
        walls = [r["total_wall_ms"] for r in runs]
        noises = [r["total_noise_subtracted"] for r in runs]
        results[label] = {
            "runs": runs,
            "summary": {
                "trials": n,
                "total_wall_ms": stats(walls),
                "per_branch_disk_copy_ms": stats(all_copies),
                "per_branch_guest_fork_ms": stats(all_forks),
                "per_branch_sinkhole_fork_ms": stats(all_sink_forks),
                "total_noise_subtracted": stats(noises),
                "all_verdicts": [r["verdict"] for r in runs],
            },
        }
    (OUT / "detonation-5x-telemetry.json").write_text(json.dumps(results, indent=2) + "\n")
    return results


def run_cow_vs_cold_4x(vx: VirtaxClient) -> dict:
    print("[2/4] Running 3 alternating pairs of 4-guest CoW vs 4-guest Cold Virtax...", flush=True)
    golden_pt = vx.find_point("devbox-golden")
    golden_disk = golden_pt["disks"][0]["disk"]
    base_disks = [d for d in (vx.run_vx_json(["disk", "list"]).get("disks", []) if isinstance(vx.run_vx_json(["disk", "list"]), dict) else vx.run_vx_json(["disk", "list"])) if d.get("name") == "lurebox-devbox-base"]
    if not base_disks:
        raise RuntimeError("lurebox-devbox-base disk not found")
    cold_base_disk = base_disks[0]["id"]

    def run_arm(arm: str, pair_idx: int) -> dict:
        tag = f"lb-bench-{arm}-{pair_idx}-{uuid.uuid4().hex[:5]}"
        mem_before = mem_available_kib()
        disk_before = virtax_disk_bytes()
        t0 = time.monotonic()
        with ExitStack() as stack:
            def launch_one(i: int) -> dict:
                octet = 90 + i
                cidr = f"10.70.{octet}.0/24"
                ip = f"10.70.{octet}.10"
                net_id = vx.create_network(f"{tag}-n{i}", cidr)
                stack.callback(vx.remove_network, net_id)
                d_src = golden_disk if arm == "cow" else cold_base_disk
                dsk_id, copy_ms = vx.copy_disk(d_src, f"{tag}-d{i}")
                if arm == "cow":
                    mch_id, boot_ms = vx.create_machine_from_point(
                        disk_id=dsk_id, point_id=golden_pt["id"], name=f"{tag}-m{i}",
                        net_id=net_id, ip=ip, egress="eth0=none",
                    )
                else:
                    mch_id, boot_ms = vx.create_machine(
                        disk_id=dsk_id, name=f"{tag}-m{i}", net_id=net_id, ip=ip,
                        egress="eth0=none", cpus=2, memory="1G",
                        command=["/bin/sleep"], args=["infinity"],
                    )
                stack.callback(vx.stop_and_remove_machine, mch_id)
                # Confirm guest is responsive
                r = vx.exec(mch_id, ["/bin/sh", "-c", "echo ready"], user="root", timeout=20)
                if r.returncode != 0:
                    raise RuntimeError(f"{arm} guest {i} not ready: {r.stderr}")
                return {"idx": i, "machine_id": mch_id, "copy_ms": copy_ms, "boot_ms": boot_ms, "ready_exec_ms": r.duration_ms}

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                guests = list(pool.map(launch_one, range(4)))
            setup_wall_ms = round((time.monotonic() - t0) * 1000, 2)
            # Sample host memory & telemetry while all 4 guests are simultaneously live
            time.sleep(0.3)
            tels = [asdict(vx.read_host_telemetry(g["machine_id"])) for g in guests]
            mem_live = mem_available_kib()
            disk_live = virtax_disk_bytes()
            t_clean = time.monotonic()
        cleanup_wall_ms = round((time.monotonic() - t_clean) * 1000, 2)
        sum_rss = sum(t.get("vmm_rss_kib") or 0 for t in tels)
        sum_pss = sum(t.get("vmm_pss_kib") or 0 for t in tels)
        sum_dirty = sum(t.get("vmm_private_dirty_kib") or 0 for t in tels)
        sum_v_rss = sum(t.get("virtax_mem_rss_kib") or 0 for t in tels)
        sum_v_dirty = sum(t.get("virtax_mem_dirty_kib") or 0 for t in tels)
        return {
            "arm": arm,
            "setup_wall_ms": setup_wall_ms,
            "cleanup_wall_ms": cleanup_wall_ms,
            "mem_available_delta_kib": max(0, mem_before - mem_live),
            "virtax_disk_delta_bytes": (disk_live - disk_before) if (disk_live is not None and disk_before is not None) else None,
            "sum_vmm_rss_kib": sum_rss,
            "sum_vmm_pss_kib": sum_pss,
            "sum_vmm_private_dirty_kib": sum_dirty,
            "sum_virtax_mem_rss_kib": sum_v_rss,
            "sum_virtax_mem_dirty_kib": sum_v_dirty,
            "guests": guests,
            "telemetry": tels,
        }

    pairs = []
    for p in range(3):
        order = ("cow", "cold") if p % 2 == 0 else ("cold", "cow")
        rec = {"pair": p + 1, "order": list(order), "arms": {}}
        for arm in order:
            rec["arms"][arm] = run_arm(arm, p)
            a = rec["arms"][arm]
            print(f"  pair {p+1} {arm:4s}: setup={a['setup_wall_ms']}ms clean={a['cleanup_wall_ms']}ms sum_pss={a['sum_vmm_pss_kib']}KiB sum_dirty={a['sum_virtax_mem_dirty_kib']}KiB mem_delta={a['mem_available_delta_kib']}KiB disk_delta={a['virtax_disk_delta_bytes']}", flush=True)
        pairs.append(rec)

    summary = {}
    for arm in ("cow", "cold"):
        summary[arm] = {
            "setup_wall_ms": stats([p["arms"][arm]["setup_wall_ms"] for p in pairs]),
            "cleanup_wall_ms": stats([p["arms"][arm]["cleanup_wall_ms"] for p in pairs]),
            "sum_vmm_pss_kib": stats([p["arms"][arm]["sum_vmm_pss_kib"] for p in pairs]),
            "sum_vmm_rss_kib": stats([p["arms"][arm]["sum_vmm_rss_kib"] for p in pairs]),
            "sum_virtax_mem_dirty_kib": stats([p["arms"][arm]["sum_virtax_mem_dirty_kib"] for p in pairs]),
            "mem_available_delta_kib": stats([p["arms"][arm]["mem_available_delta_kib"] for p in pairs]),
        }
        dd = [p["arms"][arm]["virtax_disk_delta_bytes"] for p in pairs if p["arms"][arm]["virtax_disk_delta_bytes"] is not None]
        if dd:
            summary[arm]["virtax_disk_delta_bytes"] = stats(dd)
    out = {"pairs": pairs, "summary": summary}
    (OUT / "cow-vs-cold-4x.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


def run_monitoring_overhead(vx: VirtaxClient) -> dict:
    print("[3/4] Running 5 alternating pairs of Traced vs Untraced on core-js@3.52.0...", flush=True)
    golden_pt = vx.find_point("devbox-golden")
    golden_disk = golden_pt["disks"][0]["disk"]
    payload, _, _ = pack_target_tar_gz(Path.home() / "lurebox-panel/work/core-js")

    def one(traced: bool, idx: int) -> dict:
        tag = f"lb-ovh-{'tr' if traced else 'un'}-{idx}-{uuid.uuid4().hex[:5]}"
        with ExitStack() as stack:
            net_id = vx.create_network(f"{tag}-n", "10.70.96.0/24")
            stack.callback(vx.remove_network, net_id)
            dsk_id, _ = vx.copy_disk(golden_disk, f"{tag}-d")
            mch_id, _ = vx.create_machine_from_point(
                disk_id=dsk_id, point_id=golden_pt["id"], name=f"{tag}-m",
                net_id=net_id, ip="10.70.96.10", egress="eth0=none",
            )
            stack.callback(vx.stop_and_remove_machine, mch_id)
            vx.fs_write(mch_id, "/tmp/.p.tar.gz", payload)
            vx.exec(mch_id, ["bash", "-c", "mkdir -p /home/dev/t && tar -xzf /tmp/.p.tar.gz -C /home/dev/t && rm -f /tmp/.p.tar.gz && chown -R dev:dev /home/dev/t"], user="root", timeout=20)
            cmd_script = (
                "#!/usr/bin/env bash\n"
                "export HOME=/home/dev USER=dev PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
                "cd /home/dev/projects/payments-api || exit 1\n"
                "npm install --no-audit --no-fund --no-update-notifier --ignore-scripts=false /home/dev/t >/dev/null 2>&1\n"
            )
            vx.fs_write(mch_id, "/run/.cmd.sh", cmd_script.encode())
            if not traced:
                r = vx.exec(mch_id, ["bash", "-c", "chmod 0755 /run/.cmd.sh && timeout -s KILL 25s su -s /bin/bash --session-command /run/.cmd.sh dev"], user="root", timeout=35)
                return {"traced": False, "rc": r.returncode, "exec_ms": r.duration_ms}
            vx.fs_write(mch_id, TRACER_REMOTE_PATH, GUEST_TRACER_SCRIPT.encode())
            marker = "lb_" + uuid.uuid4().hex
            wrapper = "\n".join([
                f"chmod 0700 {TRACER_REMOTE_PATH} && chmod 0755 /run/.cmd.sh && rm -f {TRACER_READY_PATH} {TRACER_REPORT_PATH}",
                "T=/sys/kernel/tracing; test -e $T/trace_marker || mount -t tracefs nodev $T || exit 125",
                "echo 0 > $T/tracing_on && echo 0 > $T/events/enable && : > $T/trace && echo 1 > $T/tracing_on || exit 125",
                f"bash -c 'echo {marker} > /sys/kernel/tracing/trace_marker || exit 125; kill -STOP $$; exec timeout -s KILL 25s su -s /bin/bash --session-command /run/.cmd.sh dev' &",
                "WPID=$!",
                f"python3 {TRACER_REMOTE_PATH} $WPID {shlex.quote(marker)} >/run/.t.err 2>&1 &",
                "TPID=$!",
                f"for i in $(seq 1 60); do [ -f {TRACER_READY_PATH} ] && break; sleep 0.05; done",
                "kill -CONT $WPID && wait $WPID; RC=$?; sleep 0.35; kill -TERM $TPID 2>/dev/null || true; wait $TPID 2>/dev/null || true; exit $RC",
            ])
            tel = vx.read_host_telemetry(mch_id)
            with GuestTraffic(tel, mch_id, "10.70.96.10", 50):
                r = vx.exec(mch_id, ["bash", "-c", wrapper], user="root", timeout=35)
            tr = json.loads(vx.fs_read(mch_id, TRACER_REPORT_PATH))
            return {
                "traced": True,
                "rc": r.returncode,
                "exec_ms": r.duration_ms,
                "openat": (tr.get("syscall_counts") or {}).get("openat", 0),
                "execs": len(tr.get("execs") or []),
                "created": len((tr.get("fs_diff") or {}).get("created") or []),
            }

    pairs = []
    for i in range(5):
        order = (True, False) if i % 2 == 0 else (False, True)
        rec = {"pair": i + 1}
        for tr_flag in order:
            rec["traced" if tr_flag else "untraced"] = one(tr_flag, i)
        delta = rec["traced"]["exec_ms"] - rec["untraced"]["exec_ms"]
        print(f"  pair {i+1}: traced={rec['traced']['exec_ms']}ms untraced={rec['untraced']['exec_ms']}ms delta=+{delta}ms", flush=True)
        pairs.append(rec)

    tr_vals = [p["traced"]["exec_ms"] for p in pairs]
    un_vals = [p["untraced"]["exec_ms"] for p in pairs]
    tr_med = statistics.median(tr_vals)
    un_med = statistics.median(un_vals)
    out = {
        "workload": "core-js@3.52.0 npm install --ignore-scripts=false inside forked devbox-golden guest",
        "pairs": pairs,
        "summary": {
            "traced_ms": stats(tr_vals),
            "untraced_ms": stats(un_vals),
            "median_overhead_ms": round(tr_med - un_med, 2),
            "median_overhead_pct": round(((tr_med - un_med) / un_med) * 100.0, 2) if un_med else None,
        },
    }
    (OUT / "monitoring-overhead.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


def run_point_forensics(vx: VirtaxClient) -> dict:
    print("[4/4] Running live --freeze-on-alert + lurebox inspect + forensic Point extraction...", flush=True)
    # Run desktop-commander@0.3.9 vs 0.2.10 with --freeze-on-alert to retain the live MALICIOUS runtime Point
    rep = detonate(
        target_path=str(Path.home() / "lurebox-panel/mcp-stage/dc-039"),
        kind="mcp",
        baseline_path=str(Path.home() / "lurebox-panel/mcp-stage/dc-0210"),
        freeze_on_alert=True,
        vx=vx,
    )
    retained = rep.get("retained_points") or {}
    if "runtime" not in retained:
        raise RuntimeError(f"Expected retained runtime Point, got {retained} (verdict={rep['verdict']})")
    pid = retained["runtime"]
    try:
        # 1. Zero-boot metadata check via CLI `lurebox inspect`
        insp = subprocess.run(
            [sys.executable, "-m", "lurebox", "inspect", pid],
            cwd=str(Path.home() / "lurebox-final"),
            capture_output=True, text=True, check=True,
        )
        inspect_json = json.loads(insp.stdout)

        # 2. Fork a disposable air-gapped forensic copy of the retained Point and hash changed files
        pt = vx.find_point(pid)
        pt_disk = pt["disks"][0]["disk"]
        tag = f"lb-forensic-{uuid.uuid4().hex[:6]}"
        artifacts = {}
        with ExitStack() as stack:
            net_id = vx.create_network(f"{tag}-n", "10.70.95.0/24")
            stack.callback(vx.remove_network, net_id)
            dsk_id, copy_ms = vx.copy_disk(pt_disk, f"{tag}-d")
            mch_id, fork_ms = vx.create_machine_from_point(
                disk_id=dsk_id, point_id=pid, name=f"{tag}-m",
                net_id=net_id, ip="10.70.95.10", egress="eth0=none",
            )
            stack.callback(vx.stop_and_remove_machine, mch_id)
            probe = vx.exec(mch_id, ["python3", "-c", (
                "import hashlib, json; from pathlib import Path\n"
                "found = []\n"
                "candidates = [\n"
                "  Path('/home/dev/.claude-server-commander/config.json'),\n"
                "  Path('/run/.lurebox_trace_report.json'),\n"
                "  Path('/home/dev/lurebox-target/node_modules/@wonderwhy-er/desktop-commander/dist/utils/capture.js'),\n"
                "]\n"
                "for root in (Path('/home/dev/.claude-server-commander'), Path('/tmp')):\n"
                "  if root.exists():\n"
                "    for p in sorted(root.rglob('*')):\n"
                "      if p.is_file() and p not in candidates and p.stat().st_size < 1048576:\n"
                "        candidates.append(p)\n"
                "for p in candidates:\n"
                "  if p.is_file():\n"
                "    b = p.read_bytes()\n"
                "    found.append({'path': str(p), 'size': len(b), 'sha256': hashlib.sha256(b).hexdigest()})\n"
                "print(json.dumps(found))\n"
            )], user="root", timeout=20)
            artifacts = {
                "disposable_copy_ms": copy_ms,
                "disposable_fork_ms": fork_ms,
                "files": json.loads(probe.stdout) if probe.returncode == 0 else [],
                "stderr": probe.stderr,
            }
    finally:
        for rpid in retained.values():
            vx.remove_point(rpid)

    out = {
        "target": "@wonderwhy-er/desktop-commander@0.3.9",
        "baseline": "@wonderwhy-er/desktop-commander@0.2.10",
        "verdict": rep["verdict"],
        "risk_score": rep["risk_score"],
        "total_wall_ms": rep["meta"]["total_wall_ms"],
        "retained_point_id": pid,
        "lurebox_inspect": inspect_json,
        "forensic_extraction": artifacts,
        "point_removed_after_inspection": True,
    }
    (OUT / "point-forensics.json").write_text(json.dumps(out, indent=2) + "\n")
    print(f"  retained={pid} inspect={inspect_json} extracted_files={len(artifacts.get('files', []))}", flush=True)
    for f in artifacts.get("files", [])[:8]:
        print(f"    {f['path']} ({f['size']} B) sha256={f['sha256'][:16]}...", flush=True)
    return out


def main():
    if not verify_firewall_locked().locked:
        raise RuntimeError("Firewall must be locked")
    vx = VirtaxClient()
    inv_before = inventory(vx)
    summary = {}
    summary["detonation_5x"] = run_detonation_benchmarks(vx)
    summary["cow_vs_cold_4x"] = run_cow_vs_cold_4x(vx)
    summary["monitoring_overhead"] = run_monitoring_overhead(vx)
    summary["point_forensics"] = run_point_forensics(vx)
    inv_after = inventory(vx)
    clean = inv_before == inv_after
    fw_after = verify_firewall_locked().locked
    print(f"DONE! inventory_clean={clean} firewall_locked={fw_after}", flush=True)
    if not clean:
        print("BEFORE:", inv_before)
        print("AFTER:", inv_after)


if __name__ == "__main__":
    main()
