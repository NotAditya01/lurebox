"""Run sequential clean fixture trials in the isolated lab."""

import argparse
import json
from pathlib import Path
import sys
import time

from lurebox.firewall import verify_firewall_locked
from lurebox.orchestrator import detonate
from lurebox.vx import VirtaxClient


def inventory(vx):
    result = {}
    for kind in ("machine", "disk", "point", "network"):
        data = vx.run_vx_json([kind, "list"])
        rows = data if isinstance(data, list) else data[kind + "s"]
        result[kind] = {row["id"] for row in rows}
    return result


def trial(vx, index, original):
    start = time.monotonic()
    try:
        report = detonate(target_path="pocs/clean-pkg", vx=vx)
        branches = report["branches"].values()
        row = dict(
            trial=index, ms=report["meta"]["total_wall_ms"], verdict=report["verdict"],
            score=report["risk_score"], errors=len(report["errors"]), branches=len(branches),
            exit_codes=[b.get("exec_returncode") for b in branches],
            fork_ms=[b.get("fork_ms") for b in branches],
            dirty_kib=[b.get("host_telemetry", {}).get("vmm_pss_dirty_kib") for b in branches],
            depth=[b.get("host_telemetry", {}).get("cow_depth") for b in branches],
            drops=[b.get("traffic", {}).get("dropped") for b in branches],
        )
    except Exception as exc:
        row = dict(trial=index, ms=round((time.monotonic() - start) * 1000),
                   verdict="ERROR", exception=type(exc).__name__)
    row["inventory_ok"] = inventory(vx) == original
    row["pass"] = (row["inventory_ok"] and row["verdict"] == "CLEAN"
                   and row["score"] == 0 and row["errors"] == 0 and row["branches"] == 4
                   and row["exit_codes"] == [0]*4 and row["depth"] == [1]*4 and row["drops"] == [0]*4)
    return row


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=100)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be positive")
    try:
        vx = VirtaxClient()
        original = inventory(vx)
        if not verify_firewall_locked().locked or original["network"]:
            return 2
        passed = True
        with args.out.open("x", buffering=1, encoding="utf-8", newline="\n") as stream:
            for index in range(1, args.runs + 1):
                if not verify_firewall_locked().locked:
                    return 2
                row = trial(vx, index, original)
                print(json.dumps(row, separators=(",", ":")), file=stream)
                passed &= row["pass"]
                if not row["pass"] or index % 10 == 0:
                    print(index, row["verdict"], row["ms"], row["inventory_ok"], flush=True)
                if not row["inventory_ok"] or not verify_firewall_locked().locked:
                    return 2
        return int(not passed)
    except Exception as exc:
        print(f"Trial stopped ({type(exc).__name__})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
