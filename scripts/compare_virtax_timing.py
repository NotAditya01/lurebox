#!/usr/bin/env python3
"""Compare cold boot plus initialization with restoring an initialized Virtax Point."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import statistics
import sys
import time
import uuid

from lurebox.firewall import verify_firewall_locked
from lurebox.vx import VirtaxClient


CPUS = 2
MEMORY = "1G"
CIDR = "10.70.97.0/24"
IP = "10.70.97.10"
EGRESS = "eth0=none"
GUEST_DIR = "/tmp/lurebox-virtax-timing"
RECORD = b"lurebox synthetic timing fixture\n"
RECORDS = 32768
KINDS = ("machine", "disk", "network", "point")
PHASES = ("setup_ms", "execution_ms", "cleanup_ms", "total_ms")
ARMS = ("cold", "point")

INITIALIZE = f"""
import os
from pathlib import Path

root = Path({GUEST_DIR!r})
root.mkdir(mode=0o700)
with (root / "fixture.txt").open("xb") as stream:
    stream.write({RECORD!r} * {RECORDS})
    stream.flush()
    os.fsync(stream.fileno())
"""

WORKLOAD = f"""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

root = Path({GUEST_DIR!r})
data = (root / "fixture.txt").read_bytes()
result = "records={{}}\\nsha256={{}}\\n".format(data.count(b"\\n"), sha256(data).hexdigest())
with (root / "result.txt").open("xb") as stream:
    stream.write(result.encode("ascii"))
mem = Path("/proc/meminfo").read_text(encoding="ascii").splitlines()
mem_total_kib = next(int(line.split()[1]) for line in mem if line.startswith("MemTotal:"))
print(json.dumps(dict(cpus=os.cpu_count(), mem_total_kib=mem_total_kib,
                      python=list(sys.version_info[:3]), result=result)))
"""


class BenchmarkError(RuntimeError):
    """A failed prerequisite or invalid benchmark lifecycle."""


def rows(vx, kind):
    data = vx.run_vx_json([kind, "list"])
    if isinstance(data, dict):
        data = data.get(kind + "s", data.get("items"))
    if not isinstance(data, list) or any(not isinstance(row, dict) or not row.get("id")
                                         or not isinstance(row["id"], str) for row in data):
        raise BenchmarkError(f"Invalid {kind} inventory")
    return data


def inventory(vx):
    return {kind: {row["id"] for row in rows(vx, kind)} for kind in KINDS}


def require_firewall():
    if not verify_firewall_locked().locked:
        raise BenchmarkError("The existing LureBox firewall must be locked")


@contextmanager
def measure(target, field):
    start = time.monotonic()
    try:
        yield
    finally:
        target[field] = (time.monotonic() - start) * 1000


class Resources:
    def __init__(self, vx, tag, record):
        self.vx = vx
        self.tag = tag
        self.record = record
        self.ids = {}

    def allocate(self, kind, create, *args, **kwargs):
        self.ids[kind] = None
        result = create(*args, name=f"{self.tag}-{kind}", **kwargs)
        resource_id = result[0] if isinstance(result, tuple) else result
        self.ids[kind] = resource_id
        return resource_id

    def cleanup(self, kind, remove):
        if kind not in self.ids:
            return False
        try:
            resource_id = self.ids[kind]
            if resource_id is None:
                # Creation may have succeeded before the CLI failed to return its ID.
                matches = [row["id"] for row in rows(self.vx, kind)
                           if row.get("name") == f"{self.tag}-{kind}"]
                if len(matches) > 1:
                    raise BenchmarkError(f"Ambiguous temporary {kind} name")
                if not matches:
                    return False
                resource_id = matches[0]
            remove(resource_id)
            return True
        except Exception:
            self.record.setdefault("cleanup_errors", []).append(kind)
            return False

    @contextmanager
    def guest(self, disk_id, point_id=None):
        try:
            with measure(self.record, "setup_ms"):
                require_firewall()
                network = self.allocate("network", self.vx.create_network, cidr=CIDR)
                disk = self.allocate("disk", self.vx.copy_disk, disk_id)
                common = dict(disk_id=disk, net_id=network, ip=IP, egress=EGRESS)
                if point_id is None:
                    machine = self.allocate("machine", self.vx.create_machine, **common,
                                            cpus=CPUS, memory=MEMORY,
                                            command=["/bin/sleep"], args=["infinity"])
                    if guest_exec(self.vx, machine, INITIALIZE).returncode != 0:
                        raise BenchmarkError("Fixed guest initialization failed")
                else:
                    machine = self.allocate("machine", self.vx.create_machine_from_point,
                                            **common, point_id=point_id)
            yield machine
        finally:
            with measure(self.record, "cleanup_ms"):
                if not self.cleanup("machine", self.vx.stop_and_remove_machine):
                    if "machine" in self.record.get("cleanup_errors", []):
                        # --disks all can succeed even when the separate stop call fails.
                        try:
                            live_disks = {row["id"] for row in rows(self.vx, "disk")}
                            if self.ids.get("disk") not in live_disks:
                                self.ids.pop("disk", None)
                        except Exception:
                            pass
                    self.cleanup("disk", self.vx.remove_disk)
                self.cleanup("network", self.vx.remove_network)


def guest_exec(vx, machine, script):
    return vx.exec(machine, ["/usr/bin/python3", "-I", "-c", script], timeout=30)


def expected_output():
    digest = hashlib.sha256(RECORD * RECORDS).hexdigest()
    return f"records={RECORDS}\nsha256={digest}\n"


def evidence(vx, machine):
    result = guest_exec(vx, machine, WORKLOAD)
    output = {"returncode": result.returncode, "valid": False}
    if result.returncode != 0:
        return output
    artifact = vx.fs_read(machine, f"{GUEST_DIR}/result.txt")
    try:
        parsed = json.loads(result.stdout)
        cpus, mem, runtime = parsed["cpus"], parsed["mem_total_kib"], parsed["python"]
        if type(cpus) is not int or type(mem) is not int or not isinstance(runtime, list):
            return output
        if len(runtime) != 3 or any(type(value) is not int for value in runtime):
            return output
    except (ValueError, KeyError, TypeError):
        return output
    expected = expected_output()
    output.update(cpus=cpus, mem_total_kib=mem, python=runtime,
                  stdout_matches=parsed.get("result") == expected,
                  output_sha256=hashlib.sha256(artifact).hexdigest(),
                  artifact_matches=artifact == expected.encode("ascii"))
    output["valid"] = (cpus == CPUS and mem > 0 and runtime[0] == 3
                       and output["stdout_matches"] and output["artifact_matches"])
    return output


def sample(vx, tag, disk_id, record, point_id=None):
    guest = Resources(vx, tag, record)
    with measure(record, "total_ms"), guest.guest(disk_id, point_id) as machine:
        with measure(record, "execution_ms"):
            record["evidence"] = evidence(vx, machine)
    if record.get("cleanup_errors"):
        raise BenchmarkError("Trial cleanup failed")


def run(vx, base_disk, pairs, report):
    require_firewall()
    baseline = inventory(vx)
    if baseline["network"]:
        raise BenchmarkError("The benchmark requires an exclusive Virtax lab with no existing networks")
    base = vx.find_disk(base_disk)
    base_id = base["id"]
    if base_id not in baseline["disk"] or base.get("ready") is False:
        raise BenchmarkError("The local base disk is unavailable")
    report["base_disk_id"] = base_id

    tag = f"lb-vxtime-{uuid.uuid4().hex[:12]}"
    build = report["point_build"] = {}
    point = Resources(vx, f"{tag}-build", build)
    try:
        with measure(build, "total_ms"), point.guest(base_id) as machine:
            with measure(build, "capture_ms"):
                point_id = point.allocate("point", vx.capture_point, machine)
                info = vx.find_point(point_id)
                disks = info.get("disks", [])
                if info.get("id") != point_id or info.get("ready") is not True or len(disks) != 1:
                    raise BenchmarkError("Initialized Point is unavailable or has unexpected disks")
                point_disk_id = disks[0]["disk"]
        if build.get("cleanup_errors"):
            raise BenchmarkError("Point source cleanup failed")

        for index in range(1, pairs + 1):
            order = ARMS if index % 2 else ARMS[::-1]
            pair = dict(pair=index, order=order, arms={})
            report["pairs"].append(pair)
            for arm in order:
                record = pair["arms"][arm] = {}
                use_point = arm == "point"
                sample(vx, f"{tag}-{index}-{arm}", point_disk_id if use_point else base_id,
                       record, point_id if use_point else None)
            cold, restored = (pair["arms"][arm]["evidence"] for arm in ARMS)
            pair["evidence_equal"] = cold == restored
            pair["valid"] = pair["evidence_equal"] and cold["valid"] and restored["valid"]
            if pair["valid"]:
                pair["cold_minus_point_ms"] = {
                    phase: pair["arms"]["cold"][phase] - pair["arms"]["point"][phase]
                    for phase in PHASES
                }
    finally:
        with measure(report, "point_removal_ms"):
            point.cleanup("point", vx.remove_point)
        report["inventory_clean"] = inventory(vx) == baseline
        report["firewall_locked_after"] = verify_firewall_locked().locked
    if build.get("cleanup_errors") or not report["inventory_clean"] or not report["firewall_locked_after"]:
        raise BenchmarkError("Point cleanup, resource inventory or firewall check failed")
    if not all(pair["valid"] for pair in report["pairs"]):
        return False

    report["summary"] = {}
    for arm in ARMS:
        summary = report["summary"][arm] = {}
        for phase in PHASES:
            values = [pair["arms"][arm][phase] for pair in report["pairs"]]
            summary[phase] = dict(min=min(values), median=statistics.median(values), max=max(values))
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Requires a dedicated single-node Linux Virtax lab, configured local vx client, "
               "locked LureBox firewall, no existing networks, and a trusted local base disk "
               "with /bin/sleep and /usr/bin/python3. The run creates and removes temporary resources.",
    )
    parser.add_argument("--base-disk", default="lurebox-devbox-base", help="Trusted local Virtax disk name or ID")
    parser.add_argument("--pairs", default=5, type=int, help="Number of alternating pairs (default: 5)")
    parser.add_argument("--out", required=True, type=Path, help="New JSON report file")
    args = parser.parse_args(argv)
    if args.pairs < 1:
        parser.error("--pairs must be positive")

    report = {
        "status": "aborted", "pairs_requested": args.pairs, "pairs": [],
        "scope": "Single-guest Virtax lifecycle with a fixed synthetic filesystem workload",
        "config": dict(cpus=CPUS, memory=MEMORY, cidr=CIDR, guest_ip=IP, egress=EGRESS,
                       source_disk=args.base_disk, records=RECORDS, fixture_bytes=len(RECORD) * RECORDS),
        "expected_output": expected_output(),
        "method": {
            "setup": "Create network, copy disk, wait for machine, and initialize on cold boot",
            "execution": "Run the same guest command and read and validate its artifact",
            "cleanup": "Stop and remove the guest, its private disk, and its network",
            "point": "Capture after the same cold initialization and time capture separately",
            "guest_profile": "Compare actual guest-visible CPUs, MemTotal and Python version within each pair",
            "host": "Requires a single-node host. Order alternates and host caches are left as-is",
        },
    }
    try:
        with args.out.open("x", encoding="utf-8", newline="\n") as output:
            try:
                matched = run(VirtaxClient(), args.base_disk, args.pairs, report)
                report["status"] = "matched" if matched else "evidence_mismatch"
            except BenchmarkError as exc:
                report["error"] = str(exc)
            except Exception as exc:
                report["error"] = type(exc).__name__
            finally:
                json.dump(report, output, indent=2)
                output.write("\n")
    except OSError as exc:
        print(f"Could not write benchmark report ({type(exc).__name__})", file=sys.stderr)
        return 2
    if report["status"] == "aborted":
        print(f"Benchmark aborted. {report['error']}", file=sys.stderr)
        return 2
    return int(report["status"] != "matched")


if __name__ == "__main__":
    raise SystemExit(main())
