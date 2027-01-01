import hashlib
import json
import statistics
from pathlib import Path
import sys

from lurebox.mcp_review import MCP_REVIEW_HELPER, phase_markers, result_digest
from lurebox.orchestrator import pack_target_tar_gz
from lurebox.vx import VirtaxClient
from scripts import compare_virtax_timing as bench

root = Path(__file__).resolve().parent
payload, *_ = pack_target_tar_gz(root / "memory-2.2.4")
guest_root = "/tmp/lurebox-mcp-benchmark"
guest_archive = "/tmp/lurebox-mcp-benchmark.tar.gz"
helper = guest_root + "/review.py"
artifact_path = "/tmp/lurebox-benign-memory-case.jsonl"
tool_args = '{"relations":[{"from":"demo-a","to":"demo-b","relationType":"links_to"}]}'
expected_reply = json.loads((root / "expected-duplicate.json").read_text(encoding="utf-8"))
expected_reply.pop("isError", None)
expected_digest = hashlib.sha256(json.dumps(expected_reply, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
expected_records = [
    {"type":"entity","name":"demo-a","entityType":"fixture","observations":[]},
    {"type":"entity","name":"demo-b","entityType":"fixture","observations":[]},
    {"type":"relation","from":"demo-a","to":"demo-b","relationType":"links_to"},
]
original_exec = bench.guest_exec
bench.INITIALIZE = (
    "from pathlib import Path\n"
    "import pwd, subprocess\n"
    "try:\n    pwd.getpwnam('dev')\n"
    "except KeyError:\n    subprocess.run(['/usr/sbin/useradd','-m','-d','/home/dev','-s','/bin/bash','dev'], check=True)\n"
    f"Path({guest_root!r}).mkdir(mode=0o755)\n"
    f"subprocess.run(['/bin/tar','-xzf',{guest_archive!r},'-C',{guest_root!r}], check=True)\n"
    f"Path({guest_archive!r}).unlink()\n"
    f"Path({helper!r}).write_text({MCP_REVIEW_HELPER!r}, encoding='utf-8')\n"
    f"Path({guest_root!r}).chmod(0o755)\n"
    f"subprocess.run(['/usr/bin/chown','-R','dev:dev',{guest_root!r}], check=True)\n"
)

def initialize(vx, machine, script):
    if script == bench.INITIALIZE:
        vx.fs_write(machine, guest_archive, payload)
    result = original_exec(vx, machine, script)
    if script == bench.INITIALIZE and result.returncode != 0:
        raise bench.BenchmarkError("Guest initialization failed: " + str(result.stderr)[-1200:])
    return result

def evidence(vx, machine):
    result = vx.exec(machine, [
        "/usr/bin/python3", "-I", helper, "create_relations", tool_args,
        *phase_markers("benign-memory-timing"), "/usr/bin/python3", guest_root + "/server.py",
    ], user="dev", timeout=25)
    actual = result_digest(result.stdout)
    data = {"returncode": result.returncode, "result_sha256": actual, "valid": False}
    if result.returncode != 0 or actual is None:
        return data
    artifact = vx.fs_read(machine, artifact_path)
    graph = [json.loads(line) for line in artifact.splitlines()]
    profile = original_exec(vx, machine, (
        "import json, os, subprocess\n"
        "mem = next(int(line.split()[1]) for line in open('/proc/meminfo') if line.startswith('MemTotal:'))\n"
        "print(json.dumps(dict(cpus=os.cpu_count(), mem_total_kib=mem, node=subprocess.check_output(['/tmp/lurebox-mcp-benchmark/node24','--version'],text=True).strip())))\n"
    ))
    if profile.returncode != 0:
        return data
    data.update(json.loads(profile.stdout))
    data["graph_sha256"] = hashlib.sha256(artifact).hexdigest()
    data["graph_matches"] = graph == expected_records
    data["valid"] = actual == expected_digest and data["graph_matches"] and data["cpus"] == 2 and data["node"].startswith("v24.")
    return data

bench.guest_exec = initialize
bench.evidence = evidence
report = dict(status="aborted", pairs=[], pairs_requested=5,
              expected_response_sha256=expected_digest, package_payload_bytes=len(payload),
              case="Official MCP server-memory 2.2.4, repeat create_relations with a preseeded duplicate.",
              scope="Single guest, no LureBox four-branch monitors in the timed comparison.",
              method={"setup": "Network, disk and guest ready. Cold additionally uploads and extracts the pinned package and stages the helper.",
                      "capture": "One-time prepared Point capture after the same cold setup. Build and capture reported separately.",
                      "execution": "Named MCP probe plus graph readback and CPU, memory and Node version verification.",
                      "cleanup": "Remove each guest, private disk and network, then the temporary Point."})
path = root / "evidence/live-mcp-timing-node24.json"
with path.open("x", encoding="utf-8") as stream:
    try:
        matched = bench.run(VirtaxClient(), "lurebox-devbox-base", 5, report)
        # Linux guest MemTotal can vary by a page with identical configured memory.
        report["mem_total_tolerance_kib"] = 64
        for pair in report["pairs"]:
            cold = pair["arms"]["cold"]["evidence"]
            warm = pair["arms"]["point"]["evidence"]
            mem_delta = abs(cold.get("mem_total_kib", 0) - warm.get("mem_total_kib", 0))
            pair["mem_total_delta_kib"] = mem_delta
            pair["valid_with_memory_tolerance"] = (
                cold.get("valid") is True and warm.get("valid") is True
                and mem_delta <= report["mem_total_tolerance_kib"]
                and {k: v for k, v in cold.items() if k != "mem_total_kib"}
                    == {k: v for k, v in warm.items() if k != "mem_total_kib"}
            )
        matched = len(report["pairs"]) == 5 and all(pair["valid_with_memory_tolerance"] for pair in report["pairs"])
        if matched:
            report["summary"] = {
                arm: {
                    phase: dict(min=min(values), median=statistics.median(values), max=max(values))
                    for phase in bench.PHASES
                    for values in [[pair["arms"][arm][phase] for pair in report["pairs"]]]
                }
                for arm in bench.ARMS
            }
        report["status"] = "matched" if matched else "evidence_mismatch"
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        json.dump(report, stream, indent=2)
        stream.write("\n")
print(json.dumps({key:report.get(key) for key in ("status","error","summary","inventory_clean","firewall_locked_after","point_build")}))
sys.exit(report["status"] != "matched")
