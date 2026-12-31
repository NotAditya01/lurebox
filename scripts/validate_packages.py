"""Sequential, offline compatibility checks. Invoke from the repository root with -m."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from unittest.mock import patch

from lurebox import orchestrator as lab
from lurebox.vx import VirtaxClient

NPM = ("chalk", "lodash", "ms", "picocolors", "is-number", "escape-string-regexp")
PYTHON = ("requests", "idna", "packaging", "six", "attrs", "python-dateutil")
BRANCHES = ("control", "install", "runtime", "diff")
RULES = set("""nonstandard_port dns_anomaly canary_exfiltration canary_credential_access
ssh_agent_access persistence_modified persistence_created temp_artifact_created
outbound_http_sinkholed outbound_tls_sinkholed outbound_dns_sinkholed suspicious_binary_exec""".split())
TARGET = "/home/dev/lurebox-target"
IMAGE = "node:22-bookworm-slim"


def require(ok):
    if not ok:
        raise ValueError("invalid input or incomplete result")


def verify_file(path, digest):
    require(path.is_file() and not path.is_symlink())
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == digest)


def verify_package(root, case):
    name, version, files = case["name"], case["version"], case["files"]
    require(name in NPM + PYTHON and re.fullmatch(r"[0-9][A-Za-z0-9.+-]{0,63}", version))
    require(case["kind"] == ("npm" if name in NPM else "python"))
    require(case["module"] == ("dateutil" if name == "python-dateutil" else name))
    folder = root / name
    require(folder.is_dir() and not folder.is_symlink() and isinstance(files, dict) and files)
    entries = list(folder.rglob("*"))
    require(all(not p.is_symlink() and (p.is_dir() or p.is_file()) for p in entries))
    actual = {p.relative_to(folder).as_posix() for p in entries if p.is_file()}
    if name in PYTHON:
        require(set(files) == actual)
        for filename, digest in files.items():
            require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*\.whl", filename))
            verify_file(folder / filename, digest)
        require(any(f.startswith(name.replace("-", "_") + "-" + version + "-") for f in files))
        return

    require(set(files) == {"package.tgz"})
    archive = root / "_archives" / name / "package.tgz"
    verify_file(archive, files["package.tgz"])
    # Compare the supplied extraction to the pinned archive without unpacking it.
    with tarfile.open(archive, "r:gz") as package:
        for member in package:
            if member.isdir():
                continue
            rel = member.name.removeprefix("package/")
            require(member.isfile() and rel != member.name and rel in actual)
            actual.remove(rel)
            with package.extractfile(member) as content:
                verify_file(folder / rel, hashlib.file_digest(content, "sha256").hexdigest())
    require(not actual)
    metadata = json.loads((folder / "package.json").read_bytes())
    require(metadata["name"] == name and metadata["version"] == version)


def manifest(root, only):
    cases = json.loads((root / "manifest.json").read_bytes())
    require(isinstance(cases, list) and cases)
    names = [case["name"] for case in cases]
    require(len(set(names)) == len(names) and set(names) <= set(NPM + PYTHON))
    wanted = set(only or NPM + PYTHON)
    require(wanted <= set(names))
    selected = [c for c in cases if c["name"] in wanted]
    for case in selected:
        verify_package(root, case)
    return selected


WHEEL_SETUP = '''
import importlib.metadata
from pathlib import Path
import subprocess, sys, tempfile

with tempfile.TemporaryDirectory(dir=Path.cwd()) as dest:
    wheels = sorted(Path(__file__).parent.glob("*.whl"))
    subprocess.run([sys.executable, "-I", "-m", "pip", "--isolated", "install",
                    "--no-index", "--no-deps", "--no-cache-dir", "--disable-pip-version-check",
                    "--target", dest, *wheels], check=True)
    sys.path.insert(0, dest)
    dist = importlib.metadata.distribution(name)
    if dist.version != version or Path(dist.locate_file("")).resolve() != Path(dest).resolve():
        raise RuntimeError("distribution mismatch")
    if runtime:
        loaded = importlib.import_module(module)
        if not Path(loaded.__file__).resolve().is_relative_to(Path(dest).resolve()):
            raise RuntimeError("module mismatch")
'''

NODE_IMPORT = """
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';
const [name, version, target] = process.argv.slice(1);
const root = fs.realpathSync('node_modules/' + name);
const pkg = JSON.parse(fs.readFileSync(root + '/package.json', 'utf8'));
const entry = fs.realpathSync(fileURLToPath(import.meta.resolve(name)));
if (root !== fs.realpathSync(target) || pkg.name !== name || pkg.version !== version ||
    !entry.startsWith(root + '/')) throw Error('local module mismatch');
await import(name);
"""


def npm_steps(case, npm_version):
    steps = []
    if npm_version:
        steps.append(["node", "-e", "if(process.version !== 'v22.24.0' || require('child_process').execFileSync('npm',['-v'],"
                      "{encoding:'utf8'}).trim()!==process.argv[1])process.exit(1)", npm_version])
    steps.append(["npm", "install", "--no-audit", "--no-fund", "--no-update-notifier",
                  "--ignore-scripts=false", TARGET])
    steps.append(["node", "--input-type=module", "-e", NODE_IMPORT, case["name"], case["version"], TARGET])
    return steps


def stage(root, case, dest, npm_version):
    shutil.copytree(root / case["name"], dest)
    if case["kind"] == "npm":
        return " && ".join(shlex.join(step) for step in npm_steps(case, npm_version))
    for filename in ("install.py", "main.py"):
        header = "".join(f"{key} = {case[key]!r}\n" for key in ("name", "module", "version"))
        header += f"runtime = {filename == 'main.py'}\n"
        (dest / filename).write_text(header + WHEEL_SETUP, encoding="utf-8")
    return None


DOCKER_DRIVER = """
const {spawnSync} = require('node:child_process');
for (const [cmd,...args] of JSON.parse(process.argv[1])) {
    const start = performance.now();
    const result = spawnSync(cmd, args, {stdio:'ignore'});
    console.log(JSON.stringify([result.status, Math.round(performance.now()-start)]));
    if (result.status !== 0) process.exit(1);
}
"""


def docker_run(dest, case, npm_version, timeout):
    steps = npm_steps(case, npm_version)
    cmd = ["docker", "run", "--pull=never", "--rm", "--network", "none", "--user", "node",
           "--cap-drop=ALL", "--security-opt=no-new-privileges", "--workdir", "/home/node",
           "--mount", f"type=bind,src={dest},dst={TARGET},readonly", IMAGE,
           "timeout", "-s", "KILL", str(timeout), "node", "-e", DOCKER_DRIVER, json.dumps(steps)]
    result = {"ok": False}
    try:
        proc = subprocess.run(cmd, timeout=timeout + 10, capture_output=True, check=False)
        for label, line in zip(("npm_version", "install", "import"), proc.stdout.splitlines()):
            rc, ms = json.loads(line)
            require(type(rc) is int and type(ms) is int and ms >= 0)
            result[label] = {"rc": rc, "ms": ms}
        result["ok"] = proc.returncode == 0 and all(
            result.get(label, {}).get("rc") == 0 for label in ("npm_version", "install", "import"))
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        pass
    return result


def inventory(vx):
    require(lab.verify_firewall_locked().locked)
    ids = set()
    for kind in ("machine", "disk", "network", "point"):
        rows = vx.run_vx_json([kind, "list"])
        if isinstance(rows, dict):
            rows = rows.get(kind + "s", rows.get("items"))
        require(isinstance(rows, list))
        for row in rows:
            require(isinstance(row["id"], str) and row["id"])
            ids.add((kind, row["id"]))
    return ids


def existing_sink(vx):
    point = vx.find_point("sinkhole-golden")
    require(point["ready"] and any("python" in c for c in point["inside"]["command"]))
    return point


def summarize(report):
    require(report["meta"]["firewall_locked"] is True)
    verdict = report["verdict"]
    require(verdict in ("CLEAN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE"))
    wall, score = report["meta"]["total_wall_ms"], report["risk_score"]
    require(type(wall) is int and type(score) is int)
    exits, coverage = {}, {}
    errors = ["run_errors"] if report["errors"] else []
    for name in BRANCHES:
        branch = report["branches"].get(name, {})
        rc = branch.get("exec_returncode")
        exits[name] = rc if type(rc) is int else None
        if exits[name] != 0:
            errors.append(name + "_failed_or_missing")
        trace = branch.get("trace", {})
        calls = trace.get("syscalls", {})
        tap = branch.get("traffic", {})
        sink = branch.get("sinkhole_coverage", {})
        def ready(monitor):
            return (monitor.get("ready") is True and monitor.get("failed") is False
                    and monitor.get("truncated") is False and monitor.get("dropped") == 0)
        coverage[name] = {
            "trace": ready(calls) and calls.get("workload_seen") is True and bool(calls.get("openat"))
                     and all(calls.get("enabled", {}).get(k) is True for k in ("openat", "connect")),
            "tap": ready(tap) and tap.get("enabled") is True,
            "sink": sink.get("failed") is False and sink.get("truncated") is False,
        }
        if branch.get("error") or trace.get("watch_failures") or not all(coverage[name].values()):
            errors.append(name + "_incomplete")
    rules = sorted({f["rule"] if f["rule"] in RULES else "other" for f in report["findings"]})
    return dict(exits=exits, coverage=coverage, errors=errors, wall_ms=wall, score=score,
                verdict=verdict, rules=rules, ok=not errors and verdict != "INCONCLUSIVE")


def save(path, data):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def validate(args, cases):
    output = args.out.resolve()
    require(not output.is_relative_to(args.root.resolve()) and not output.exists())
    rows = [dict(name=c["name"], kind=c["kind"], version=c["version"], status="pending") for c in cases]
    data = dict(complete=False, npm_version=args.npm_version, docker=args.docker, cases=rows)
    save(output, data)
    vx = VirtaxClient()
    baseline = inventory(vx)
    # detonate normally auto-repairs the firewall and provisions a missing sink.
    # This single-process trial must instead abort if either is unavailable.
    with patch.object(lab, "apply_firewall_lock", side_effect=RuntimeError), \
            patch.object(lab, "ensure_sinkhole_point", existing_sink):
        for row, case in zip(rows, cases):
            row["status"] = "running"
            save(output, data)
            try:
                require(inventory(vx) == baseline)
                with tempfile.TemporaryDirectory() as tmp:
                    dest = Path(tmp) / case["name"]
                    runtime = stage(args.root, case, dest, args.npm_version)
                    try:
                        row["lurebox"] = summarize(lab.detonate(
                            target_path=str(dest), kind=case["kind"], runtime_cmd=runtime,
                            timeout_s=args.timeout, vx=vx))
                    finally:
                        require(inventory(vx) == baseline)
                    if args.docker and case["kind"] == "npm":
                        row["docker"] = docker_run(dest, case, args.npm_version, args.timeout)
                ok = row["lurebox"]["ok"] and row.get("docker", {"ok": True})["ok"]
                row["status"] = "completed" if ok else "failed"
            except Exception:
                row["status"] = "aborted"
                save(output, data)
                raise
            save(output, data)
            print(row["name"], row["status"], flush=True)
    data["complete"] = True
    save(output, data)
    for row in rows:
        result = row["lurebox"]
        if (row["status"] != "completed" or result["verdict"] != "CLEAN"
                or result["score"] != 0 or result["rules"]):
            return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--out", type=Path, help="New summary file outside input root")
    parser.add_argument("--only", action="append", choices=NPM + PYTHON)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--docker", action="store_true",
                        help="Also run npm packages only in Docker with the same Node and npm checks.")
    parser.add_argument("--npm-version", default="10.9.9",
                        help="Require this npm version (default 10.9.9) and Node v22.24.0 in guest and Docker.")
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args(argv)
    try:
        require(1 <= args.timeout <= 270 and re.fullmatch(r"\d+\.\d+\.\d+", args.npm_version))
        cases = manifest(args.root, args.only)
        if args.dry_run:
            print(f"Verified {len(cases)} inputs. No workload executed.")
            return 0
        require(args.out is not None)
        return validate(args, cases)
    except Exception:
        print("Validation stopped. Check inputs, new output path, lab inventory and firewall.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
