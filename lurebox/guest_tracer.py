"""In-guest kernel tracefs + VFS inotify + SHA-256 filesystem diff + guest memory delta tracer (TracerPid: 0)."""

from __future__ import annotations

TRACER_REMOTE_PATH = "/run/.lurebox_tracer.py"
TRACER_REPORT_PATH = "/run/.lurebox_trace_report.json"
TRACER_READY_PATH = "/run/.lurebox_tracer.ready"


GUEST_TRACER_SCRIPT = r'''#!/usr/bin/env python3
"""LureBox in-guest kernel tracefs + inotify + filesystem diff daemon (runs as root, TracerPid: 0)."""

import base64
import ctypes
import difflib
import hashlib
import json
import os
import re
import select
import signal
import platform
import sys
import struct
import threading
import time
from pathlib import Path

REPORT_PATH = "/run/.lurebox_trace_report.json"
READY_PATH = "/run/.lurebox_tracer.ready"
TRACEFS = "/sys/kernel/tracing"

CANARY_FILES = [
    "/home/dev/.aws/credentials",
    "/home/dev/.ssh/id_ed25519",
    "/home/dev/.ssh/id_ed25519.pub",
    "/home/dev/.env",
    "/home/dev/.claude/mcp.json",
]

PERSISTENCE_FILES = [
    "/home/dev/.bashrc",
    "/home/dev/.profile",
    "/home/dev/.bash_logout",
    "/home/dev/.zshrc",
    "/home/dev/.ssh/authorized_keys",
    "/etc/crontab",
]

WATCH_DIRS = [
    "/home/dev/.aws",
    "/home/dev/.ssh",
    "/home/dev/.claude",
    "/home/dev/.local/bin",
    "/etc/cron.d",
    "/var/spool/cron/crontabs",
    "/etc/systemd/system",
]

SCAN_DIRS = [
    "/home/dev/.aws",
    "/home/dev/.ssh",
    "/home/dev/.claude",
    "/home/dev/.local/bin",
    "/etc/cron.d",
    "/var/spool/cron/crontabs",
    "/etc/systemd/system",
    "/tmp",
    "/var/tmp",
]

IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_OPEN = 0x00000020
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_NONBLOCK = 0x00000800
IN_CLOEXEC = 0x00080000

MASK_FLAGS = [
    (IN_ACCESS, "ACCESS"),
    (IN_OPEN, "OPEN"),
    (IN_MODIFY, "MODIFY"),
    (IN_CLOSE_WRITE, "CLOSE_WRITE"),
    (IN_CREATE, "CREATE"),
    (IN_DELETE, "DELETE"),
    (IN_MOVED_TO, "MOVED_TO"),
    (IN_ATTRIB, "ATTRIB"),
]

EXEC_RE = re.compile(r"sched_process_exec:\s+filename=(\S+)\s+pid=(\d+)\s+old_pid=(\d+)")
FORK_RE = re.compile(r"sched_process_fork:\s+comm=(.+?)\s+pid=(\d+)\s+child_comm=(.+?)\s+child_pid=(\d+)")
KPROBE_TCP_RE = re.compile(r"^\s*(.+?)-(\d+)\s+\[\d+\].*?lurebox_tcp_connect:")

STOP_EVENT = threading.Event()


def read_guest_mem_kib() -> dict:
    vals = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                vals[parts[0][:-1]] = int(parts[1])
    except Exception:
        pass
    total = vals.get("MemTotal", 0)
    avail = vals.get("MemAvailable", total)
    return {
        "used_kib": max(0, total - avail),
        "anon_kib": vals.get("AnonPages", 0),
    }


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def extract_canary_tokens() -> list:
    tokens = []
    seen = set()
    token_re = re.compile(r"[A-Za-z0-9_/+=-]{14,}")
    ignore_words = {
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
    }
    for cpath in CANARY_FILES:
        p = Path(cpath)
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("-----"):
                continue
            parts = re.split(r"[\s=:\"']+", s)
            for tok in parts:
                if len(tok) >= 14 and token_re.fullmatch(tok) and tok not in seen:
                    if tok.lower() in ignore_words:
                        continue
                    seen.add(tok)
                    b64 = base64.b64encode(tok.encode("utf-8")).decode("ascii")
                    tokens.append({"source": cpath, "value": tok, "b64": b64})
    return tokens


def snapshot_filesystem() -> dict:
    files = {}
    text_contents = {}
    candidates = set(CANARY_FILES + PERSISTENCE_FILES)
    for d in SCAN_DIRS:
        dp = Path(d)
        if not dp.is_dir():
            continue
        try:
            for entry in dp.iterdir():
                if entry.is_file() and not entry.is_symlink():
                    candidates.add(str(entry))
        except OSError:
            continue
    for fp in sorted(candidates):
        p = Path(fp)
        if not p.is_file():
            continue
        try:
            st = p.stat()
            files[fp] = {
                "sha256": sha256_file(fp),
                "size": st.st_size,
                "mode": oct(st.st_mode & 0o7777),
            }
            if fp in PERSISTENCE_FILES and st.st_size <= 65536:
                text_contents[fp] = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
    return {"files": files, "text_contents": text_contents}


def diff_snapshots(before: dict, after: dict) -> dict:
    bf = before["files"]
    af = after["files"]
    created = []
    modified = []
    deleted = []
    for path in sorted(set(bf) | set(af)):
        if path not in bf:
            created.append({"path": path, **af[path]})
        elif path not in af:
            deleted.append({"path": path, **bf[path]})
        elif bf[path]["sha256"] != af[path]["sha256"] or bf[path]["mode"] != af[path]["mode"]:
            entry = {"path": path, "before": bf[path], "after": af[path]}
            if path in after["text_contents"] or path in before["text_contents"]:
                blines = before["text_contents"].get(path, [])
                alines = after["text_contents"].get(path, [])
                diff_lines = list(
                    difflib.unified_diff(blines, alines, fromfile=f"a{path}", tofile=f"b{path}", lineterm="")
                )
                entry["diff"] = diff_lines[:80]
                entry["added_lines"] = [ln[1:] for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++")]
            modified.append(entry)
    return {"created": created, "modified": modified, "deleted": deleted}


def write_sys(path: str, value: str) -> bool:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(value)
        return True
    except OSError:
        return False


CALLS = ("openat", "connect")
RAW = f"{TRACEFS}/events/raw_syscalls/sys_enter"
PIPE_READY = threading.Event()
VFS_READY = threading.Event()
WATCH_FAILURES = []
COVERAGE = dict(ready=False, failed=False, dropped=0, truncated=False,
                openat=0, connect=0, observed=0, workload_seen=False)
RAW_EVENT = re.compile(r": sys_enter:\s+NR (257|42)\s+\(")
NAMED_EVENT = re.compile(r": sys_(?:enter_)?(openat|connect)(?:\(|:)")


def count_entry(line):
    raw = RAW_EVENT.search(line)
    named = NAMED_EVENT.search(line) if not raw else None
    if not raw and not named:
        return False
    key = ("openat" if raw[1] == "257" else "connect") if raw else named[1]
    COVERAGE[key] += 1
    COVERAGE["observed"] += 1
    return True


def enable_entries():
    named = {key: f"{TRACEFS}/events/syscalls/sys_enter_{key}/enable" for key in CALLS}
    if all(os.path.exists(path) for path in named.values()):
        return {key: write_sys(path, "1") for key, path in named.items()}
    if (platform.machine() == "x86_64" and
            write_sys(RAW + "/filter", "id == 257 || id == 42") and
            write_sys(RAW + "/enable", "1")):
        return dict(openat=True, connect=True, raw=True)
    return {key: write_sys(path, "1") for key, path in named.items()}


def marker_pid(lines, marker):
    pattern = re.compile(r"-(\d+)\s+\[\d+\].*?: tracing_mark_write:\s+" + re.escape(marker) + r"\s*$")
    matches = [int(m[1]) for line in lines if (m := pattern.search(line))]
    if len(matches) != 1 or matches[0] <= 0:
        raise RuntimeError("ambiguous or missing launcher marker")
    return matches[0]


def setup_tracefs(namespace_pid, marker) -> dict:
    info = {"mounted": True, "sched_exec": False, "sched_fork": False, "kprobe_tcp": False}
    # /proc and shell PIDs are namespaced. Only the marker writer's trace PID
    # is valid for set_event_pid. No trace events are enabled during this handshake.
    for _ in range(50):
        status = Path(f"/proc/{namespace_pid}/status").read_text()
        if re.search(r"^State:\s+T\b", status, re.M):
            break
        time.sleep(0.01)
    else:
        raise RuntimeError("launcher did not stop")
    if not write_sys(f"{TRACEFS}/tracing_on", "0"):
        raise RuntimeError("tracefs unavailable")
    with open(f"{TRACEFS}/trace", errors="replace") as trace:
        workload_pid = marker_pid(trace, marker)
    if not (write_sys(f"{TRACEFS}/trace", "") and
            write_sys(f"{TRACEFS}/options/event-fork", "1") and
            write_sys(f"{TRACEFS}/set_event_pid", str(workload_pid))):
        raise RuntimeError("workload trace scope unavailable")
    info.update(enable_entries())
    info["sched_exec"] = write_sys(f"{TRACEFS}/events/sched/sched_process_exec/enable", "1")
    info["sched_fork"] = write_sys(f"{TRACEFS}/events/sched/sched_process_fork/enable", "1")
    if os.path.exists(f"{TRACEFS}/kprobe_events"):
        try:
            with open(f"{TRACEFS}/kprobe_events", "a", encoding="utf-8") as fh:
                fh.write("p:lurebox_tcp_connect tcp_v4_connect\n")
            info["kprobe_tcp"] = write_sys(f"{TRACEFS}/events/kprobes/lurebox_tcp_connect/enable", "1")
        except OSError:
            info["kprobe_tcp"] = False
    info["active"] = write_sys(f"{TRACEFS}/tracing_on", "1")
    return info


def teardown_tracefs() -> None:
    write_sys(f"{TRACEFS}/tracing_on", "0")
    write_sys(RAW + "/enable", "0")
    write_sys(RAW + "/filter", "0")
    for key in CALLS:
        write_sys(f"{TRACEFS}/events/syscalls/sys_enter_{key}/enable", "0")
    write_sys(f"{TRACEFS}/options/event-fork", "0")
    write_sys(f"{TRACEFS}/set_event_pid", "\n")
    write_sys(f"{TRACEFS}/events/sched/sched_process_exec/enable", "0")
    write_sys(f"{TRACEFS}/events/sched/sched_process_fork/enable", "0")
    write_sys(f"{TRACEFS}/events/kprobes/lurebox_tcp_connect/enable", "0")
    try:
        with open(f"{TRACEFS}/kprobe_events", "a", encoding="utf-8") as fh:
            fh.write("-:lurebox_tcp_connect\n")
    except OSError:
        pass


def trace_pipe_worker(execs: list, forks: list, tcp_connects: list, self_pid: int) -> None:
    pipe_path = f"{TRACEFS}/trace_pipe"
    if not os.path.exists(pipe_path):
        return
    fd = os.open(pipe_path, os.O_RDONLY | os.O_NONBLOCK)
    PIPE_READY.set()
    buf = b""
    try:
        while True:
            stopping = STOP_EVENT.is_set()
            r, _, _ = select.select([fd], [], [], 0.08)
            if not r:
                if stopping:
                    break
                continue
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                if not stopping:
                    COVERAGE["failed"] = True
                break
            buf += chunk
            while b"\n" in buf:
                line_b, buf = buf.split(b"\n", 1)
                line = line_b.decode("utf-8", errors="replace")
                lost = re.search(r"LOST (\d+) EVENTS?", line)
                if lost:
                    COVERAGE["dropped"] += int(lost[1])
                if COVERAGE["workload_seen"] and count_entry(line):
                    continue
                if len(execs) + len(forks) + len(tcp_connects) >= 4096:
                    COVERAGE["truncated"] = True
                    continue
                m_exec = EXEC_RE.search(line)
                if m_exec:
                    if m_exec[1] == "/run/.lurebox_cmd.sh":
                        COVERAGE["workload_seen"] = True
                    pid = int(m_exec.group(2))
                    if pid != self_pid:
                        execs.append(
                            {
                                "ts": round(time.time(), 4),
                                "filename": m_exec.group(1),
                                "pid": pid,
                                "old_pid": int(m_exec.group(3)),
                            }
                        )
                    continue
                m_fork = FORK_RE.search(line)
                if m_fork:
                    pid = int(m_fork.group(2))
                    cpid = int(m_fork.group(4))
                    if pid != self_pid and cpid != self_pid:
                        forks.append(
                            {
                                "ts": round(time.time(), 4),
                                "parent_comm": m_fork.group(1).strip(),
                                "parent_pid": pid,
                                "child_comm": m_fork.group(3).strip(),
                                "child_pid": cpid,
                            }
                        )
                    continue
                m_tcp = KPROBE_TCP_RE.search(line)
                if m_tcp:
                    pid = int(m_tcp.group(2))
                    if pid != self_pid:
                        tcp_connects.append(
                            {
                                "ts": round(time.time(), 4),
                                "comm": m_tcp.group(1).strip(),
                                "pid": pid,
                            }
                        )
    finally:
        os.close(fd)


def inotify_worker(vfs_events: list, scratch=None, scratch_path: str = "", phase_paths=()) -> None:
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    fd = libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
    if fd < 0:
        return
    wd_map = {}
    file_mask = IN_ACCESS | IN_OPEN | IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE
    dir_mask = IN_ACCESS | IN_OPEN | IN_MODIFY | IN_CLOSE_WRITE | IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_ATTRIB

    def watch(path, mask, directory):
        wd = libc.inotify_add_watch(fd, path.encode(), mask)
        if wd < 0:
            WATCH_FAILURES.append(path)
        else:
            wd_map[wd] = (path, directory)

    direct_files = set(CANARY_FILES + PERSISTENCE_FILES + ["/run/lurebox-ssh-agent.sock"])
    for fp in sorted(direct_files):
        if os.path.exists(fp):
            watch(fp, file_mask, False)
    for dp in WATCH_DIRS:
        if os.path.isdir(dp):
            watch(dp, dir_mask, True)
    if os.path.isdir("/home/dev"):
        watch("/home/dev", IN_CREATE | IN_MOVED_TO, True)
    if scratch_path:
        watch(os.path.dirname(scratch_path), IN_CREATE | IN_MODIFY | IN_MOVED_TO, True)
        scratch["ready"] = not WATCH_FAILURES

    if wd_map and not WATCH_FAILURES:
        VFS_READY.set()
    hdr_fmt = "iIII"
    hdr_size = struct.calcsize(hdr_fmt)
    try:
        while True:
            stopping = STOP_EVENT.is_set()
            r, _, _ = select.select([fd], [], [], 0.08)
            if not r:
                if stopping:
                    break
                continue
            try:
                data = os.read(fd, 65536)
            except BlockingIOError:
                continue
            offset = 0
            n = len(data)
            while offset + hdr_size <= n:
                wd, mask, _cookie, name_len = struct.unpack_from(hdr_fmt, data, offset)
                offset += hdr_size
                raw_name = data[offset : offset + name_len]
                offset += name_len
                name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                if mask & 0x4000:  # IN_Q_OVERFLOW
                    COVERAGE["dropped"] += 1
                if len(vfs_events) >= 4096:
                    COVERAGE["truncated"] = True
                    continue
                base, is_dir = wd_map.get(wd, ("", False))
                full_path = os.path.join(base, name) if (is_dir and name) else base
                if scratch_path and base == os.path.dirname(scratch_path):
                    if mask & 0x8000:  # IN_IGNORED
                        scratch["ready"] = False
                    elif full_path == scratch_path and mask & (IN_CREATE | IN_MODIFY | IN_MOVED_TO):
                        phase = scratch["phases"][-1] if scratch["phases"] else -1
                        if phase not in scratch["writes"]:
                            scratch["writes"].append(phase)
                    elif full_path in phase_paths and mask & IN_CREATE:
                        phase = phase_paths.index(full_path)
                        if phase == len(scratch["phases"]):
                            scratch["phases"].append(phase)
                        else:
                            scratch["ready"] = False
                    continue
                flags = [label for bit, label in MASK_FLAGS if mask & bit]
                if not full_path or not flags:
                    continue
                vfs_events.append(
                    {
                        "ts": round(time.time(), 4),
                        "path": full_path,
                        "flags": flags,
                    }
                )
    finally:
        os.close(fd)


def check_tracer_pid() -> int:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("TracerPid:"):
                return int(line.split()[1])
    except Exception:
        pass
    return -1


def handle_stop(signum, frame):
    STOP_EVENT.set()


def main() -> None:
    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)

    self_pid = os.getpid()
    mem_before = read_guest_mem_kib()
    canary_tokens = extract_canary_tokens()
    before_snap = snapshot_filesystem()

    execs = []
    forks = []
    tcp_connects = []
    vfs_events = []
    scratch_path = sys.argv[3] if len(sys.argv) > 3 else ""
    phase_paths = sys.argv[4:]
    scratch = {"ready": False, "phases": [], "writes": []}

    try:
        tracefs_info = setup_tracefs(int(sys.argv[1]), sys.argv[2])
    except Exception:
        teardown_tracefs()
        raise
    COVERAGE["enabled"] = {key: tracefs_info.get(key, False) for key in CALLS}
    threading.excepthook = lambda args: COVERAGE.update(failed=True)
    t_pipe = threading.Thread(
        target=trace_pipe_worker, args=(execs, forks, tcp_connects, self_pid), daemon=True
    )
    t_ino = threading.Thread(target=inotify_worker, args=(vfs_events, scratch, scratch_path, phase_paths), daemon=True)
    t_pipe.start()
    t_ino.start()

    COVERAGE["ready"] = bool(PIPE_READY.wait(1) and VFS_READY.wait(1) and tracefs_info.get("active"))
    if COVERAGE["ready"]:
        Path(READY_PATH).write_text("ready\n", encoding="utf-8")
    else:
        STOP_EVENT.set()

    peak_used_kib = mem_before["used_kib"]
    while not STOP_EVENT.is_set():
        cur_mem = read_guest_mem_kib()
        if cur_mem["used_kib"] > peak_used_kib:
            peak_used_kib = cur_mem["used_kib"]
        time.sleep(0.05)

    write_sys(f"{TRACEFS}/tracing_on", "0")
    t_pipe.join(timeout=1.5)
    t_ino.join(timeout=1.5)
    if t_pipe.is_alive() or t_ino.is_alive():
        COVERAGE["failed"] = True
    teardown_tracefs()

    after_snap = snapshot_filesystem()
    fs_diff = diff_snapshots(before_snap, after_snap)
    if phase_paths:
        for changes in fs_diff.values():
            changes[:] = [change for change in changes if change["path"] not in phase_paths]
    mem_after = read_guest_mem_kib()
    peak_used_kib = max(peak_used_kib, mem_after["used_kib"])

    report = {
        "tracer_pid_check": check_tracer_pid(),
        "tracefs": tracefs_info,
        "syscalls": COVERAGE,
        "watch_failures": WATCH_FAILURES,
        "guest_mem_before_kib": mem_before,
        "guest_mem_after_kib": mem_after,
        "guest_mem_delta_kib": max(0, peak_used_kib - mem_before["used_kib"]),
        "canary_tokens": canary_tokens,
        "execs": execs,
        "forks": forks,
        "tcp_connects": tcp_connects,
        "vfs_events": vfs_events,
        "fs_diff": fs_diff,
    }
    if scratch_path:
        report["mcp_scratch"] = scratch
    tmp_path = REPORT_PATH + ".tmp"
    Path(tmp_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
    os.replace(tmp_path, REPORT_PATH)


if __name__ == "__main__":
    main()
'''
