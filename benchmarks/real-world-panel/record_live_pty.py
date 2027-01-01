#!/usr/bin/env python3
"""Record a 100% real, unedited PTY session of LureBox running live on Virtax 0.1.26.

Saves:
  - ~/lurebox-panel/recording/live-cli-session.cast (asciinema v2 format, exact wall-clock timestamps)
  - ~/lurebox-panel/recording/dc-live-report.html   (actual generated report from this session)
  - ~/lurebox-panel/recording/corejs-live-report.html (actual generated report from this session)
  - ~/lurebox-panel/recording/session-meta.json     (retained Point IDs & cleanup proof)
"""

from __future__ import annotations

import json
import os
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import fcntl
import time
from pathlib import Path

sys.path.insert(0, str(Path.home() / "lurebox-final"))
from lurebox.vx import VirtaxClient

COLS, ROWS = 112, 34
REC_DIR = Path.home() / "lurebox-panel" / "recording"
REC_DIR.mkdir(parents=True, exist_ok=True)
CAST_PATH = REC_DIR / "live-cli-session.cast"
DC_HTML = REC_DIR / "dc-live-report.html"
COREJS_HTML = REC_DIR / "corejs-live-report.html"
for p in (CAST_PATH, DC_HTML, COREJS_HTML):
    if p.exists():
        p.unlink()

t0 = time.monotonic()
events: list[list] = []

def emit(text: str) -> None:
    events.append([round(time.monotonic() - t0, 6), "o", text])

def type_cmd(cmd: str) -> None:
    emit("\x1b[1;32mboxd@mild-edge\x1b[0m:\x1b[1;34m~/lurebox\x1b[0m$ ")
    time.sleep(0.25)
    for ch in cmd:
        emit(ch)
        time.sleep(0.018)
    time.sleep(0.15)
    emit("\r\n")

def run_pty(cmd: str, cwd: str) -> tuple[int, str]:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    env = dict(os.environ)
    env["TERM"] = "xterm-256color"
    env["COLUMNS"] = str(COLS)
    env["LINES"] = str(ROWS)
    env["PATH"] = f"{Path.home()}/.local/bin:" + env.get("PATH", "")
    proc = subprocess.Popen(
        ["bash", "-lc", cmd],
        cwd=cwd,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env=env,
        close_fds=True,
    )
    os.close(slave)
    captured = bytearray()
    while True:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            captured.extend(chunk)
            emit(chunk.decode("utf-8", errors="replace"))
        elif proc.poll() is not None:
            # drain remaining
            while True:
                r2, _, _ = select.select([master], [], [], 0.02)
                if not r2:
                    break
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                captured.extend(chunk)
                emit(chunk.decode("utf-8", errors="replace"))
            break
    os.close(master)
    rc = proc.wait()
    return rc, captured.decode("utf-8", errors="replace")

cwd = str(Path.home() / "lurebox-final")
retained_points = []

try:
    # 1. Preflight check
    cmd1 = "python3 -m lurebox firewall-lock --check && python3 -m lurebox point-status"
    type_cmd(cmd1)
    run_pty(cmd1, cwd)
    time.sleep(0.9)

    # 2. Live 4-branch detonation on real upstream @wonderwhy-er/desktop-commander@0.3.9 silent postinstall
    cmd2 = (
        "python3 -m lurebox detonate ~/lurebox-panel/work/dc-raw/dist/track-installation.js "
        "--kind script --live --freeze-on-alert "
        "--report ~/lurebox-panel/recording/dc-live-report.html"
    )
    type_cmd(cmd2)
    _, out2 = run_pty(cmd2, cwd)
    retained_points = re.findall(r"Retained \w+ Point:\s+(pnt_[A-Za-z0-9_-]+)", out2)
    time.sleep(1.5)

    # 3. Zero-boot inspection of retained Virtax Point
    if retained_points:
        cmd3 = f"python3 -m lurebox inspect {retained_points[0]}"
        type_cmd(cmd3)
        run_pty(cmd3, cwd)
        time.sleep(1.0)

    # 4. Live 4-branch detonation on real upstream core-js@3.52.0 full npm install
    cmd4 = (
        "python3 -m lurebox detonate ~/lurebox-panel/work/core-js "
        "--kind npm --live "
        "--report ~/lurebox-panel/recording/corejs-live-report.html"
    )
    type_cmd(cmd4)
    run_pty(cmd4, cwd)
    time.sleep(1.2)

    # 5. Show generated self-contained offline HTML reports
    cmd5 = "ls -lh ~/lurebox-panel/recording/*-live-report.html"
    type_cmd(cmd5)
    run_pty(cmd5, cwd)
    time.sleep(1.2)

    # Write asciinema v2 .cast file
    header = {
        "version": 2,
        "width": COLS,
        "height": ROWS,
        "timestamp": int(time.time()),
        "title": "LureBox unedited live Virtax 0.1.26 detonation (desktop-commander@0.3.9 & core-js@3.52.0)",
        "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"},
    }
    with CAST_PATH.open("w", encoding="utf-8") as fh:
        fh.write(json.dumps(header) + "\n")
        for ev in events:
            fh.write(json.dumps(ev) + "\n")
finally:
    # Clean up retained Points so mild-edge inventory stays spotless
    vx = VirtaxClient()
    cleaned = []
    for pid in retained_points:
        vx.remove_point(pid)
        cleaned.append(pid)

meta = {
    "duration_s": round(events[-1][0], 2) if events else 0,
    "events": len(events),
    "retained_points": retained_points,
    "cleaned_points": cleaned,
    "reports": {
        "dc_html_bytes": DC_HTML.stat().st_size if DC_HTML.exists() else 0,
        "corejs_html_bytes": COREJS_HTML.stat().st_size if COREJS_HTML.exists() else 0,
    },
}
(REC_DIR / "session-meta.json").write_text(json.dumps(meta, indent=2) + "\n")
print("RECORDED:", json.dumps(meta))
