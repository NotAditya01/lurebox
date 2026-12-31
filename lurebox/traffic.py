"""Short-lived IPv4 summaries for one Virtax guest. Never request packet dumps."""

import ipaddress
import os
from pathlib import Path
import re
import signal
import subprocess
import threading

LIMIT = 4096
PORT_LIMIT = 64
SUMMARY = re.compile(rb"IP ([0-9.]+)\.\d+ > [0-9.]+\.(\d+): (tcp|UDP)(?:, length)? (\d+)", re.I)


class GuestTraffic:
    def __init__(self, telemetry, machine, guest_ip, seconds):
        self.tel, self.machine = telemetry, machine
        self.ip = str(ipaddress.IPv4Address(guest_ip))
        self.seconds = max(1, min(seconds, 300))
        self.ready = threading.Event()
        self.stats = dict(enabled=False, ready=False, observed=0, dropped=None,
                          truncated=False, failed=True, ports={}, dns_large=0)
        self.captured = None
        self.invalid = False
        self.proc = None

    def observe(self, line):
        match = SUMMARY.fullmatch(line.strip())
        if not match or match[1].decode() != self.ip:
            self.invalid = True
            return
        s = self.stats
        if s["observed"] >= LIMIT:
            return
        s["observed"] += 1
        proto, port = match[3].decode().lower(), int(match[2])
        if port == 53:
            if proto == "udp" and int(match[4]) >= 100:
                s["dns_large"] += 1
        elif proto != "tcp" or port not in (80, 443, 8080):
            key = f"{proto}/{port}"
            ports = s["ports"]
            if key in ports or len(ports) < PORT_LIMIT:
                ports[key] = ports.get(key, 0) + 1
            else:
                s["truncated"] = True
        if s["observed"] >= LIMIT:
            s["truncated"] = True

    def _read(self):
        for line in iter(lambda: self.proc.stdout.readline(512), b""):
            if b"listening on " + self.tel.tap.encode() + b"," in line:
                self.ready.set()
            elif line.startswith(b"IP "):
                self.observe(line)
            elif re.match(rb"\d+ packets? captured", line):
                self.captured = int(line.split()[0])
            elif re.match(rb"\d+ packets? dropped by kernel", line):
                self.stats["dropped"] = int(line.split()[0])
            elif line.strip() and self.ready.is_set() and b"received by filter" not in line:
                self.invalid = True

    def __enter__(self):
        tap = self.tel.tap
        if (self.tel.machine_id != self.machine or not tap or
                not re.fullmatch(r"virt[A-Za-z0-9_-]{1,11}", tap)):
            return self.stats
        try:
            flags = int((Path("/sys/class/net") / tap / "tun_flags").read_text(), 0)
            if not flags & 2:  # IFF_TAP
                return self.stats
            prefix = ["sudo", "-n"] if os.geteuid() else []
            cmd = prefix + ["timeout", "-s", "INT", "-k", "2", str(self.seconds),
                            "tcpdump", "-p", "-Q", "in", "-i", tap, "-nn", "-q", "-t",
                            "--immediate-mode", "-l", "-s", "96", "-c", str(LIMIT),
                            f"ip and src host {self.ip} and (tcp or udp)"]
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         stdin=subprocess.DEVNULL, start_new_session=True,
                                         env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                              "LC_ALL": "C"})
            self.stats["enabled"] = True
            self.reader = threading.Thread(target=self._read, daemon=True)
            self.reader.start()
            self.stats["ready"] = self.ready.wait(3) and self.proc.poll() is None
        except (OSError, ValueError):
            pass
        return self.stats

    def __exit__(self, *_):
        if self.proc is None:
            return
        p = self.proc
        try:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
                rc = p.wait(timeout=4)
                self.reader.join(1)
                s = self.stats
                s["failed"] = bool(rc or self.reader.is_alive() or self.invalid or
                                   self.captured != s["observed"] or s["dropped"] is None)
            else:
                self.reader.join(1)
        except (OSError, subprocess.TimeoutExpired):
            p.kill()
            p.wait(timeout=2)
        finally:
            p.stdout.close()
