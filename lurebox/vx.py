"""Thin, verified wrapper around the Virtax 0.1.26 (`vx`) CLI and host telemetry."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_VX_BIN = "/home/boxd/.local/bin/vx"
DEFAULT_API_KEY_FILE = "/home/boxd/virtax-one/.virtax-state/api-key"
HELD_JSON_PATH = "/var/lib/virtax/worker/held.json"


@dataclass
class ExecResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int


@dataclass
class HostTelemetry:
    machine_id: str
    cow_depth: Optional[int] = None
    parent_region: Optional[str] = None
    own_region: Optional[str] = None
    tap: Optional[str] = None
    vmm_pid: Optional[int] = None
    vmm_rss_kib: Optional[int] = None
    vmm_pss_kib: Optional[int] = None
    vmm_pss_dirty_kib: Optional[int] = None
    vmm_private_dirty_kib: Optional[int] = None
    virtax_mem_rss_kib: Optional[int] = None
    virtax_mem_dirty_kib: Optional[int] = None


class VirtaxError(RuntimeError):
    """Raised when a Virtax CLI call fails."""


class MachineCleanupError(VirtaxError):
    def __init__(self, failures):
        self.failures = failures
        super().__init__("Machine cleanup failed during " + ", ".join(failures))


class VirtaxClient:
    def __init__(
        self,
        vx_bin: Optional[str] = None,
        api: Optional[str] = None,
        api_key_file: str = DEFAULT_API_KEY_FILE,
    ) -> None:
        self.vx_bin = vx_bin or os.environ.get("LUREBOX_VX_BIN", DEFAULT_VX_BIN)
        self.api = api or os.environ.get("VIRTAX_API") or self._detect_host_ip()
        self._api_key = os.environ.get("VIRTAX_API_KEY") or self._read_api_key(api_key_file)

    @staticmethod
    def _detect_host_ip() -> str:
        res = subprocess.run(
            ["ip", "-4", "addr", "show", "dev", "eth0"],
            capture_output=True,
            text=True,
            check=True,
        )
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", res.stdout)
        if not m:
            raise VirtaxError("Could not detect IPv4 address on eth0 for VIRTAX_API")
        return m.group(1)

    @staticmethod
    def _read_api_key(path: str) -> str:
        p = Path(path)
        if not p.exists():
            raise VirtaxError(f"Virtax API key file not found at {path}; set VIRTAX_API_KEY")
        return p.read_text(encoding="utf-8").strip()

    def _env(self) -> Dict[str, str]:
        env = dict(os.environ)
        env["VIRTAX_API"] = self.api
        env["VIRTAX_API_KEY"] = self._api_key
        path_parts = env.get("PATH", "").split(":")
        for extra in ("/home/boxd/.local/bin", "/usr/local/bin", "/usr/sbin", "/sbin"):
            if extra not in path_parts:
                path_parts.insert(0, extra)
        env["PATH"] = ":".join(path_parts)
        return env

    def run_vx(
        self,
        args: List[str],
        *,
        json_out: bool = False,
        stdin_bytes: Optional[bytes] = None,
        timeout: int = 60,
        check: bool = True,
    ) -> subprocess.CompletedProcess:
        cmd = [self.vx_bin] + args
        if json_out and "--json" not in args:
            cmd.append("--json")
        res = subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=True,
            env=self._env(),
            timeout=timeout,
        )
        if check and res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            out = res.stdout.decode("utf-8", errors="replace").strip()
            raise VirtaxError(f"vx {' '.join(args)} failed (rc={res.returncode}): {err or out}")
        return res

    def run_vx_json(self, args: List[str], *, timeout: int = 60) -> Any:
        res = self.run_vx(args, json_out=True, timeout=timeout, check=True)
        raw = res.stdout.decode("utf-8", errors="replace").strip()
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise VirtaxError(f"vx {' '.join(args)} returned non-JSON: {raw[:200]}") from exc

    def list_points(self) -> List[Dict[str, Any]]:
        data = self.run_vx_json(["point", "list"])
        if isinstance(data, list):
            return data
        return data.get("points", data.get("items", []))

    def find_point(self, name_or_id: str) -> Dict[str, Any]:
        if name_or_id.startswith("pnt_"):
            return self.run_vx_json(["point", "get", name_or_id])
        matches = [p for p in self.list_points() if p.get("name") == name_or_id and p.get("ready")]
        if not matches:
            raise VirtaxError(f"Ready Virtax point '{name_or_id}' not found")
        matches.sort(key=lambda p: p.get("made", ""), reverse=True)
        return self.run_vx_json(["point", "get", matches[0]["id"]])

    def remove_point(self, point_id: str) -> None:
        self.run_vx(["point", "remove", point_id])

    def list_disks(self) -> List[Dict[str, Any]]:
        data = self.run_vx_json(["disk", "list"])
        return data if isinstance(data, list) else data.get("disks", data.get("items", []))

    def find_disk(self, name_or_id: str) -> Dict[str, Any]:
        if name_or_id.startswith("dsk_"):
            return self.run_vx_json(["disk", "get", name_or_id])
        matches = [d for d in self.list_disks() if d.get("name") == name_or_id]
        if not matches:
            raise VirtaxError(f"Virtax disk '{name_or_id}' not found")
        return matches[0]

    def create_network(self, name: str, cidr: str) -> str:
        data = self.run_vx_json(["network", "create", "--name", name, "--range", cidr])
        return data["id"]

    def remove_network(self, net_id: str) -> None:
        self.run_vx(["network", "remove", net_id])

    def copy_disk(self, src_disk_id: str, name: str) -> Tuple[str, int]:
        t0 = time.monotonic()
        data = self.run_vx_json(["disk", "copy", src_disk_id, "--name", name])
        disk_id = data["id"]
        try:
            self.run_vx(["disk", "wait", disk_id], timeout=60)
        except BaseException:
            self.remove_disk(disk_id)
            raise
        return disk_id, int((time.monotonic() - t0) * 1000)

    def remove_disk(self, disk_id: str) -> None:
        self.run_vx(["disk", "remove", disk_id])

    def create_machine_from_point(
        self,
        *,
        disk_id: str,
        point_id: str,
        name: str,
        net_id: str,
        ip: str,
        egress: str = "eth0=none",
    ) -> Tuple[str, int]:
        t0 = time.monotonic()
        data = self.run_vx_json(
            [
                "machine",
                "create",
                disk_id,
                "--point",
                point_id,
                "--name",
                name,
                "--net",
                f"eth0={net_id}:{ip}",
                "--egress",
                egress,
                "--wait",
            ],
            timeout=60,
        )
        return data["id"], int((time.monotonic() - t0) * 1000)

    def create_machine(
        self,
        *,
        disk_id: str,
        name: str,
        cpus: int,
        memory: str,
        net_id: str,
        ip: str,
        command: List[str],
        args: List[str],
        egress: str = "eth0=none",
        env: Optional[Dict[str, str]] = None,
    ) -> Tuple[str, int]:
        t0 = time.monotonic()
        cmd = [
            "machine",
            "create",
            disk_id,
            "--name",
            name,
            "--cpus",
            str(cpus),
            "--memory",
            memory,
            "--net",
            f"eth0={net_id}:{ip}",
            "--egress",
            egress,
        ]
        for k, v in (env or {}).items():
            cmd.extend(["--env", f"{k}={v}"])
        for word in command:
            cmd.extend(["--command", word])
        cmd.extend(["--wait", "--json"])
        if args:
            cmd.append("--")
            cmd.extend(args)
        data = self.run_vx_json(cmd, timeout=60)
        return data["id"], int((time.monotonic() - t0) * 1000)

    def capture_point(self, machine_id: str, name: str) -> Tuple[str, int]:
        t0 = time.monotonic()
        data = self.run_vx_json(["machine", "capture", machine_id, "--name", name])
        pid = data["id"]
        try:
            self.run_vx(["point", "wait", pid], timeout=60)
        except BaseException:
            self.remove_point(pid)
            raise
        return pid, int((time.monotonic() - t0) * 1000)

    def exec(
        self,
        machine_id: str,
        command: List[str],
        *,
        user: str = "root",
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: int = 30,
        stdin_bytes: Optional[bytes] = None,
    ) -> ExecResult:
        cmd = ["machine", "exec", "--no-terminal", "--user", user, "--timeout", f"{timeout}s"]
        if cwd:
            cmd.extend(["--cwd", cwd])
        if stdin_bytes is not None:
            cmd.append("--input")
        for k, v in (env or {}).items():
            cmd.extend(["--env", f"{k}={v}"])
        cmd.append(machine_id)
        cmd.append("--")
        cmd.extend(command)
        t0 = time.monotonic()
        res = self.run_vx(cmd, stdin_bytes=stdin_bytes, timeout=timeout + 15, check=False)
        return ExecResult(
            returncode=res.returncode,
            stdout=res.stdout.decode("utf-8", errors="replace"),
            stderr=res.stderr.decode("utf-8", errors="replace"),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )

    def fs_write(self, machine_id: str, remote_path: str, content: bytes) -> None:
        self.run_vx(["machine", "fs", "write", machine_id, remote_path], stdin_bytes=content, timeout=30)

    def fs_read(self, machine_id: str, remote_path: str) -> bytes:
        res = self.run_vx(["machine", "fs", "read", machine_id, remote_path], timeout=30)
        return res.stdout

    def stop_machine_keep_disk(self, machine_id: str) -> None:
        self.run_vx(["machine", "stop", machine_id, "--force", "--wait"], check=False, timeout=30)
        self.run_vx(["machine", "remove", machine_id], check=False, timeout=30)

    def stop_and_remove_machine(self, machine_id: str) -> None:
        failures = {}
        for operation, flags in (("stop", ["--force", "--wait"]), ("remove", ["--disks", "all"])):
            try:
                self.run_vx(["machine", operation, machine_id, *flags], timeout=30)
            except Exception as exc:
                failures[operation] = exc
        if failures:
            raise MachineCleanupError(failures)

    def read_host_telemetry(self, machine_id: str) -> HostTelemetry:
        tel = HostTelemetry(machine_id=machine_id)
        cmd = ["sudo", "-n", "cat", HELD_JSON_PATH] if os.geteuid() != 0 else ["cat", HELD_JSON_PATH]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode == 0:
            try:
                held = json.loads(res.stdout)
                entry = held.get(machine_id)
                if entry:
                    regions = entry.get("regions") or []
                    if regions:
                        r0 = regions[0]
                        under = r0.get("under") or []
                        tel.cow_depth = len(under)
                        tel.parent_region = under[0] if under else None
                        tel.own_region = r0.get("own")
                    taps = entry.get("taps") or []
                    if isinstance(taps, list) and len(taps) == 1 and isinstance(taps[0], str):
                        tel.tap = taps[0]
            except json.JSONDecodeError:
                pass
        if tel.tap:
            self._populate_vmm_memory_stats(tel)
        return tel

    @staticmethod
    def _parse_smaps_kv(text: str) -> Dict[str, int]:
        vals: Dict[str, int] = {}
        for line in text.splitlines():
            m = re.match(r"^([A-Za-z0-9_]+):\s+(\d+)\s+kB", line)
            if m:
                vals[m.group(1)] = int(m.group(2))
        return vals

    def _populate_vmm_memory_stats(self, tel: HostTelemetry) -> None:
        """Match the host virtax-vmm process via TAP fdinfo and read CoW dirty RAM from smaps."""
        if not tel.tap:
            return
        prefix = ["sudo", "-n"] if os.geteuid() != 0 else []
        pgrep = subprocess.run(
            ["pgrep", "-f", "/usr/local/bin/virtax-vmm"],
            capture_output=True,
            text=True,
            check=False,
        )
        if pgrep.returncode != 0:
            return
        matched_pid: Optional[int] = None
        for pid_str in pgrep.stdout.split():
            if not pid_str.isdigit():
                continue
            chk = subprocess.run(
                prefix + ["grep", "-Frq", "--", tel.tap, f"/proc/{pid_str}/fdinfo"],
                capture_output=True,
                text=True,
                check=False,
            )
            if chk.returncode == 0:
                matched_pid = int(pid_str)
                break
        if matched_pid is None:
            return
        tel.vmm_pid = matched_pid

        rollup = subprocess.run(
            prefix + ["cat", f"/proc/{matched_pid}/smaps_rollup"],
            capture_output=True,
            text=True,
            check=False,
        )
        if rollup.returncode == 0:
            kv = self._parse_smaps_kv(rollup.stdout)
            tel.vmm_rss_kib = kv.get("Rss")
            tel.vmm_pss_kib = kv.get("Pss")
            tel.vmm_pss_dirty_kib = kv.get("Pss_Dirty")
            tel.vmm_private_dirty_kib = kv.get("Private_Dirty")

        smaps = subprocess.run(
            prefix + ["cat", f"/proc/{matched_pid}/smaps"],
            capture_output=True,
            text=True,
            check=False,
        )
        if smaps.returncode == 0:
            in_virtax_mem = False
            vma_lines: List[str] = []
            for line in smaps.stdout.splitlines():
                if re.match(r"^[0-9a-f]+-[0-9a-f]+\s+", line):
                    in_virtax_mem = "/dev/virtax-memory" in line
                    continue
                if in_virtax_mem:
                    vma_lines.append(line)
            if vma_lines:
                vkv = self._parse_smaps_kv("\n".join(vma_lines))
                tel.virtax_mem_rss_kib = vkv.get("Rss")
                dirty = (vkv.get("Private_Dirty", 0) or 0) + (vkv.get("Shared_Dirty", 0) or 0)
                tel.virtax_mem_dirty_kib = dirty
