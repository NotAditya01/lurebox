"""Host-side iptables/ip6tables containment lock for Virtax microVMs."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import List


FWD_CHAIN = "LUREBOX-FORWARD"
INP_CHAIN = "LUREBOX-INPUT"

IPV4_FWD_RULES = [
    ["-i", "virtax-x+", "-o", "eth0", "-j", "DROP"],
    ["-i", "virtax-net+", "-o", "eth0", "-j", "DROP"],
    ["-s", "10.64.0.0/10", "-o", "eth0", "-j", "DROP"],
    ["-s", "10.70.0.0/16", "-o", "eth0", "-j", "DROP"],
]

IPV6_FWD_RULES = [
    ["-i", "virtax-x+", "-o", "eth0", "-j", "DROP"],
    ["-i", "virtax-net+", "-o", "eth0", "-j", "DROP"],
]

IPV4_INP_RULES = [
    ["-i", "virtax-x+", "-p", "tcp", "--dport", "7400", "-j", "DROP"],
    ["-i", "virtax-net+", "-p", "tcp", "--dport", "7400", "-j", "DROP"],
    ["-s", "10.64.0.0/10", "-p", "tcp", "--dport", "7400", "-j", "DROP"],
    ["-s", "10.70.0.0/16", "-p", "tcp", "--dport", "7400", "-j", "DROP"],
    ["-i", "virtax-x+", "-p", "tcp", "--dport", "7480", "-j", "DROP"],
    ["-s", "10.64.0.0/10", "-p", "tcp", "--dport", "7480", "-j", "DROP"],
    ["-s", "10.70.0.0/16", "-p", "tcp", "--dport", "7480", "-j", "DROP"],
]

IPV6_INP_RULES = [
    ["-i", "virtax-x+", "-p", "tcp", "--dport", "7400", "-j", "DROP"],
    ["-i", "virtax-net+", "-p", "tcp", "--dport", "7400", "-j", "DROP"],
    ["-i", "virtax-x+", "-p", "tcp", "--dport", "7480", "-j", "DROP"],
]


@dataclass
class FirewallStatus:
    locked: bool
    ipv4_forward_ok: bool
    ipv6_forward_ok: bool
    ipv4_input_ok: bool
    ipv6_input_ok: bool
    missing: List[str] = field(default_factory=list)


def _run_ipt(binary: str, args: List[str], check: bool = True) -> subprocess.CompletedProcess:
    cmd = [binary] + args
    if os.geteuid() != 0:
        cmd = ["sudo", "-n"] + cmd
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def _sync_chain(binary: str, parent: str, chain: str, rules: List[List[str]]) -> None:
    _run_ipt(binary, ["-N", chain], check=False)
    _run_ipt(binary, ["-F", chain], check=True)
    for rule in rules:
        _run_ipt(binary, ["-A", chain] + rule, check=True)
    _run_ipt(binary, ["-A", chain, "-j", "RETURN"], check=True)
    res = _run_ipt(binary, ["-C", parent, "-j", chain], check=False)
    if res.returncode != 0:
        _run_ipt(binary, ["-I", parent, "1", "-j", chain], check=True)


def apply_firewall_lock() -> FirewallStatus:
    """Idempotently install IPv4 and IPv6 host containment rules."""
    _sync_chain("iptables", "FORWARD", FWD_CHAIN, IPV4_FWD_RULES)
    _sync_chain("ip6tables", "FORWARD", FWD_CHAIN, IPV6_FWD_RULES)
    _sync_chain("iptables", "INPUT", INP_CHAIN, IPV4_INP_RULES)
    _sync_chain("ip6tables", "INPUT", INP_CHAIN, IPV6_INP_RULES)
    return verify_firewall_locked()


def _check_chain(binary: str, parent: str, chain: str, rules: List[List[str]], missing: List[str]) -> bool:
    ok = True
    if _run_ipt(binary, ["-C", parent, "-j", chain], check=False).returncode != 0:
        missing.append(f"{binary} {parent} -> {chain}")
        return False
    for rule in rules:
        if _run_ipt(binary, ["-C", chain] + rule, check=False).returncode != 0:
            missing.append(f"{binary} {chain} {' '.join(rule)}")
            ok = False
    return ok


def verify_firewall_locked() -> FirewallStatus:
    """Verify all required IPv4/IPv6 containment rules are active."""
    missing: List[str] = []
    v4_fwd = _check_chain("iptables", "FORWARD", FWD_CHAIN, IPV4_FWD_RULES, missing)
    v6_fwd = _check_chain("ip6tables", "FORWARD", FWD_CHAIN, IPV6_FWD_RULES, missing)
    v4_inp = _check_chain("iptables", "INPUT", INP_CHAIN, IPV4_INP_RULES, missing)
    v6_inp = _check_chain("ip6tables", "INPUT", INP_CHAIN, IPV6_INP_RULES, missing)
    return FirewallStatus(
        locked=(v4_fwd and v6_fwd and v4_inp and v6_inp),
        ipv4_forward_ok=v4_fwd,
        ipv6_forward_ok=v6_fwd,
        ipv4_input_ok=v4_inp,
        ipv6_input_ok=v6_inp,
        missing=missing,
    )


def install_systemd_service(repo_dir: str = "/home/boxd/lurebox") -> str:
    """Install and enable a systemd oneshot unit so firewall rules survive reboots."""
    unit_text = f"""[Unit]
Description=LureBox Virtax MicroVM Egress & Host API Firewall Lock
After=network-online.target virtax-worker.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory={repo_dir}
ExecStart=/usr/bin/python3 -m lurebox firewall-lock

[Install]
WantedBy=multi-user.target
"""
    unit_path = Path("/etc/systemd/system/lurebox-firewall.service")
    cmd = ["sudo", "-n", "tee", str(unit_path)] if os.geteuid() != 0 else ["tee", str(unit_path)]
    subprocess.run(cmd, input=unit_text, text=True, capture_output=True, check=True)
    for sc in (["systemctl", "daemon-reload"], ["systemctl", "enable", "lurebox-firewall.service"]):
        full = (["sudo", "-n"] + sc) if os.geteuid() != 0 else sc
        subprocess.run(full, check=True, capture_output=True, text=True)
    return str(unit_path)
