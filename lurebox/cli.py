"""Command-line interface for LureBox."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import List, Optional

from .firewall import apply_firewall_lock, install_systemd_service, verify_firewall_locked
from .orchestrator import detonate
from .presentation import Live, render_html
from .sinkhole import ensure_sinkhole_point
from .verdict import format_terminal_report
from .vx import VirtaxClient


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lurebox",
        description="Fork a warm dev-box Virtax Point into 4 flat air-gapped microVMs to detonate packages/MCPs/skills.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    fw = sub.add_parser("firewall-lock", help="Apply or verify host iptables/ip6tables microVM egress lock.")
    fw.add_argument("--check", action="store_true", help="Only verify without modifying iptables.")
    fw.add_argument("--install-service", action="store_true", help="Install & enable lurebox-firewall.service.")

    ps = sub.add_parser("point-status", help="Inspect golden Points (devbox-golden & sinkhole-golden).")
    ps.add_argument("--point", default="devbox-golden", help="Golden devbox Point name or ID.")
    ps.add_argument("--ensure-sinkhole", action="store_true", help="Build sinkhole-golden Point if missing.")

    inspect = sub.add_parser("inspect", help="Show Point metadata without booting it.")
    inspect.add_argument("point")

    snapshot = sub.add_parser("demo-snapshot", help="Read the fixed fixture marker or remove a demo Point.")
    snapshot.add_argument("action", choices=("show", "remove"))
    snapshot.add_argument("point", help="Exact retained demo Point ID.")

    det = sub.add_parser("detonate", help="Run a 4-branch flat CoW detonation against a local package/MCP/script.")
    det.add_argument("target", help="Path to local package directory, MCP server, or script.")
    det.add_argument("--point", default="devbox-golden", help="Golden dev-box Point name or ID.")
    det.add_argument(
        "--kind",
        default="auto",
        choices=["auto", "npm", "python", "mcp", "script"],
        help="Target workload type (default: auto).",
    )
    det.add_argument("--baseline", default=None, help="Optional clean v1 path for Branch 4 version diff.")
    det.add_argument("--runtime-cmd", default=None, help="Optional custom runtime trigger command inside guest.")
    det.add_argument("--mcp-tool", help="Compare this named MCP tool in runtime and baseline.")
    det.add_argument("--mcp-arguments", metavar="JSON", help="Use this JSON argument object for both calls.")
    det.add_argument("--timeout", type=int, default=25, help="Per-branch command timeout in seconds.")
    det.add_argument("--live", action="store_true", help="Show branch progress on stderr.")
    det.add_argument("--report", type=Path, metavar="FILE", help="Create a new offline HTML summary.")
    det.add_argument("--json-out", default=None, help="Write full structured JSON report to this path.")
    det.add_argument("--json", action="store_true", dest="print_json", help="Print JSON report to stdout.")
    det.add_argument("--keep-vms", action="store_true", help="Keep forked VMs/networks after run (debug only).")
    det.add_argument("--time-jump", action="store_true", help="Run a post-install child 14 days ahead.")
    det.add_argument("--jump-days", type=int, default=14, help="Guest clock advance with --time-jump.")
    det.add_argument("--freeze-on-alert", action="store_true", help="Retain malicious branch Points.")
    det.add_argument("--retain-demo-snapshot", action="store_true", help="Keep one Point for the pinned MCP demo.")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "firewall-lock":
        status = verify_firewall_locked() if args.check else apply_firewall_lock()
        if args.install_service:
            unit = install_systemd_service()
            print(f"Installed systemd unit: {unit}")
        print(json.dumps(status.__dict__, indent=2))
        return 0 if status.locked else 1

    if args.command == "inspect":
        try:
            point = VirtaxClient().find_point(args.point)
            if not re.fullmatch(r"pnt_[A-Za-z0-9_-]+", point["id"]):
                raise ValueError("Invalid Point ID")
            print(json.dumps({"id": point["id"], "ready": point.get("ready") is True,
                              "disk_count": len(point.get("disks") or [])}))
            return 0
        except Exception:
            print("Point metadata unavailable", file=sys.stderr)
            return 1

    if args.command == "point-status":
        vx = VirtaxClient()
        golden = vx.find_point(args.point)
        out = {"devbox_golden": {"id": golden["id"], "name": golden["name"], "ready": golden["ready"]}}
        if args.ensure_sinkhole:
            sink = ensure_sinkhole_point(vx)
            out["sinkhole_golden"] = {"id": sink["id"], "name": sink["name"], "ready": sink["ready"]}
        print(json.dumps(out, indent=2))
        return 0

    if args.command == "demo-snapshot":
        from .demo_snapshot import remove_demo_snapshot, show_demo_snapshot

        try:
            operation = show_demo_snapshot if args.action == "show" else remove_demo_snapshot
            result = operation(VirtaxClient(), args.point)
        except Exception:
            print("Demo snapshot operation failed. Check the Point, expiry and lab setup.", file=sys.stderr)
            return 1
        print(result)
        return 0

    if args.command == "detonate":
        mcp_options = {}
        if args.mcp_tool is not None or args.mcp_arguments is not None:
            try:
                arguments = json.loads(args.mcp_arguments) if args.mcp_arguments is not None else {}
                if not args.mcp_tool or not isinstance(arguments, dict):
                    raise ValueError
            except ValueError:
                print("Supply a named MCP tool and a valid JSON argument object.", file=sys.stderr)
                return 1
            mcp_options = dict(mcp_tool=args.mcp_tool, mcp_arguments=arguments)
        if args.retain_demo_snapshot:
            from .demo_snapshot import retain_demo_snapshot, validate_demo_archives, validate_demo_fixture

            try:
                if (not mcp_options or args.keep_vms or args.freeze_on_alert or args.time_jump
                        or args.runtime_cmd or args.kind not in ("auto", "mcp") or args.point != "devbox-golden"):
                    raise ValueError
                validate_demo_fixture(args.target, args.baseline, args.mcp_tool, arguments)
            except (ValueError, OSError):
                print("Snapshot retention requires the pinned MCP demo and its documented arguments.", file=sys.stderr)
                return 1
            mcp_options["runtime_capture"] = retain_demo_snapshot
            mcp_options["validate_archives"] = validate_demo_archives
        outputs = [Path(path) for path in (args.report, args.json_out) if path is not None]
        try:
            if (len({p.resolve() for p in outputs}) != len(outputs)
                    or any(p.exists() or p.is_symlink() or not p.parent.is_dir() for p in outputs)):
                raise ValueError
        except (ValueError, OSError, RuntimeError):
            print("Choose distinct new output files in existing directories.", file=sys.stderr)
            return 1
        live = Live(sys.stderr, args.time_jump) if args.live else None
        try:
            report = detonate(
                observer=live,
                target_path=args.target,
                point_name=args.point,
                kind=args.kind,
                baseline_path=args.baseline,
                runtime_cmd=args.runtime_cmd,
                timeout_s=args.timeout,
                keep_vms=args.keep_vms,
                time_jump=args.time_jump,
                jump_days=args.jump_days,
                freeze_on_alert=args.freeze_on_alert,
                **mcp_options,
            )
        except Exception as exc:
            if live:
                live.stop()
            # vx exceptions can contain command arguments and guest output.
            print(f"Detonation failed ({type(exc).__name__}). Check target, options and lab setup.", file=sys.stderr)
            return 1
        write_failed = False
        try:
            if args.json_out:
                with Path(args.json_out).open("x", encoding="utf-8") as stream:
                    json.dump(report, stream, indent=2)
            if args.report:
                html = render_html(report)
                with args.report.open("x", encoding="utf-8") as stream:
                    stream.write(html)
        except OSError:
            print("Could not create output file.", file=sys.stderr)
            write_failed = True
        if args.print_json:
            print(json.dumps(report, indent=2))
        else:
            print(format_terminal_report(report))
        return 1 if write_failed or report.get("errors") else 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
