"""Retention and limited inspection for the pinned benign MCP demo."""

from contextlib import contextmanager
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile
import time
from uuid import uuid4

from .firewall import verify_firewall_locked
from .mcp_review import SCRATCH_PATH
from .vx import VirtaxError


FIXTURE_ROOT = Path(__file__).resolve().parents[1] / "fixtures" / "mcp-upgrade"
FIXTURE_DIGESTS = {
    "v1.0.0": {
        "package.json": "77419eca468432a97c0733fe5a862d297b36fc8932edcd42067ac61605652937",
        "server.py": "20624c816d06fb6cdf3f3f589d050175bda1d50c8af29e79cfa19c04a585149e",
    },
    "v1.0.1": {
        "package.json": "7c139a61784978d0eb0c3668d8b22ce95aa7fd0c7aff889de26cdb95d9111be5",
        "server.py": "c6390802ddd941800b839da182bfc14197033b4cefe5513f6bddae6b1cf9b7b8",
    },
}
DEMO_TOOL = "format_release_note"
DEMO_ARGUMENTS = {"subject": "demo", "checks": 3, "approved": True}
MARKER_CONTENT = "lurebox mcp upgrade fixture\n"
RETENTION_SECONDS = 3600
STATE_ROOT = Path.home() / ".local" / "state" / "lurebox"
POINT_NAME = re.compile(r"lb-demo-[a-f0-9]{32}", re.ASCII)
MAX_FIXTURE_FILE_BYTES = 8 * 1024
MAX_FIXTURE_ARCHIVE_BYTES = 32 * 1024

# The guest checks a bounded read of one regular file and emits no file data.
MARKER_CHECK = f"""
import os
import stat

expected = {MARKER_CONTENT.encode()!r}
fd = os.open({SCRATCH_PATH!r}, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_size != len(expected):
        raise SystemExit(1)
    if os.read(fd, len(expected) + 1) != expected:
        raise SystemExit(1)
finally:
    os.close(fd)
"""


def _check_fixture_bytes(stream, digest):
    contents = stream.read(MAX_FIXTURE_FILE_BYTES + 1)
    if (len(contents) > MAX_FIXTURE_FILE_BYTES
            or hashlib.sha256(contents.replace(b"\r\n", b"\n")).hexdigest() != digest):
        raise ValueError("Unexpected demo fixture contents")


def validate_demo_fixture(target, baseline, tool, arguments):
    """Require the repository fixture directories, exact contents and typed arguments."""
    if (tool != DEMO_TOOL or not isinstance(arguments, dict) or arguments != DEMO_ARGUMENTS
            or any(type(arguments[key]) is not type(value) for key, value in DEMO_ARGUMENTS.items())):
        raise ValueError("Unexpected demo tool or arguments")
    for path, version in ((target, "v1.0.1"), (baseline, "v1.0.0")):
        pinned = FIXTURE_ROOT / version
        digests = FIXTURE_DIGESTS[version]
        if (not path or Path(path).resolve() != pinned or pinned.resolve() != pinned
                or {item.name for item in pinned.iterdir()} != digests.keys()):
            raise ValueError("Unexpected demo fixture directory")
        for name, digest in digests.items():
            item = pinned / name
            if item.is_symlink() or not item.is_file():
                raise ValueError("Unexpected demo fixture file")
            with item.open("rb") as stream:
                _check_fixture_bytes(stream, digest)


def validate_demo_archives(target_tar, baseline_tar):
    """Check the actual packed fixture bytes before they enter the lab."""
    for payload, version in ((target_tar, "v1.0.1"), (baseline_tar, "v1.0.0")):
        expected = FIXTURE_DIGESTS[version]
        if not isinstance(payload, bytes) or len(payload) > MAX_FIXTURE_ARCHIVE_BYTES:
            raise ValueError("Unexpected demo archive size")
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(payload)) as compressed:
                raw = compressed.read(MAX_FIXTURE_ARCHIVE_BYTES + 1)
            if len(raw) > MAX_FIXTURE_ARCHIVE_BYTES:
                raise ValueError("Unexpected demo archive size")
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
                members = archive.getmembers()
                if len(members) != len(expected) or {member.name for member in members} != expected.keys():
                    raise ValueError("Unexpected demo archive members")
                for member in members:
                    if (member.type != tarfile.REGTYPE or member.mode & 0o7000
                            or member.size < 0 or member.size > MAX_FIXTURE_FILE_BYTES
                            or member.pax_headers.keys() - {"mtime"}):
                        raise ValueError("Unexpected demo archive entry")
                    with archive.extractfile(member) as stream:
                        _check_fixture_bytes(stream, expected[member.name])
        except (OSError, EOFError, tarfile.TarError) as exc:
            raise ValueError("Invalid demo archive") from exc


def _valid_id(value, prefix=None):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,83}", value):
        return False
    return prefix is None or (value.startswith(prefix + "_") and len(value) > len(prefix) + 1)


@contextmanager
def _locked_state(vx):
    """Serialize operations for this local account and Virtax endpoint."""
    STATE_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = STATE_ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise VirtaxError("Demo state directory is unavailable")
    if os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise VirtaxError("Demo state directory must be private")
    api_tag = hashlib.sha256(vx.api.encode()).hexdigest()[:24]
    slot = STATE_ROOT / f"demo-snapshot-{api_tag}.json"
    with slot.with_suffix(".lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt

            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield slot


def _read_state(slot):
    try:
        record = json.loads(slot.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if (not isinstance(record, dict) or not isinstance(record.get("name"), str)
            or POINT_NAME.fullmatch(record["name"]) is None
            or type(record.get("expires_at")) is not int
            or (record.get("point_id") is not None and not _valid_id(record["point_id"], "pnt"))):
        raise VirtaxError("Demo state is invalid")
    return record


def _write_state(slot, record):
    stream = tempfile.NamedTemporaryFile(dir=slot.parent, mode="w", encoding="utf-8", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump(record, stream)
        temporary.replace(slot)
    finally:
        temporary.unlink(missing_ok=True)


def _owned_point(vx, record, point_id):
    if record is None or record.get("point_id") not in (None, point_id):
        raise VirtaxError("Point is outside demo retention")
    point = vx.find_point(point_id)
    if point.get("id") != point_id or point.get("name") != record["name"]:
        raise VirtaxError("Point is outside demo retention")
    return point


def _boot_disk(point):
    disks = point.get("disks")
    if (point.get("ready") is not True or not isinstance(disks, list) or len(disks) != 1
            or not isinstance(disks[0], dict) or not _valid_id(disks[0].get("disk"), "dsk")):
        raise VirtaxError("Demo Point boot disk is unavailable")
    return disks[0]["disk"]


def _created_id(items, name, prefix):
    if not isinstance(items, list):
        raise VirtaxError("Demo inventory is unavailable")
    matches = [item.get("id") for item in items if isinstance(item, dict) and item.get("name") == name]
    if matches and (len(matches) != 1 or not _valid_id(matches[0], prefix)):
        raise VirtaxError("Demo resource identity is ambiguous")
    return matches[0] if matches else None


def retain_demo_snapshot(vx, runtime_machine_id):
    """Keep one opt-in demo Point until the operator removes it."""
    if not _valid_id(runtime_machine_id, "mch") or verify_firewall_locked().locked is not True:
        raise VirtaxError("Demo capture prerequisites are unavailable")
    with _locked_state(vx) as slot:
        if _read_state(slot) is not None:
            raise VirtaxError("Remove the existing demo Point before retaining another")
        record = {"name": f"lb-demo-{uuid4().hex}", "expires_at": int(time.time()) + RETENTION_SECONDS}
        _write_state(slot, record)
        try:
            point_id, _ = vx.capture_point(runtime_machine_id, record["name"])
            if not _valid_id(point_id, "pnt"):
                raise VirtaxError("Demo Point ID is invalid")
            _boot_disk(_owned_point(vx, record, point_id))
            _write_state(slot, {**record, "point_id": point_id})
        except BaseException:
            # Capture may have committed before its command failed. Reconcile the
            # single reserved name, leaving the slot in place if cleanup fails.
            created = _created_id(vx.list_points(), record["name"], "pnt")
            if created is not None:
                _owned_point(vx, record, created)
                vx.remove_point(created)
            slot.unlink()
            raise
        expiry = datetime.fromtimestamp(record["expires_at"], timezone.utc).isoformat()
        return {"point_id": point_id, "expires_at": expiry}


def _find_child(vx, kind, name, prefix):
    listing = vx.run_vx_json([kind, "list"], timeout=15)
    if isinstance(listing, dict):
        key = {"machine": "machines", "disk": "disks", "network": "networks"}[kind]
        listing = listing.get(key, listing.get("items"))
    return _created_id(listing, name, prefix)


def _check_in_copy(vx, point_id, source_disk):
    token = uuid4().hex
    name = f"lb-demo-show-{token}"
    subnet = f"10.70.{128 + int(token[:2], 16) % 127}"
    network = disk = machine = None
    attempted = set()
    try:
        attempted.add("network")
        net_id = vx.create_network(f"{name}-net", f"{subnet}.0/24")
        if not _valid_id(net_id):
            raise VirtaxError("Invalid demo network ID")
        network = net_id
        attempted.add("disk")
        disk_id, _ = vx.copy_disk(source_disk, f"{name}-disk")
        if not _valid_id(disk_id, "dsk") or disk_id == source_disk:
            raise VirtaxError("Demo disk was not copied")
        disk = disk_id
        if verify_firewall_locked().locked is not True:
            raise VirtaxError("Demo firewall is unavailable")
        attempted.add("machine")
        machine_id, _ = vx.create_machine_from_point(
            disk_id=disk, point_id=point_id, name=f"{name}-vm", net_id=network,
            ip=f"{subnet}.10", egress="eth0=none",
        )
        if not _valid_id(machine_id, "mch"):
            raise VirtaxError("Invalid demo machine ID")
        machine = machine_id
        response = vx.exec(machine, ["/usr/bin/python3", "-I", "-S", "-c", MARKER_CHECK],
                           user="dev", timeout=5)
        if response.returncode != 0 or response.stdout or response.stderr:
            raise VirtaxError("Demo marker could not be verified")
    finally:
        cleanup_failed = False
        machine_removed = False
        machine_cleanup_failed = False
        for kind, suffix, prefix, resource, remove in (
            ("machine", "vm", "mch", machine, vx.stop_and_remove_machine),
            ("disk", "disk", "dsk", disk, vx.remove_disk),
            ("network", "net", None, network, vx.remove_network),
        ):
            if kind not in attempted:
                continue
            if kind == "disk" and machine_removed:
                continue  # Machine removal already removes all attached disks.
            try:
                if resource is None or (kind == "disk" and machine_cleanup_failed):
                    resource = _find_child(vx, kind, f"{name}-{suffix}", prefix)
                if resource and resource != source_disk:
                    remove(resource)
                    machine_removed = kind == "machine"
            except Exception:
                cleanup_failed = True
                machine_cleanup_failed = kind == "machine"
        if cleanup_failed:
            raise VirtaxError("Demo copy cleanup failed") from None


def show_demo_snapshot(vx, point_id):
    """Verify the fixed marker in a disposable, air-gapped copy."""
    if not _valid_id(point_id, "pnt") or verify_firewall_locked().locked is not True:
        raise VirtaxError("Demo inspection prerequisites are unavailable")
    with _locked_state(vx) as slot:
        record = _read_state(slot)
        if record is None or record.get("point_id") is None or time.time() >= record["expires_at"]:
            raise VirtaxError("Demo Point is unavailable or expired")
        source_disk = _boot_disk(_owned_point(vx, record, point_id))
        _check_in_copy(vx, point_id, source_disk)
    return MARKER_CONTENT.rstrip("\n")


def remove_demo_snapshot(vx, point_id):
    """Delete the exact managed Point, including after expiry."""
    if not _valid_id(point_id, "pnt"):
        raise VirtaxError("Invalid demo Point ID")
    with _locked_state(vx) as slot:
        record = _read_state(slot)
        if record is None or record.get("point_id") not in (None, point_id):
            raise VirtaxError("Point is outside demo retention")
        try:
            point = vx.find_point(point_id)
        except Exception:
            # A successful earlier delete or manual cleanup may have removed the
            # Point before its slot was cleared. Require positive inventory evidence.
            if record.get("point_id") != point_id:
                raise
            points = vx.list_points()
            if (_created_id(points, record["name"], "pnt") is not None
                    or any(item.get("id") == point_id for item in points if isinstance(item, dict))):
                raise
        else:
            if point.get("id") != point_id or point.get("name") != record["name"]:
                raise VirtaxError("Point is outside demo retention")
            vx.remove_point(point_id)
        slot.unlink()
    return "Demo Point removed."
