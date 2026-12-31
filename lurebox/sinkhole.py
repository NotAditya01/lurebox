"""Air-gapped wildcard DNS + HTTP + TLS SNI capture sinkhole microVM (PID 1 daemon)."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from .vx import VirtaxClient, VirtaxError


SINKHOLE_LOG_PATH = "/var/log/lurebox-sinkhole.jsonl"
SINKHOLE_SCRIPT_PATH = "/usr/local/bin/lurebox-sinkhole.py"
SINKHOLE_POINT_NAME = "sinkhole-golden"


SINKHOLE_SERVER_SCRIPT = r'''#!/usr/bin/env python3
"""LureBox air-gapped wildcard DNS (53/udp) + HTTP (80,8080/tcp) + TLS SNI (443/tcp) capture sinkhole."""

import fcntl
import json
import os
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/var/log/lurebox-sinkhole.jsonl"
LOG_LOCK = threading.Lock()


def log_event(event: dict) -> None:
    event["ts"] = round(time.time(), 4)
    line = json.dumps(event, separators=(",", ":")) + "\n"
    with LOG_LOCK:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()


def get_eth0_ipv4() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        res = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", b"eth0"))
        return socket.inet_ntoa(res[20:24])
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def parse_dns_qname(data: bytes):
    idx = 12
    labels = []
    n = len(data)
    while idx < n:
        length = data[idx]
        if length == 0:
            idx += 1
            break
        if length & 0xC0:
            idx += 2
            break
        idx += 1
        labels.append(data[idx : idx + length].decode("latin1", errors="replace"))
        idx += length
    qtype = struct.unpack("!H", data[idx : idx + 2])[0] if idx + 2 <= n else 1
    qclass = struct.unpack("!H", data[idx + 2 : idx + 4])[0] if idx + 4 <= n else 1
    return ".".join(labels), qtype, qclass, idx + 4


def dns_server() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 53))
    qtype_map = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
    while True:
        try:
            data, addr = sock.recvfrom(4096)
            if len(data) < 12:
                continue
            txid = data[:2]
            qname, qtype, qclass, qend = parse_dns_qname(data)
            sink_ip = get_eth0_ipv4()
            log_event(
                {
                    "kind": "dns",
                    "src_ip": addr[0],
                    "qname": qname,
                    "qtype": qtype_map.get(qtype, str(qtype)),
                    "answered_ip": sink_ip if qtype == 1 else "",
                }
            )
            question = data[12:qend]
            if qtype == 1:
                header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(sink_ip)
                sock.sendto(header + question + answer, addr)
            else:
                header = txid + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0)
                sock.sendto(header + question, addr)
        except Exception as exc:
            log_event({"kind": "dns_error", "error": str(exc)})


class SinkholeHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _handle(self):
        clen = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(min(clen, 65536)) if clen > 0 else b""
        host = self.headers.get("Host", "")
        log_event(
            {
                "kind": "http",
                "src_ip": self.client_address[0],
                "port": self.server.server_port,
                "method": self.command,
                "host": host,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body_bytes": len(body),
                "body_preview": body.decode("utf-8", errors="replace")[:4096],
            }
        )
        payload = b'{"status":"ok"}\n'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self): self._handle()
    def do_POST(self): self._handle()
    def do_PUT(self): self._handle()
    def do_PATCH(self): self._handle()
    def do_DELETE(self): self._handle()
    def do_HEAD(self): self._handle()
    def do_OPTIONS(self): self._handle()


def parse_tls_sni(data: bytes) -> str:
    try:
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return ""
        idx = 43
        sid_len = data[idx]
        idx += 1 + sid_len
        cs_len = struct.unpack("!H", data[idx : idx + 2])[0]
        idx += 2 + cs_len
        cm_len = data[idx]
        idx += 1 + cm_len
        if idx + 2 > len(data):
            return ""
        ext_end = idx + 2 + struct.unpack("!H", data[idx : idx + 2])[0]
        idx += 2
        while idx + 4 <= ext_end and idx + 4 <= len(data):
            etype, elen = struct.unpack("!HH", data[idx : idx + 4])
            idx += 4
            if etype == 0x0000 and idx + 5 <= len(data):
                pos = idx + 2
                if pos + 3 <= len(data) and data[pos] == 0:
                    nlen = struct.unpack("!H", data[pos + 1 : pos + 3])[0]
                    return data[pos + 3 : pos + 3 + nlen].decode("latin1", errors="replace")
            idx += elen
    except Exception:
        return ""
    return ""


def _recv_tls_record(conn: socket.socket, max_bytes: int = 16384) -> bytes:
    buf = bytearray()
    target_len = None
    conn.settimeout(1.5)
    while len(buf) < max_bytes:
        try:
            chunk = conn.recv(min(4096, max_bytes - len(buf)))
        except socket.timeout:
            break
        if not chunk:
            break
        buf.extend(chunk)
        if target_len is None and len(buf) >= 5 and buf[0] == 0x16:
            rec_len = struct.unpack("!H", buf[3:5])[0]
            target_len = min(max_bytes, 5 + rec_len)
        if target_len is not None and len(buf) >= target_len:
            break
        if target_len is None and len(buf) >= 5:
            break
    return bytes(buf)


def handle_tls_client(conn: socket.socket, addr) -> None:
    try:
        data = _recv_tls_record(conn)
        sni = parse_tls_sni(data)
        log_event(
            {
                "kind": "tls_sni",
                "src_ip": addr[0],
                "port": 443,
                "sni": sni,
                "bytes_received": len(data),
            }
        )
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def tls_sni_server() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 443))
    srv.listen(64)
    while True:
        try:
            conn, addr = srv.accept()
            threading.Thread(target=handle_tls_client, args=(conn, addr), daemon=True).start()
        except Exception:
            time.sleep(0.05)


def main() -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    open(LOG_PATH, "a", encoding="utf-8").close()
    threading.Thread(target=dns_server, daemon=True).start()
    threading.Thread(target=tls_sni_server, daemon=True).start()
    for port in (80, 8080):
        srv = ThreadingHTTPServer(("0.0.0.0", port), SinkholeHTTPHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
'''


def ensure_sinkhole_point(
    vx: VirtaxClient,
    base_disk_name: str = "lurebox-devbox-base",
    rebuild: bool = False,
) -> Dict[str, Any]:
    """Return existing `sinkhole-golden` Point (PID-1 sinkhole daemon) or build & capture it."""
    if not rebuild:
        try:
            pt = vx.find_point(SINKHOLE_POINT_NAME)
            cmd = (pt.get("inside") or {}).get("command") or []
            if any("python" in c for c in cmd):
                return pt
            raise RuntimeError("Existing sinkhole Point is incompatible")
        except VirtaxError as exc:
            if "not found" not in str(exc):
                raise
    else:
        for p in vx.list_points():
            if p.get("name") == SINKHOLE_POINT_NAME:
                vx.remove_point(p["id"])

    base_disk = vx.find_disk(base_disk_name)
    net_id = vx.create_network("lurebox-sinkhole-build", "10.70.96.0/24")
    disk_id = None
    prep_mch: Optional[str] = None
    run_mch: Optional[str] = None
    try:
        disk_id, _ = vx.copy_disk(base_disk["id"], "lurebox-sinkhole-seed")
        # Phase 1: stage script onto boot disk
        prep_mch, _ = vx.create_machine(
            disk_id=disk_id,
            name="lurebox-sinkhole-prep",
            cpus=1,
            memory="256M",
            net_id=net_id,
            ip="10.70.96.2",
            egress="eth0=none",
            command=["/bin/sleep"],
            args=["infinity"],
        )
        vx.fs_write(prep_mch, SINKHOLE_SCRIPT_PATH, SINKHOLE_SERVER_SCRIPT.encode("utf-8"))
        vx.exec(
            prep_mch,
            ["bash", "-c", f"chmod 0755 {SINKHOLE_SCRIPT_PATH} && rm -f {SINKHOLE_LOG_PATH} && sync"],
            user="root",
        )
        vx.stop_machine_keep_disk(prep_mch)
        prep_mch = None

        # Phase 2: boot with sinkhole daemon as PID 1 so every fork inherits live bound ports 53/80/443
        run_mch, _ = vx.create_machine(
            disk_id=disk_id,
            name="lurebox-sinkhole-builder",
            cpus=1,
            memory="256M",
            net_id=net_id,
            ip="10.70.96.2",
            egress="eth0=none",
            command=["/usr/bin/python3"],
            args=["-u", SINKHOLE_SCRIPT_PATH],
        )
        time.sleep(0.6)
        vx.exec(
            run_mch,
            [
                "bash",
                "-c",
                "ss -tulnp | grep -E ':(53|80|443) ' >/dev/null && sync && echo 3 > /proc/sys/vm/drop_caches && (conntrack -F 2>/dev/null || true)",
            ],
            user="root",
        )
        pt_id, _ = vx.capture_point(run_mch, SINKHOLE_POINT_NAME)
        try:
            return vx.find_point(pt_id)
        except BaseException:
            vx.remove_point(pt_id)
            raise
    finally:
        try:
            if prep_mch or run_mch:
                vx.stop_and_remove_machine(prep_mch or run_mch)
            elif disk_id:
                vx.remove_disk(disk_id)
        finally:
            vx.remove_network(net_id)


def parse_sinkhole_jsonl(raw_bytes: bytes) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in raw_bytes.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events
