import json
import os
import socket
import sqlite3
import struct
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, jsonify, request, send_from_directory

try:
    import docker
    from docker.errors import DockerException
except ImportError:  # pragma: no cover - lets syntax checks run without optional deps.
    docker = None

    class DockerException(Exception):
        pass


app = Flask(__name__, static_folder="static", static_url_path="")

HOST_PROC = Path(os.getenv("MONITOR_HOST_PROC", "/proc"))
HOST_LOG = Path(os.getenv("MONITOR_HOST_LOG", "/var/log"))
DATA_DIR = Path(os.getenv("MONITOR_DATA_DIR", "."))
DB_PATH = DATA_DIR / "monitor.db"
TOKEN = os.getenv("MONITOR_TOKEN", "").strip()
PACKET_CAPTURE_ENABLED = os.getenv("MONITOR_PACKET_CAPTURE", "1") == "1"
TRAFFIC_LOCK = threading.Lock()
TRAFFIC_COUNTERS: dict[str, dict[str, Any]] = defaultdict(
    lambda: {
        "proto": "",
        "port": 0,
        "in_packets": 0,
        "in_bytes": 0,
        "out_packets": 0,
        "out_bytes": 0,
        "errors": 0,
        "rst": 0,
        "last_seen": "",
    }
)
TRAFFIC_STATUS = {"running": False, "error": "", "started_at": ""}
CAPTURE_PORTS: set[tuple[str, int]] = set()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def require_auth() -> None:
    if not TOKEN:
        return
    auth_header = request.headers.get("Authorization", "")
    bearer = auth_header.removeprefix("Bearer ").strip()
    token = bearer or request.args.get("token", "")
    if token != TOKEN:
        abort(401)


@app.before_request
def auth_gate() -> None:
    if request.path.startswith("/api/"):
        require_auth()


def db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            source TEXT NOT NULL,
            kind TEXT NOT NULL,
            status TEXT NOT NULL,
            message TEXT NOT NULL,
            payload TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def read_text(path: Path, limit: int = 8192) -> str:
    try:
        with path.open("rb") as fh:
            return fh.read(limit).decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def read_proc_cmd(pid: str) -> str:
    cmdline = read_text(HOST_PROC / pid / "cmdline").replace("\x00", " ").strip()
    if cmdline:
        return cmdline
    return read_text(HOST_PROC / pid / "comm") or pid


def read_proc_statm(pid: str) -> int:
    page_size = os.sysconf("SC_PAGE_SIZE")
    content = read_text(HOST_PROC / pid / "statm", limit=256)
    parts = content.split()
    if len(parts) < 2:
        return 0
    try:
        return int(parts[1]) * page_size
    except ValueError:
        return 0


def process_table() -> dict[str, dict[str, Any]]:
    processes: dict[str, dict[str, Any]] = {}
    for entry in HOST_PROC.iterdir() if HOST_PROC.exists() else []:
        if not entry.name.isdigit():
            continue
        status = read_text(entry / "status", limit=4096)
        state = ""
        uid = ""
        for line in status.splitlines():
            if line.startswith("State:"):
                state = line.split(":", 1)[1].strip()
            elif line.startswith("Uid:"):
                uid = line.split(":", 1)[1].split()[0]
        processes[entry.name] = {
            "pid": int(entry.name),
            "command": read_proc_cmd(entry.name),
            "state": state,
            "uid": uid,
            "rss": read_proc_statm(entry.name),
        }
    return processes


def parse_ipv4(hex_addr: str) -> str:
    raw = bytes.fromhex(hex_addr)
    return socket.inet_ntop(socket.AF_INET, raw[::-1])


def parse_ipv6(hex_addr: str) -> str:
    raw = bytes.fromhex(hex_addr)
    chunks = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
    return socket.inet_ntop(socket.AF_INET6, b"".join(chunks))


def parse_socket_file(path: Path, proto: str) -> list[dict[str, Any]]:
    rows = []
    if not path.exists():
        return rows
    family = "ipv6" if path.name.endswith("6") else "ipv4"
    for line in read_text(path, limit=2_000_000).splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        local_hex, port_hex = parts[1].split(":")
        state = parts[3]
        inode = parts[9]
        if proto == "tcp" and state != "0A":
            continue
        if proto == "udp" and state not in {"07", "0A"}:
            continue
        try:
            address = parse_ipv6(local_hex) if family == "ipv6" else parse_ipv4(local_hex)
            port = int(port_hex, 16)
        except ValueError:
            continue
        rows.append(
            {
                "proto": proto,
                "family": family,
                "address": address,
                "port": port,
                "inode": inode,
            }
        )
    return rows


def inode_process_map(processes: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for pid, proc in processes.items():
        fd_dir = HOST_PROC / pid / "fd"
        try:
            fds = list(fd_dir.iterdir())
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                inode = target[8:-1]
                found[inode].append(proc)
    return found


def listening_services() -> list[dict[str, Any]]:
    processes = process_table()
    by_inode = inode_process_map(processes)
    sockets = []
    for name, proto in [
        ("tcp", "tcp"),
        ("tcp6", "tcp"),
        ("udp", "udp"),
        ("udp6", "udp"),
    ]:
        sockets.extend(parse_socket_file(HOST_PROC / "net" / name, proto))

    services = []
    for sock in sockets:
        owners = by_inode.get(sock["inode"], [])
        owner = owners[0] if owners else {}
        services.append(
            {
                "proto": sock["proto"],
                "family": sock["family"],
                "address": sock["address"],
                "port": sock["port"],
                "pid": owner.get("pid"),
                "command": owner.get("command", "unknown"),
                "state": owner.get("state", ""),
            }
        )
    return sorted(services, key=lambda item: (item["port"], item["proto"], item["address"]))


def listening_port_set() -> set[tuple[str, int]]:
    return {(item["proto"], int(item["port"])) for item in listening_services()}


def top_processes(limit: int = 12) -> list[dict[str, Any]]:
    return sorted(process_table().values(), key=lambda item: item["rss"], reverse=True)[:limit]


def load_average() -> dict[str, Any]:
    content = read_text(HOST_PROC / "loadavg", limit=256)
    parts = content.split()
    return {
        "one": parts[0] if len(parts) > 0 else "",
        "five": parts[1] if len(parts) > 1 else "",
        "fifteen": parts[2] if len(parts) > 2 else "",
        "raw": content,
    }


def memory_info() -> dict[str, int]:
    values: dict[str, int] = {}
    for line in read_text(HOST_PROC / "meminfo", limit=8192).splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        parts = value.split()
        if parts:
            values[key] = int(parts[0]) * 1024
    return values


def docker_client():
    if docker is None:
        raise DockerException("python docker package is not installed")
    return docker.from_env(timeout=3)


def docker_port_summary(ports: dict[str, Any] | None) -> list[str]:
    summary = []
    for private, bindings in (ports or {}).items():
        if not bindings:
            summary.append(private)
            continue
        for binding in bindings:
            host_ip = binding.get("HostIp") or "0.0.0.0"
            host_port = binding.get("HostPort") or ""
            summary.append(f"{host_ip}:{host_port}->{private}")
    return summary


def docker_containers() -> dict[str, Any]:
    try:
        client = docker_client()
        info = client.info()
        containers = []
        for container in client.containers.list(all=True):
            attrs = container.attrs
            state = attrs.get("State", {})
            config = attrs.get("Config", {})
            network = attrs.get("NetworkSettings", {})
            containers.append(
                {
                    "id": container.short_id,
                    "name": container.name,
                    "image": attrs.get("Image", "")[:20] or ", ".join(config.get("Image", "").split()),
                    "image_name": config.get("Image", ""),
                    "status": container.status,
                    "running": bool(state.get("Running")),
                    "started_at": state.get("StartedAt", ""),
                    "finished_at": state.get("FinishedAt", ""),
                    "exit_code": state.get("ExitCode"),
                    "ports": docker_port_summary(network.get("Ports")),
                    "labels": config.get("Labels") or {},
                    "command": " ".join(config.get("Cmd") or []) if isinstance(config.get("Cmd"), list) else config.get("Cmd") or "",
                }
            )
        return {
            "available": True,
            "error": "",
            "docker": {
                "server_version": info.get("ServerVersion", ""),
                "containers": info.get("Containers"),
                "containers_running": info.get("ContainersRunning"),
                "images": info.get("Images"),
                "driver": info.get("Driver", ""),
            },
            "containers": sorted(containers, key=lambda item: (not item["running"], item["name"])),
        }
    except DockerException as exc:
        return {"available": False, "error": str(exc), "docker": {}, "containers": []}


def docker_container_logs(container_id: str, tail: int = 200) -> dict[str, Any]:
    try:
        client = docker_client()
        container = client.containers.get(container_id)
        data = container.logs(tail=tail, timestamps=True).decode("utf-8", errors="replace")
        return {"available": True, "error": "", "container": container.name, "lines": data.splitlines()}
    except DockerException as exc:
        return {"available": False, "error": str(exc), "container": container_id, "lines": []}


def update_capture_ports() -> None:
    global CAPTURE_PORTS
    try:
        ports = listening_port_set()
    except OSError:
        ports = set()
    with TRAFFIC_LOCK:
        CAPTURE_PORTS = ports


def traffic_key(proto: str, port: int) -> str:
    return f"{proto}:{port}"


def bump_traffic(proto: str, port: int, direction: str, size: int, error: bool = False, rst: bool = False) -> None:
    now = utc_now()
    key = traffic_key(proto, port)
    with TRAFFIC_LOCK:
        row = TRAFFIC_COUNTERS[key]
        row["proto"] = proto
        row["port"] = port
        row["last_seen"] = now
        if direction == "in":
            row["in_packets"] += 1
            row["in_bytes"] += size
        elif direction == "out":
            row["out_packets"] += 1
            row["out_bytes"] += size
        if error:
            row["errors"] += 1
        if rst:
            row["rst"] += 1


def count_transport(proto: str, src_port: int, dst_port: int, size: int, rst: bool = False) -> None:
    with TRAFFIC_LOCK:
        watched = set(CAPTURE_PORTS)
    if (proto, dst_port) in watched:
        bump_traffic(proto, dst_port, "in", size, rst=rst, error=rst)
    if (proto, src_port) in watched:
        bump_traffic(proto, src_port, "out", size, rst=rst, error=rst)


def parse_icmp_error(payload: bytes, offset: int, ipv6: bool = False) -> tuple[str, int] | None:
    if len(payload) < offset + 8:
        return None
    icmp_type = payload[offset]
    if (not ipv6 and icmp_type != 3) or (ipv6 and icmp_type != 1):
        return None
    inner = offset + 8
    if len(payload) < inner + 28:
        return None
    version = payload[inner] >> 4
    if version == 4:
        ihl = (payload[inner] & 0x0F) * 4
        proto_num = payload[inner + 9]
        transport = inner + ihl
    elif version == 6:
        proto_num = payload[inner + 6]
        transport = inner + 40
    else:
        return None
    if proto_num not in {6, 17} or len(payload) < transport + 4:
        return None
    src_port, dst_port = struct.unpack("!HH", payload[transport : transport + 4])
    proto = "tcp" if proto_num == 6 else "udp"
    with TRAFFIC_LOCK:
        watched = set(CAPTURE_PORTS)
    port = dst_port if (proto, dst_port) in watched else src_port if (proto, src_port) in watched else 0
    if not port:
        return None
    return proto, port


def parse_packet(frame: bytes) -> None:
    if len(frame) < 14:
        return
    eth_type = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    if eth_type in {0x8100, 0x88A8} and len(frame) >= 18:
        eth_type = struct.unpack("!H", frame[16:18])[0]
        offset = 18

    if eth_type == 0x0800 and len(frame) >= offset + 20:
        ihl = (frame[offset] & 0x0F) * 4
        total_len = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
        proto_num = frame[offset + 9]
        transport = offset + ihl
        packet_size = max(total_len, len(frame) - offset)
        if proto_num in {6, 17} and len(frame) >= transport + 4:
            src_port, dst_port = struct.unpack("!HH", frame[transport : transport + 4])
            flags = frame[transport + 13] if proto_num == 6 and len(frame) >= transport + 14 else 0
            count_transport("tcp" if proto_num == 6 else "udp", src_port, dst_port, packet_size, bool(flags & 0x04))
        elif proto_num == 1:
            parsed = parse_icmp_error(frame, transport)
            if parsed:
                bump_traffic(parsed[0], parsed[1], "in", packet_size, error=True)
    elif eth_type == 0x86DD and len(frame) >= offset + 40:
        payload_len = struct.unpack("!H", frame[offset + 4 : offset + 6])[0]
        proto_num = frame[offset + 6]
        transport = offset + 40
        packet_size = payload_len + 40
        if proto_num in {6, 17} and len(frame) >= transport + 4:
            src_port, dst_port = struct.unpack("!HH", frame[transport : transport + 4])
            flags = frame[transport + 13] if proto_num == 6 and len(frame) >= transport + 14 else 0
            count_transport("tcp" if proto_num == 6 else "udp", src_port, dst_port, packet_size, bool(flags & 0x04))
        elif proto_num == 58:
            parsed = parse_icmp_error(frame, transport, ipv6=True)
            if parsed:
                bump_traffic(parsed[0], parsed[1], "in", packet_size, error=True)


def packet_capture_loop() -> None:
    with TRAFFIC_LOCK:
        TRAFFIC_STATUS.update({"running": True, "error": "", "started_at": utc_now()})
    next_port_refresh = 0.0
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.settimeout(1)
        while True:
            now = time.time()
            if now >= next_port_refresh:
                update_capture_ports()
                next_port_refresh = now + 15
            try:
                frame = sock.recv(65535)
                parse_packet(frame)
            except socket.timeout:
                continue
            except OSError as exc:
                with TRAFFIC_LOCK:
                    TRAFFIC_STATUS.update({"running": False, "error": str(exc)})
                time.sleep(2)
    except OSError as exc:
        with TRAFFIC_LOCK:
            TRAFFIC_STATUS.update({"running": False, "error": str(exc), "started_at": TRAFFIC_STATUS.get("started_at", "")})


def start_packet_capture() -> None:
    if not PACKET_CAPTURE_ENABLED or os.name != "posix":
        with TRAFFIC_LOCK:
            TRAFFIC_STATUS.update({"running": False, "error": "packet capture is disabled or unsupported on this platform"})
        return
    thread = threading.Thread(target=packet_capture_loop, name="packet-capture", daemon=True)
    thread.start()


def traffic_rows() -> list[dict[str, Any]]:
    services = {(item["proto"], int(item["port"])): item for item in listening_services()}
    with TRAFFIC_LOCK:
        counters = [dict(row) for row in TRAFFIC_COUNTERS.values()]
        status = dict(TRAFFIC_STATUS)
        watched = sorted([{"proto": proto, "port": port} for proto, port in CAPTURE_PORTS], key=lambda x: (x["port"], x["proto"]))
    for row in counters:
        service = services.get((row["proto"], int(row["port"])), {})
        row["command"] = service.get("command", "")
        row["pid"] = service.get("pid")
    counters.sort(key=lambda item: (item["port"], item["proto"]))
    return [{"status": status, "watched": watched, "ports": counters}]


def event_rows(limit: int = 100) -> list[dict[str, Any]]:
    with db() as conn:
        rows = conn.execute(
            """
            SELECT id, created_at, source, kind, status, message, payload
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    events = []
    for row in rows:
        event = dict(row)
        try:
            event["payload"] = json.loads(event["payload"])
        except json.JSONDecodeError:
            event["payload"] = {}
        events.append(event)
    return events


def safe_log_path(name: str) -> Path:
    candidate = (HOST_LOG / name).resolve()
    root = HOST_LOG.resolve()
    if root != candidate and root not in candidate.parents:
        abort(400)
    return candidate


@app.get("/")
def index() -> Response:
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/overview")
def overview() -> Response:
    services = listening_services()
    mem = memory_info()
    docker_state = docker_containers()
    return jsonify(
        {
            "time": utc_now(),
            "host_proc": str(HOST_PROC),
            "load": load_average(),
            "memory": mem,
            "service_count": len(services),
            "docker_count": len(docker_state["containers"]),
            "docker_running": docker_state["docker"].get("containers_running", 0),
            "docker_available": docker_state["available"],
            "event_count": len(event_rows(1000)),
            "top_processes": top_processes(),
        }
    )


@app.get("/api/services")
def services() -> Response:
    return jsonify({"time": utc_now(), "services": listening_services()})


@app.get("/api/traffic")
def traffic_api() -> Response:
    data = traffic_rows()[0]
    return jsonify({"time": utc_now(), **data})


@app.get("/api/docker")
def docker_api() -> Response:
    return jsonify({"time": utc_now(), **docker_containers()})


@app.get("/api/docker/<container_id>/logs")
def docker_logs(container_id: str) -> Response:
    tail = min(int(request.args.get("tail", "200")), 1000)
    return jsonify({"time": utc_now(), **docker_container_logs(container_id, tail)})


@app.get("/api/events")
def get_events() -> Response:
    limit = min(int(request.args.get("limit", "100")), 1000)
    return jsonify({"time": utc_now(), "events": event_rows(limit)})


@app.post("/api/events")
def post_event() -> Response:
    payload = request.get_json(silent=True) or {}
    source = str(payload.get("source") or request.remote_addr or "unknown")[:120]
    kind = str(payload.get("kind") or "result")[:80]
    status = str(payload.get("status") or "info")[:40]
    message = str(payload.get("message") or "")[:2000]
    with db() as conn:
        cur = conn.execute(
            """
            INSERT INTO events (created_at, source, kind, status, message, payload)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (utc_now(), source, kind, status, message, json.dumps(payload, ensure_ascii=True)),
        )
        conn.commit()
        event_id = cur.lastrowid
    return jsonify({"ok": True, "id": event_id})


@app.get("/api/log-files")
def log_files() -> Response:
    files = []
    if HOST_LOG.exists():
        for path in HOST_LOG.rglob("*"):
            if path.is_file() and path.stat().st_size <= 50_000_000:
                files.append(str(path.relative_to(HOST_LOG)))
            if len(files) >= 200:
                break
    return jsonify({"files": sorted(files)})


@app.get("/api/logs")
def logs() -> Response:
    name = request.args.get("file", "syslog")
    lines = min(int(request.args.get("lines", "200")), 1000)
    path = safe_log_path(name)
    if not path.exists() or not path.is_file():
        abort(404)
    data = path.read_bytes()[-512_000:].decode("utf-8", errors="replace")
    return jsonify({"file": name, "lines": data.splitlines()[-lines:]})


@app.get("/healthz")
def healthz() -> Response:
    return jsonify({"ok": True, "time": int(time.time())})


start_packet_capture()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8080")))
