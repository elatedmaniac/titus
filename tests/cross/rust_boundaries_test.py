"""Check broker and egress contracts using disposable containers and synthetic Docker inputs."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
import hashlib
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import socket
import ssl
from socketserver import ThreadingMixIn, UnixStreamServer
import subprocess
import tempfile
import threading
import time
from urllib.parse import unquote, urlsplit
import uuid

ROOT = Path(__file__).resolve().parents[2]
CANARY = "SYNTHETIC_WORKER_SECRET_DO_NOT_LOG"


def docker(*args):
    p = subprocess.run(["docker", *args], check=False, capture_output=True, text=True, timeout=180)
    if p.returncode:
        raise RuntimeError(f"Docker {args[0]} failed: {p.stderr[:500]}")
    return p.stdout.strip()


class Fixture(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, cgroups):
        self.cgroups = cgroups
        self.calls = []
        self.containers = {}
        self.names = {}
        self.execs = {}
        self.next_id = 1
        self.image = "sha256:" + "a" * 64
        self.mode = "normal"
        self.mutex = threading.Lock()
        super().__init__(str(path), Handler)

    def group(self, cid):
        group = (
            self.cgroups
            / f"user.slice/user-1000.slice/user@1000.service/app.slice/strands-runsc-{cid}"
        )
        group.mkdir(parents=True, exist_ok=True)
        for name, value in {
            "memory.max": "2147483648",
            "memory.swap.max": "0",
            "memory.oom.group": "1",
            "pids.max": "256",
            "cpu.max": "100000 100000",
            "cgroup.procs": "123",
        }.items():
            (group / name).write_text(value)
        return group


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def handle(self):
        with suppress(ConnectionResetError, BrokenPipeError):
            super().handle()

    def request(self):
        f = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        data = json.loads(body) if body else None
        path = unquote(urlsplit(self.path).path).removeprefix("/v1.47")
        with f.mutex:
            f.calls.append({"method": self.command, "path": self.path, "body": data})
        status, result = 200, {}
        if path.startswith("/images/"):
            status, result = (404, {}) if f.mode == "missing_image" else (200, {"Id": f.image})
        elif path == "/containers/json":
            with f.mutex:
                result = [
                    {"Id": cid, "Labels": spec["Labels"]} for cid, spec in f.containers.items()
                ]
        elif path == "/containers/create":
            with f.mutex:
                cid = f"{f.next_id:064x}"
                f.next_id += 1
                f.containers[cid] = data
                f.names[self.path.split("name=", 1)[1]] = cid
            f.group(cid)
            if f.mode == "bad_cgroup":
                (f.group(cid) / "memory.max").write_text("max")
            if f.mode == "slow_create":
                time.sleep(0.3)
            if f.mode == "create_error":
                status, result = 500, {"message": CANARY}
            else:
                result = {"Id": cid}
        elif self.command == "DELETE":
            if f.mode == "delete_error":
                status, result = 500, {"message": CANARY}
            else:
                cid = path.split("/")[2]
                f.containers.pop(f.names.get(cid, cid), None)
                status = 204
        elif path.endswith("/start") and path.startswith("/containers/"):
            status = 204
        elif path.endswith("/exec"):
            assert data["Cmd"][:2] == ["python", "/app/worker/client.py"]
            payload = json.loads(base64.b64decode(data["Cmd"][2]))
            eid = f"{len(f.execs) + 10000:064x}"
            f.execs[eid] = payload
            result = {"Id": eid}
        elif path.startswith("/exec/") and path.endswith("/start"):
            payload = f.execs[path.split("/")[2]]
            result = {"stdout": "42", "error": False, "action": payload["action"]}
            if f.mode == "worker_timeout" and payload["action"] == "exec":
                result["timed_out"] = True
            if payload.get("code") == "large":
                result["stdout"] = "x" * (2 * 1024 * 1024)
            raw = json.dumps(result).encode()
            if f.mode == "invalid_json" and payload["action"] != "health":
                raw = CANARY.encode()
            if f.mode == "non_object" and payload["action"] != "health":
                raw = b"[]"
            result = b"\x01\0\0\0" + len(raw).to_bytes(4, "big") + raw
            if f.mode == "bad_frame" and payload["action"] != "health":
                result = b"\x01\0\0\0\x7f\xff\xff\xff" + raw
        elif path.startswith("/exec/") and path.endswith("/json"):
            result = {"ExitCode": 0, "Running": False}
        else:
            status = 404
        raw = result if isinstance(result, bytes) else json.dumps(result).encode()
        if status == 204:
            raw = b""
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_DELETE = request


@contextmanager
def container(image, port, extra=()):
    name = "rust-boundary-" + uuid.uuid4().hex[:12]
    network = name + "-net"
    docker("network", "create", network)
    try:
        for attempt in range(3):
            try:
                docker(
                    "run",
                    "-d",
                    "--name",
                    name,
                    "--network",
                    network,
                    "-p",
                    f"127.0.0.1::{port}",
                    "--read-only",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges:true",
                    "--memory",
                    "512m",
                    "--cpus",
                    "1",
                    "--pids-limit",
                    "128",
                    *extra,
                    image,
                )
                break
            except RuntimeError as error:
                # RootlessKit can race the daemon's ephemeral-port allocator.
                if "address already in use" not in str(error) or attempt == 2:
                    raise
                docker("rm", "-f", name)
        host_port = int(docker("port", name, str(port)).rsplit(":", 1)[1])
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", host_port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("candidate did not start: " + docker("logs", name)[-1000:])
        yield name, host_port
    finally:
        with suppress(Exception):
            docker("rm", "-f", name)
        docker("network", "rm", network)


def request(port, method, path, payload=None):
    c = HTTPConnection("127.0.0.1", port, timeout=160)
    try:
        body = json.dumps(payload) if payload is not None else None
        c.request(method, path, body, {"Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, json.loads(r.read())
    finally:
        c.close()


def raw_request(port, data):
    with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
        s.sendall(data)
        result = bytearray()
        with suppress(ConnectionResetError):
            while part := s.recv(8192):
                result.extend(part)
        return bytes(result)


def broker_contracts(image):
    checks = []
    with tempfile.TemporaryDirectory(prefix="broker-rust-") as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        cgroups = root / "cgroups"
        cgroups.mkdir()
        fixture = Fixture(root / "docker.sock", cgroups)
        (root / "docker.sock").chmod(0o666)
        thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        try:
            with container(
                image,
                8112,
                [
                    "-e",
                    "BROKER_INPUT_VOLUME=synthetic-inputs",
                    "-e",
                    "BROKER_INSTANCE=rust-test",
                    "--mount",
                    f"type=bind,src={root / 'docker.sock'},dst=/var/run/docker.sock",
                    "--mount",
                    f"type=bind,src={cgroups},dst=/host-cgroup,readonly",
                ],
            ) as (name, port):

                def check(label, condition):
                    assert condition, label
                    checks.append(label)

                def create():
                    status, data = request(
                        port, "POST", "/workers", {"owner": "alice", "session": "test"}
                    )
                    assert status == 200, (status, data)
                    return data["id"]

                check(
                    "health resolves image", request(port, "GET", "/healthz") == (200, {"ok": True})
                )
                for body in [
                    {"owner": "../bob", "session": "test"},
                    {"owner": "alice", "session": "test", "Image": "bad"},
                    {"owner": "alice", "session": ""},
                ]:
                    before = len(fixture.calls)
                    check(
                        "invalid create never reaches Docker",
                        request(port, "POST", "/workers", body)[0] == 422
                        and len(fixture.calls) == before,
                    )
                key = create()
                spec = next(iter(fixture.containers.values()))
                h = spec["HostConfig"]
                check(
                    "fixed worker isolation template",
                    h["NetworkMode"] == "none"
                    and h["Runtime"] == "runsc-bounded"
                    and h["ReadonlyRootfs"]
                    and h["CapDrop"] == ["ALL"]
                    and h["Mounts"][0]["ReadOnly"]
                    and h["Mounts"][0]["VolumeOptions"]["Subpath"] == "discord/u/alice/test"
                    and h["Memory"] == 2147483648
                    and h["PidsLimit"] == 256
                    and spec["Labels"] == {"strands.sandbox-broker": "rust-test"},
                )
                check(
                    "RPC round trip",
                    request(
                        port,
                        "POST",
                        f"/workers/{key}/call",
                        {"action": "exec", "code": "print(42)"},
                    )[1]["stdout"]
                    == "42",
                )
                check(
                    "large framed reply",
                    len(
                        request(
                            port,
                            "POST",
                            f"/workers/{key}/call",
                            {"action": "exec", "code": "large"},
                        )[1]["stdout"]
                    )
                    == 2 * 1024 * 1024,
                )
                before = len(fixture.calls)
                check(
                    "unsupported action rejected before Docker",
                    request(port, "POST", f"/workers/{key}/call", {"action": "shell"})[0] == 422
                    and len(fixture.calls) == before,
                )
                fixture.mode = "delete_error"
                check(
                    "failed deletion reports failure",
                    request(port, "DELETE", f"/workers/{key}")[0] == 503,
                )
                fixture.mode = "normal"
                check(
                    "failed deletion remains retryable",
                    request(port, "DELETE", f"/workers/{key}") == (200, {"stopped": True}),
                )
                check(
                    "delete is idempotent",
                    request(port, "DELETE", f"/workers/{key}") == (200, {"stopped": False}),
                )
                fixture.image = "sha256:" + "b" * 64
                key = create()
                check(
                    "fresh image ID after rebuild",
                    list(fixture.containers.values())[-1]["Image"] == fixture.image,
                )
                request(port, "DELETE", f"/workers/{key}")
                fixture.mode = "missing_image"
                check("missing image fails health", request(port, "GET", "/healthz")[0] == 503)
                check(
                    "missing image fails create",
                    request(port, "POST", "/workers", {"owner": "alice", "session": "test"})[0]
                    == 503,
                )
                fixture.mode = "bad_cgroup"
                before = len(fixture.containers)
                check(
                    "unenforced cgroup fails creation and cleans worker",
                    request(port, "POST", "/workers", {"owner": "alice", "session": "test"})[0]
                    == 503
                    and len(fixture.containers) == before,
                )
                fixture.mode = "normal"
                for mode in ["invalid_json", "non_object", "bad_frame", "worker_timeout"]:
                    key = create()
                    fixture.mode = mode
                    status, _ = request(port, "POST", f"/workers/{key}/call", {"action": "exec"})
                    check(
                        mode + " terminates worker",
                        status == (200 if mode == "worker_timeout" else 503)
                        and request(port, "DELETE", f"/workers/{key}")[1] == {"stopped": False},
                    )
                    fixture.mode = "normal"
                key = create()
                cid = next(iter(fixture.containers))
                (fixture.group(cid) / "cpu.max").write_text("max 100000")
                check(
                    "cgroups reverified before each call",
                    request(port, "POST", f"/workers/{key}/call", {"action": "exec"})[0] == 503
                    and not fixture.containers,
                )
                fixture.mode = "create_error"
                check(
                    "ambiguous create failure cleaned by predetermined name",
                    request(port, "POST", "/workers", {"owner": "alice", "session": "test"})[0]
                    == 503
                    and not fixture.containers,
                )
                fixture.mode = "normal"
                before = len(fixture.calls)
                denied = raw_request(
                    port, b"GET /healthz#fragment HTTP/1.1\r\nHost: localhost\r\n\r\n"
                )
                check(
                    "raw fragment rejected before Docker",
                    not denied and len(fixture.calls) == before,
                )
                denied = raw_request(
                    port,
                    b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nX: " + b"a" * 40000 + b"\r\n\r\n",
                )
                check(
                    "oversized headers rejected before Docker",
                    not denied and len(fixture.calls) == before,
                )
                keys = [create() for _ in range(8)]
                check(
                    "worker capacity bounded",
                    request(port, "POST", "/workers", {"owner": "alice", "session": "test"})[0]
                    == 429,
                )
                for key in keys:
                    request(port, "DELETE", f"/workers/{key}")
                # Once accepted, a client disappearing must not cancel Docker cleanup/accounting.
                # Simulate Docker committing a previously failed create after cleanup.
                orphan = "f" * 64
                fixture.containers[orphan] = {"Labels": {"strands.sandbox-broker": "rust-test"}}
                deadline = time.monotonic() + 35
                while orphan in fixture.containers and time.monotonic() < deadline:
                    time.sleep(0.1)
                check("late untracked Docker creation reconciled", orphan not in fixture.containers)
                fixture.mode = "slow_create"
                payload = b'{"owner":"alice","session":"test"}'
                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(
                        b"POST /workers HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: "
                        + str(len(payload)).encode()
                        + b"\r\n\r\n"
                        + payload
                    )
                    time.sleep(0.1)
                time.sleep(0.6)
                check("disconnected creation is cleaned", not fixture.containers)
                fixture.mode = "normal"
                create()
                fixture.mode = "normal"
                # Graceful shutdown must remove the tracked orphaned lease.
                docker("stop", "-t", "10", name)
                check("shutdown cleans remaining lease", not fixture.containers)
                check(
                    "worker/Docker error content absent from logs",
                    CANARY not in docker("logs", name),
                )
        finally:
            fixture.shutdown()
            fixture.server_close()
    return {"checks": checks, "docker_calls": fixture.calls}


def egress_contracts(image):
    checks = []
    with container(image, 3128, ["-e", "PROXY_BIND=0.0.0.0"]) as (name, port):
        for target in [
            "http://127.0.0.1/",
            "http://169.254.169.254/",
            "http://10.0.0.1/",
            "http://[::1]/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://localhost/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::7f00:1]/",
            "http://127.0.0.1:22/",
        ]:
            result = raw_request(port, f"GET {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            assert result.startswith(b"HTTP/1.1 403"), (target, result)
            checks.append({"target": target, "response": result.decode()})
        for raw in [
            b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n",
            b"CONNECT example.invalid:80 HTTP/1.1\r\n\r\n",
            b"GET http://example.invalid/#frag HTTP/1.1\r\n\r\n",
            b"GET http://example.invalid/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
            b"GET http://example.invalid/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET http://example.invalid/ HTTP/1.1\r\n" + b"X: " + b"a" * 40000 + b"\r\n\r\n",
        ]:
            result = raw_request(port, raw)
            assert not result or result.startswith(b"HTTP/1.1 403"), result[:100]
            checks.append({"request_prefix": raw[:150].decode(), "response": result.decode()})

        def denied(_):
            return raw_request(port, b"GET http://127.0.0.1/ HTTP/1.1\r\n\r\n").startswith(
                b"HTTP/1.1 403"
            )

        with ThreadPoolExecutor(max_workers=16) as pool:
            assert all(pool.map(denied, range(160)))
        checks.append({"concurrent_denials": 160})
        assert not docker("logs", name)
    return checks


def egress_online(image):
    """Ordinary HTTP and certificate-verified HTTPS through the proxy (needs the internet;
    folded in from egress_smoke.py)."""
    result = {}
    with container(
        image,
        3128,
        ["-e", "PROXY_BIND=0.0.0.0", "--memory", "128m", "--cpus", "0.5", "--pids-limit", "32"],
    ) as (_name, port):
        for tls in [False, True]:
            client = (
                HTTPSConnection("127.0.0.1", port, timeout=30, context=ssl.create_default_context())
                if tls
                else HTTPConnection("127.0.0.1", port, timeout=30)
            )
            if tls:
                client.set_tunnel("example.com", 443)
            try:
                client.request("GET", "/" if tls else "http://example.com/")
                response = client.getresponse()
                data = response.read(65536)
                assert response.status == 200 and b"Example Domain" in data
                result["https_verified" if tls else "http"] = {
                    "status": response.status,
                    "bytes": len(data),
                }
            finally:
                client.close()
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--broker-image", default="strands-sandbox-broker:rust-candidate")
    parser.add_argument("--egress-image", default="strands-browser-egress:rust-candidate")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--online", action="store_true", help="also fetch example.com through it")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    result = {
        "broker": broker_contracts(args.broker_image),
        "egress": egress_contracts(args.egress_image),
    }
    if args.online:
        result["egress_online"] = egress_online(args.egress_image)
    result["images"] = {
        name: json.loads(docker("image", "inspect", "--format", "{{json .}}", image))["Id"]
        for name, image in [("broker", args.broker_image), ("egress", args.egress_image)]
    }
    result["source_sha256"] = {
        str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
        for directory in [ROOT / "sandbox-broker", ROOT / "security/browser-egress"]
        for p in directory.rglob("*")
        if p.is_file() and "target" not in p.parts
    }
    (args.output / "contracts.json").write_text(json.dumps(result, indent=2) + "\n")
    print(
        f"PASS {len(result['broker']['checks'])} broker contracts, {len(result['egress'])} egress cases"
    )


if __name__ == "__main__":
    main()
