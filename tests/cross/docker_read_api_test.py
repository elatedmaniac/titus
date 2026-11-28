"""Check gateway contracts and cgroup measurements against a synthetic Docker socket."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import platform
import socket
from socketserver import ThreadingMixIn, UnixStreamServer
import statistics
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit
import uuid

ROOT = Path(__file__).resolve().parents[2]
CID = "a" * 64
CANARY = "SYNTHETIC_SECRET_MUST_NOT_ESCAPE"
LOG = b"\x01\x00\x00\x00\x00\x00\x00\x05hello"


def docker(*args):
    result = subprocess.run(
        ["docker", *args], check=False, capture_output=True, text=True, timeout=90
    )
    if result.returncode:
        raise RuntimeError(f"docker {args[0]} failed: {result.stderr[:500]}")
    return result.stdout.strip()


class Fixture(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True
    requests = []
    active = 0
    mutex = threading.Lock()
    mode = "normal"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def handle(self):
        # HEAD and abandoned-stream tests deliberately close connections early.
        with suppress(ConnectionResetError):
            super().handle()

    def do_GET(self):
        with self.server.mutex:
            self.server.requests.append((self.path, dict(self.headers)))
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        mode = self.server.mode
        body = b"OK"
        status = 200
        if parsed.path == "/containers/json":
            body = json.dumps(
                [
                    {
                        "Id": CID,
                        "Names": ["/fixture"],
                        "Image": "fixture",
                        "Labels": {},
                        "State": "running",
                        "Status": "Up",
                        "Ports": [],
                        "NetworkSettings": {},
                        "Command": CANARY,
                        "Mounts": [CANARY],
                    }
                ]
                * 20
            ).encode()
        elif parsed.path == "/networks":
            body = json.dumps(
                [
                    {
                        "Id": "network",
                        "Name": "fixture",
                        "Driver": "bridge",
                        "Scope": "local",
                        "Internal": True,
                        "Options": {"secret": CANARY},
                    }
                ]
            ).encode()
        elif parsed.path.endswith("/json"):
            body = json.dumps(
                {
                    "Id": CID,
                    "Config": {"Tty": False, "Env": [CANARY], "Cmd": [CANARY]},
                    "State": {"Running": True, "FinishedAt": "0001-01-01T00:00:00Z"},
                    "Args": [CANARY],
                    "Mounts": [CANARY],
                }
            ).encode()
        elif parsed.path == "/version":
            body = b'{"ApiVersion":"1.47","Version":"fixture"}'
        elif parsed.path.endswith("/stats"):
            body = b'{"cpu_stats":{"cpu_usage":{"total_usage":42}}}'
        elif parsed.path.endswith("/logs"):
            body = LOG * 512
        if mode == "error":
            status, body = 500, CANARY.encode()
        elif mode == "redirect":
            status, body = 302, CANARY.encode()
        elif mode == "malformed":
            body = b'{"bad":' + CANARY.encode()
        elif mode == "oversized":
            body = b" " * (8 * 1024 * 1024 + 1)
        elif mode == "disconnect":
            self.close_connection = True
            return
        elif mode == "timeout":
            time.sleep(12)
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Api-Version", "1.47")
            self.send_header("Docker-Experimental", "false")
            self.send_header("OSType", "linux")
            self.send_header("X-Secret", CANARY)
            self.send_header("Location", "http://127.0.0.1:1/never-follow")
            live = query.get("follow") == ["true"] and mode == "normal"
            if not live:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if live:
                with self.server.mutex:
                    self.server.active += 1
                try:
                    while True:
                        self.wfile.write(LOG * 512)
                        self.wfile.flush()
                        time.sleep(0.02)
                finally:
                    with self.server.mutex:
                        self.server.active -= 1
            else:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True


def request(port, path, method="GET", headers=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def raw(port, data):
    with socket.create_connection(("127.0.0.1", port), timeout=15) as connection:
        connection.sendall(data)
        result = bytearray()
        while True:
            try:
                block = connection.recv(65536)
            except ConnectionResetError:
                break
            if not block:
                break
            result.extend(block)
        return bytes(result)


@contextmanager
def target(image, fixture_dir, network):
    name = "read-api-check-" + uuid.uuid4().hex[:10]
    docker(
        "run",
        "-d",
        "--name",
        name,
        "--network",
        network,
        "-p",
        "127.0.0.1::2375",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--memory",
        "256m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "128",
        "--mount",
        f"type=bind,src={fixture_dir}/docker.sock,dst=/var/run/docker.sock,readonly",
        image,
    )
    try:
        port = int(docker("port", name, "2375/tcp").rsplit(":", 1)[1])
        # All probes stay on a numeric loopback address. No redirects are followed.
        for _ in range(100):
            try:
                if request(port, "/_ping")[0] == 200:
                    break
            except (OSError, TimeoutError):
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("gateway startup failed")
        yield name, port
    finally:
        docker("rm", "-f", name)


def sample(name):
    files = [
        "/sys/fs/cgroup/memory.current",
        "/sys/fs/cgroup/memory.peak",
        "/sys/fs/cgroup/cpu.stat",
        "/proc/1/status",
    ]
    output = docker("exec", name, "cat", *files).splitlines()
    result = {"memory_current": int(output[0]), "memory_peak": int(output[1])}
    for line in output[2:]:
        if line.startswith("usage_usec "):
            result["cpu_usec"] = int(line.split()[1])
        elif line.startswith("VmRSS:"):
            result["rss_bytes"] = int(line.split()[1]) * 1024
        elif line.startswith("Threads:"):
            result["threads"] = int(line.split()[1])
    result["fds"] = len(docker("exec", name, "ls", "/proc/1/fd").splitlines())
    return result


def contracts(port, fixture, engine):
    checks, transcripts = [], []
    paths = [
        "/_ping",
        "/version",
        "/containers/json?all=1",
        "/networks",
        f"/containers/{CID}/json",
        f"/containers/{CID}/stats?stream=true",
        f"/containers/{CID}/logs?stdout=true&tail=10",
    ]
    for path in paths:
        status, headers, body = request(
            port, path, headers={"Authorization": CANARY, "X-Test": CANARY}
        )
        transcripts.append(
            {
                "request": path,
                "status": status,
                "headers": headers,
                "body": body.decode(errors="replace"),
            }
        )
        assert status == 200, path
        assert CANARY.encode() not in body and CANARY not in json.dumps(headers), path
        last_path, upstream_headers = fixture.requests[-1]
        assert "Authorization" not in upstream_headers and "X-Test" not in upstream_headers
        if "/stats" in path:
            assert parse_qs(urlsplit(last_path).query) == {
                "one-shot": ["true"],
                "stream": ["false"],
            }
        if "/logs" in path:
            assert body == LOG * 512
        if path.endswith("/json") and CID in path:
            assert json.loads(body) == {
                "Id": CID,
                "Config": {"Tty": False},
                "State": {"Running": True, "FinishedAt": "0001-01-01T00:00:00Z"},
            }
        checks.append("allowed " + path)
        head_status, _, head_body = request(port, path, method="HEAD")
        assert head_status == 200 and head_body == b""
    denied = [
        "/containers/create",
        f"/containers/{CID}/archive?path=/",
        f"/containers/{CID}/json?size=true",
        "/containers/json?all=1&all=0",
        "/containers/json?all=1&%61ll=0",
        "/containers/%2e%2e/json",
        "/containers/json/../create",
        "/containers/json?unknown=1",
        "/containers/json?all",
        "/containers/json?all=1&&",
        "/networks?filters=x&filters=y",
        "/v1.47/exec/abc/json",
        "/images/json",
        "/events",
        "/containers/short/json",
    ]
    for path in denied:
        before = len(fixture.requests)
        status, _, _ = request(port, path)
        assert status >= 400 and len(fixture.requests) == before, path
        checks.append("denied " + path)
    for method in ["POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE"]:
        before = len(fixture.requests)
        status, _, _ = request(port, "/_ping", method=method)
        assert status >= 400 and len(fixture.requests) == before
        checks.append("denied method " + method)
    for extra in [
        b"Upgrade: websocket\r\n",
        b"Transfer-Encoding: chunked\r\n",
        b"Content-Length: 1\r\n",
    ]:
        before = len(fixture.requests)
        reply = raw(port, b"GET /_ping HTTP/1.1\r\nHost: fixture\r\n" + extra + b"\r\n")
        assert (
            reply.startswith((b"HTTP/1.0 4", b"HTTP/1.1 4")) and len(fixture.requests) == before
        ), (extra, reply[:300], fixture.requests[before:])
        checks.append("denied framing " + extra.decode().strip())
    for target_text in [b"http://docker/_ping", b"//docker/_ping", b"/_ping#fragment"]:
        before = len(fixture.requests)
        reply = raw(port, b"GET " + target_text + b" HTTP/1.1\r\nHost: fixture\r\n\r\n")
        assert (
            reply.startswith((b"HTTP/1.0 4", b"HTTP/1.1 4")) and len(fixture.requests) == before
        ), (target_text, reply[:300], fixture.requests[before:])
        checks.append("denied target " + target_text.decode())
    # Both must keep a second request on the same plaintext connection from reaching Docker.
    before = len(fixture.requests)
    raw(
        port,
        b"GET /_ping HTTP/1.1\r\nHost: fixture\r\n\r\nGET /version HTTP/1.1\r\nHost: fixture\r\n\r\n",
    )
    assert len(fixture.requests) == before + 1
    checks.append("one request per connection")
    if engine == "rust":
        for extra in [
            b"Content-Length: 0\r\nContent-Length: 1\r\n",
            b"Expect: 100-continue\r\n",
            b"X-Big: " + b"x" * 40000 + b"\r\n",
        ]:
            before = len(fixture.requests)
            reply = raw(port, b"GET /_ping HTTP/1.1\r\nHost: fixture\r\n" + extra + b"\r\n")
            # Oversized headers may close/reset before a 4xx is delivered.
            assert (not reply or reply.startswith(b"HTTP/1.1 4")) and len(
                fixture.requests
            ) == before, (extra[:60], reply[:200])
            checks.append("strict malformed header rejection")
        for mode in ["error", "redirect", "malformed", "oversized", "disconnect", "timeout"]:
            fixture.mode = mode
            status, headers, body = request(port, "/containers/json")
            transcripts.append({"fixture_mode": mode, "status": status, "body": body.decode()})
            assert (
                status >= 400 and CANARY.encode() not in body and CANARY not in json.dumps(headers)
            )
            checks.append("bounded sanitized " + mode)
        fixture.mode = "normal"
        assert request(port, "/_ping")[0] == 200
    return {"checks": checks, "transcripts": transcripts}


def churn(port, fixture):
    for _ in range(20):
        connections = []
        try:
            for _ in range(8):
                connection = HTTPConnection("127.0.0.1", port, timeout=15)
                connection.request("GET", f"/containers/{CID}/logs?stdout=true&follow=true")
                response = connection.getresponse()
                assert response.status == 200
                connections.append((connection, response))
            assert request(port, "/_ping")[0] == 200
        finally:
            for connection, response in connections:
                response.close()
                connection.close()
    for _ in range(100):
        if fixture.active == 0:
            return {"streams_opened_and_abandoned": 160, "upstream_active_after": 0}
        time.sleep(0.1)
    raise AssertionError(f"abandoned upstream streams: {fixture.active}")


def benchmark(name, port, count):
    paths = [
        "/containers/json?all=1",
        f"/containers/{CID}/json",
        f"/containers/{CID}/stats?stream=true",
        f"/containers/{CID}/logs?stdout=true&tail=10",
    ]
    for i in range(40):
        assert request(port, paths[i % len(paths)])[0] == 200
    before = sample(name)
    latencies = []
    start = time.perf_counter()

    def one(i):
        then = time.perf_counter()
        assert request(port, paths[i % len(paths)])[0] == 200
        return (time.perf_counter() - then) * 1000

    with ThreadPoolExecutor(max_workers=8) as pool:
        latencies = list(pool.map(one, range(count)))
    elapsed = time.perf_counter() - start
    after = sample(name)
    ordered = sorted(latencies)
    return {
        "requests": count,
        "concurrency": 8,
        "wall_seconds": elapsed,
        "cpu_usec": after["cpu_usec"] - before["cpu_usec"],
        "before": before,
        "after": after,
        "p50_ms": statistics.median(ordered),
        "p95_ms": ordered[int(0.95 * (len(ordered) - 1))],
        "p99_ms": ordered[int(0.99 * (len(ordered) - 1))],
        "latency_ms": latencies,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-image", default="strands-docker-read-api:rust-candidate")
    parser.add_argument("--engines", nargs="+", choices=["rust"], default=["rust"])
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--requests", type=int, default=400)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.rounds < 1 or args.requests < 1:
        parser.error("rounds and requests must be positive")
    args.output.mkdir(parents=True, exist_ok=True)
    result = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "limits": {"cpus": 0.5, "memory": "256m", "pids": 128},
        "images": {},
        "runs": [],
        "source_sha256": {
            str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in [
                Path(__file__),
                *sorted((ROOT / "security/docker-read-api/src").glob("*.rs")),
                ROOT / "security/docker-read-api/Cargo.lock",
            ]
        },
    }
    network = "read-api-check-" + uuid.uuid4().hex[:10]
    docker("network", "create", network)
    try:
        with tempfile.TemporaryDirectory(prefix="read-api-fixture-") as directory:
            Path(directory).chmod(0o755)
            fixture = Fixture(str(Path(directory) / "docker.sock"), Handler)
            (Path(directory) / "docker.sock").chmod(0o777)
            threading.Thread(target=fixture.serve_forever, daemon=True).start()
            try:
                for round_id in range(args.rounds):
                    engines = ["rust"]
                    for engine in engines:
                        if engine not in args.engines:
                            continue
                        image = getattr(args, engine + "_image")
                        result["images"][engine] = json.loads(
                            docker(
                                "image",
                                "inspect",
                                image,
                                "--format",
                                '{"id":{{json .Id}},"size":{{.Size}}}',
                            )
                        )
                        with target(image, directory, network) as (name, port):
                            run = {"engine": engine, "round": round_id, "idle": sample(name)}
                            if round_id == 0:
                                run["contracts"] = contracts(port, fixture, engine)
                            fixture.requests.clear()
                            run["benchmark"] = benchmark(name, port, args.requests)
                            run["churn"] = churn(port, fixture)
                            # Both upstream pools expire after 30s. Wait equally before comparing recovery.
                            time.sleep(31)
                            run["recovered"] = sample(name)
                            result["runs"].append(run)
                            (args.output / "comparison.json").write_text(
                                json.dumps(result, indent=2)
                            )
                            print(
                                json.dumps(
                                    {
                                        "engine": engine,
                                        "round": round_id,
                                        "p95_ms": run["benchmark"]["p95_ms"],
                                        "cpu_usec": run["benchmark"]["cpu_usec"],
                                        "idle_memory": run["idle"]["memory_current"],
                                        "recovered_memory": run["recovered"]["memory_current"],
                                    }
                                ),
                                flush=True,
                            )
            finally:
                fixture.shutdown()
                fixture.server_close()
    finally:
        docker("network", "rm", network)
    print("Gateway contracts and matched benchmarks passed; evidence: " + str(args.output))


if __name__ == "__main__":
    main()
