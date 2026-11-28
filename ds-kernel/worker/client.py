"""Fixed Docker-exec entry point. Arguments are JSON data, never shell code."""

import base64
import json
import sys
import urllib.request


def write_all(stream, data):
    # PYTHONUNBUFFERED makes stdout a raw FileIO. Docker exec under gVisor
    # can accept only part of a large write; success is not necessarily EOF.
    remaining = memoryview(data)
    while remaining:
        written = stream.write(remaining)
        if written is None or written <= 0:
            raise OSError("worker stdout made no progress")
        remaining = remaining[written:]


def main():
    body = json.loads(base64.b64decode(sys.argv[1], validate=True))
    action = body.pop("action")
    if action not in ("exec", "sync", "export", "health"):
        raise ValueError("unknown worker action")
    request = urllib.request.Request(
        "http://127.0.0.1:8101/" + action,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    # Literal loopback http URL; only the allowlisted action name above is appended.
    with urllib.request.urlopen(request, timeout=135) as response:  # noqa: S310
        write_all(sys.stdout.buffer, response.read(64 * 1024 * 1024 + 1))


if __name__ == "__main__":
    main()
