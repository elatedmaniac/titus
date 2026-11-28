"""Code analysis of ticket files (app/server.py): a background job on one file at a time;
a view is answered only from an analysis that is ready; analysing another file replaces it,
and that is said; attachments keep working when no job is running."""

from _check import check, check_true, summary  # noqa: E402
import asyncio
import hashlib
import json

from app import members, server
from app.rea import ReaError


class FakeRea:
    """The engine's surface the server uses: one open file, slow first call."""

    def __init__(self):
        self.lock = asyncio.Lock()
        self.target = None
        self.calls = []
        self.gate = asyncio.Event()
        self.fail = None

    async def ensure_open(self, path):
        self.target = path
        return {"format": "elf", "kind": "executable", "architecture": "x86_64"}

    async def call(self, tool, args, timeout=None):
        self.calls.append((tool, timeout))
        if tool == "list_strings" and args.get("detail") == "summary":
            await self.gate.wait()  # the analysis
            if self.fail:
                raise ReaError(self.fail, code="engine")
        return {"structuredContent": {"result": [{"address": "0x1", "value": "main"}]}}

    async def stop(self):
        return None


def put(data: bytes) -> str:
    sha = hashlib.sha256(data).hexdigest()
    path = members.VAULT / sha[:2] / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha


async def call(method, path, body=None):
    out = {"status": None, "body": b""}
    sent = {"done": False}

    async def receive():
        if sent["done"]:
            return {"type": "http.disconnect"}
        sent["done"] = True
        return {
            "type": "http.request",
            "body": json.dumps(body).encode() if body else b"",
            "more_body": False,
        }

    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"] = msg["status"]
        else:
            out["body"] += msg.get("body", b"")

    await server.app({"type": "http", "method": method, "path": path, "headers": []}, receive, send)
    return out["status"], json.loads(out["body"]) if out["body"] else None


async def settle():
    for _ in range(50):
        await asyncio.sleep(0.01)
        if not any(j["state"] == "running" for j in server.deep.values()):
            return


async def main() -> None:
    server.state["ready"] = True
    fake = server.rea = FakeRea()
    a, b = put(b"\x7fELF first program"), put(b"\x7fELF second program")
    view = {"source": "ticket", "sha256": a, "view": "functions"}

    check("an unknown file is 404", (await call("POST", "/v1/analyze/" + "0" * 64))[0], 404)
    check(
        "a file not analysed has no state",
        (await call("GET", f"/v1/analyze/{a}"))[1],
        {"state": "absent"},
    )
    status, body = await call("POST", "/v1/inspect", view)
    check(
        "a view of it is refused until it is analysed",
        (status, body["analysis"]["state"]),
        (409, "absent"),
    )
    check("and the engine was not touched", fake.target, None)

    server.DEEP_MAX = 10
    status, body = await call("POST", f"/v1/analyze/{a}")
    check("a file past the limit is 413", status, 413)
    check_true("and says to extract a member", "Extract the member" in body["error"])
    server.DEEP_MAX = 1024**3

    status, body = await call("POST", f"/v1/analyze/{a}")
    check("analysis starts as a job", (status, body["state"]), (202, "running"))
    await asyncio.sleep(0.02)
    check("it is given the long timeout", fake.calls[0], ("list_strings", server.DEEP_TIMEOUT))
    check(
        "starting it again reports it running",
        (await call("POST", f"/v1/analyze/{a}"))[1]["state"],
        "running",
    )
    status, body = await call("POST", f"/v1/analyze/{b}")
    check("a second file waits its turn", status, 429)
    status, body = await call("POST", "/v1/inspect", view)
    check("no view while it runs", (status, body["analysis"]["state"]), (409, "running"))
    status, body = await call(
        "POST", "/v1/inspect", {"owner": "x" * 32, "sha256": a, "view": "overview"}
    )
    check("an attachment nobody stored is 404 as before", status, 404)

    fake.gate.set()
    await settle()
    state = (await call("GET", f"/v1/analyze/{a}"))[1]
    check("it becomes ready", state["state"], "ready")
    check_true("with how long it took", "seconds" in state and "path" not in state)
    status, body = await call("POST", "/v1/inspect", view)
    check("a view is answered from it", (status, body["view"]), (200, "functions"))
    check(
        "without analysing again",
        [c for c in fake.calls if c[0] == "list_strings"],
        [("list_strings", server.DEEP_TIMEOUT)],
    )

    # Another file is analysed: the first is replaced, and says so.
    status, body = await call("POST", f"/v1/analyze/{b}")
    check("the next file starts once the engine is free", (status, body["state"]), (202, "running"))
    await settle()
    check(
        "the first is now replaced", (await call("GET", f"/v1/analyze/{a}"))[1]["state"], "replaced"
    )
    status, body = await call("POST", "/v1/inspect", view)
    check(
        "a view of the replaced file is refused",
        (status, body["analysis"]["state"]),
        (409, "replaced"),
    )
    check("it can be started again", (await call("POST", f"/v1/analyze/{a}"))[0], 202)
    await settle()
    check("and is ready again", (await call("GET", f"/v1/analyze/{a}"))[1]["state"], "ready")

    # A failed analysis is recorded, and can be retried.
    fake.fail = "Ghidra ran out of memory"
    await call("POST", f"/v1/analyze/{b}")
    await settle()
    failed = (await call("GET", f"/v1/analyze/{b}"))[1]
    check(
        "a failure is recorded with its reason",
        (failed["state"], failed["error"]),
        ("failed", "Ghidra ran out of memory"),
    )
    fake.fail = None
    check("and can be retried", (await call("POST", f"/v1/analyze/{b}"))[0], 202)
    await settle()

    # Extraction through the route.
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("bin/tool", b"\x7fELF member bytes")
    parent = put(buf.getvalue())
    status, body = await call("POST", "/v1/extract", {"sha256": parent, "member": "bin/tool"})
    check("a member is extracted", (status, body["size"], body["parent"]), (200, 17, parent))
    check_true("and typed", "type" in body)
    check(
        "a missing member is 404",
        (await call("POST", "/v1/extract", {"sha256": parent, "member": "nope"}))[0],
        404,
    )
    check(
        "a body without a member is 400",
        (await call("POST", "/v1/extract", {"sha256": parent}))[0],
        400,
    )
    check(
        "the member can be analysed like a vault file",
        (await call("POST", f"/v1/analyze/{body['sha256']}"))[0],
        202,
    )
    await settle()
    member = body["sha256"]

    # A member with a ready analysis is pinned against eviction; one replaced is not.
    check_true("a ready member is pinned", member in server._pinned())
    check_true("a replaced file is not", a not in server._pinned())

    # A view that was waiting for the engine while another file was opened is refused,
    # not answered by opening its file again inside the request.
    opens = []
    real_open = fake.ensure_open

    async def counting_open(path):
        opens.append(path)
        return await real_open(path)

    fake.ensure_open = counting_open
    await fake.lock.acquire()
    waiting = asyncio.create_task(
        call("POST", "/v1/inspect", {"source": "ticket", "sha256": member, "view": "functions"})
    )
    await asyncio.sleep(0.02)
    fake.target = "/elsewhere"  # another file was opened while the view waited
    fake.lock.release()
    status, body = await waiting
    check(
        "a view whose analysis was replaced while it waited is 409",
        (status, body["analysis"]["state"]),
        (409, "replaced"),
    )
    check("and its file is not reopened", opens, [])


asyncio.run(main())
raise SystemExit(summary())
