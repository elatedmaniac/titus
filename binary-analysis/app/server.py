"""Static analysis of a submitted file, for the discord bot.

PUT  /v1/files/{owner}?name=   raw bytes -> {"sha256", "size", "name", "type"}
POST /v1/triage/{sha256}       start triage of a vault file -> {"state", "result"?}
GET  /v1/triage/{sha256}       -> {"state": absent|queued|running|done|failed, "result"?}
POST /v1/extract               {"sha256", "member"} -> the member as its own file
POST /v1/analyze/{sha256}      start code analysis of a vault file or member (a background job)
GET  /v1/analyze/{sha256}      -> {"state": absent|running|ready|failed|replaced, "error"?}

A file from the vault or a member is inspected with {"source": "ticket"} in place of an
owner. Its analysis must be ready first: the engine holds one file's analysis at a time and
a large file takes long, so it is started as a job rather than inside a request.
POST /v1/inspect               {"owner", "sha256", "view", "target"?, "pattern"?, "kind"?, "limit"?}
                               -> {"view", "result", "cut"?}
GET  /healthz                  200 once the boot suites (engine canary included) passed

No auth: the service listens only on rea-net (internal), shared with the bot alone. It has
no route out, runs under gVisor, and never runs what it is given (app/rea.py ALLOWED).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import urllib.parse
from pathlib import Path

import uvicorn

from . import members, selftest, store, triage, views
from .rea import Rea, ReaError

log = logging.getLogger("binary-analysis")
MAX_JSON = 16 * 1024
# Requests waiting for the engine beyond this get 429: one analysis runs at a time, and a
# queue of minute-long analyses must not grow without bound.
MAX_PENDING = int(os.environ.get("REA_MAX_PENDING", "3"))
state: dict = {"status": "starting", "ready": False, "error": "", "pending": 0, "selftest": None}
rea = Rea()
# Code analysis of ticket files. The engine keeps the analysis of the one file it has open,
# and opening another discards it, so each file's state is tracked here: `ready` only while
# it is still the open file.
DEEP_MAX = int(os.environ.get("REA_DEEP_MAX_BYTES", str(1024**3)))
DEEP_TIMEOUT = float(os.environ.get("REA_DEEP_TIMEOUT", "3600"))
deep: dict[str, dict] = {}
_deep_tasks: set[asyncio.Task] = set()


def _deep_state(sha: str) -> dict:
    job = deep.get(sha)
    if job is None:
        return {"state": "absent"}
    if job["state"] == "ready" and rea.target != job["path"]:
        return {"state": "replaced", "error": "another file was analysed since; start it again"}
    return {k: v for k, v in job.items() if k != "path"}


def _pinned() -> set[str]:
    """Files whose member copy must stay: analysis running or readable, triage under way."""
    held = {
        sha
        for sha, job in list(deep.items())
        if job["state"] == "running" or (job["state"] == "ready" and rea.target == job["path"])
    }
    with triage._lock:
        held |= set(triage._jobs)
    return held


members.pinned = _pinned


def _deep_running() -> str | None:
    return next((sha for sha, job in deep.items() if job["state"] == "running"), None)


async def _deep_run(sha: str, path: str) -> None:
    job = deep[sha]
    started = asyncio.get_running_loop().time()
    try:
        async with rea.lock:
            await rea.ensure_open(path)
            # The first engine call is what runs the analysis; later views reuse it.
            await rea.call("list_strings", {"detail": "summary"}, DEEP_TIMEOUT)
        job["state"] = "ready"
    except ReaError as exc:
        job.update(state="failed", error=str(exc)[:400])
    except Exception as exc:  # noqa: BLE001 -- recorded as the job's outcome
        job.update(state="failed", error=f"{type(exc).__name__}: {exc}"[:400])
    job["seconds"] = round(asyncio.get_running_loop().time() - started, 1)
    log.info("analysis sha256=%s state=%s seconds=%s", sha[:12], job["state"], job["seconds"])


async def _analyze(send, method: str, sha: str):
    path = members.resolve(sha)
    if method == "GET":
        if path is None and sha not in deep:
            return await _send(send, 404, {"error": "no such file"})
        return await _send(send, 200, _deep_state(sha))
    if path is None:
        return await _send(send, 404, {"error": "no such file"})
    size = path.stat().st_size
    if size > DEEP_MAX:
        return await _send(
            send,
            413,
            {
                "error": f"code analysis is limited to {DEEP_MAX // 1024**2} MiB; this file is "
                f"{size // 1024**2} MiB. Extract the member you need and analyse that."
            },
        )
    current = _deep_state(sha)
    if current["state"] in ("running", "ready"):
        return await _send(send, 200, current)
    busy = _deep_running()
    if busy is not None:
        return await _send(
            send, 429, {"error": f"another file ({busy[:12]}) is being analysed; one at a time"}
        )
    deep[sha] = {"state": "running", "path": str(path), "size": size}
    task = asyncio.create_task(_deep_run(sha, str(path)))
    _deep_tasks.add(task)
    task.add_done_callback(_deep_tasks.discard)
    return await _send(send, 202, _deep_state(sha))


async def _read_json(receive) -> dict:
    chunks, size = [], 0
    while True:
        msg = await receive()
        chunk = msg.get("body", b"")
        size += len(chunk)
        if size > MAX_JSON:
            raise ValueError("request too large")
        chunks.append(chunk)
        if not msg.get("more_body"):
            break
    body = json.loads(b"".join(chunks))
    if not isinstance(body, dict):
        raise ValueError("a JSON object is required")
    return body


async def _extract(receive, send):
    try:
        req = await _read_json(receive)
        sha, member = str(req["sha256"]), str(req["member"])
    except (ValueError, KeyError, TypeError) as exc:
        return await _send(send, 400, {"error": f"bad request: {exc}"[:300]})
    try:
        made = await asyncio.to_thread(members.extract, sha, member)
    except members.Refused as refusal:
        return await _send(send, refusal.status, {"error": refusal.message})
    made["type"] = await _file_type(members.resolve(made["sha256"]))
    return await _send(send, 200, made)


async def _send(send, status: int, payload: dict) -> None:
    data = json.dumps(payload).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": data})


async def _file_type(path: Path) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            "file",
            "-b",
            str(path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), 20)
        return out.decode("utf-8", "replace").strip()[:300]
    except (OSError, TimeoutError):
        return ""


async def _upload(scope, receive, send, owner: str):
    query = urllib.parse.parse_qs(scope.get("query_string", b"").decode("latin-1"))
    try:
        upload = store.Upload(owner, (query.get("name") or [None])[0])
    except ValueError as exc:
        return await _send(send, 400, {"error": str(exc)})
    try:
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                upload.abort()
                return None
            upload.write(msg.get("body", b""))
            if not msg.get("more_body"):
                break
        sha, path = upload.commit()
    except store.TooLarge as exc:
        upload.abort()
        return await _send(send, 413, {"error": str(exc)})
    except ValueError as exc:
        return await _send(send, 400, {"error": str(exc)})
    log.info("stored owner=%s sha256=%s bytes=%d", owner, sha, upload.size)
    return await _send(
        send,
        200,
        {
            "sha256": sha,
            "size": path.stat().st_size,
            "name": path.name,
            "type": await _file_type(path),
        },
    )


async def _inspect(receive, send):
    chunks, size = [], 0
    while True:
        msg = await receive()
        chunk = msg.get("body", b"")
        size += len(chunk)
        if size > MAX_JSON:
            return await _send(send, 413, {"error": "request too large"})
        chunks.append(chunk)
        if not msg.get("more_body"):
            break
    try:
        req = json.loads(b"".join(chunks))
        ticket_file = req.get("source") == "ticket"
        owner = "" if ticket_file else str(req["owner"])
        sha, view = str(req["sha256"]), str(req["view"])
        target, pattern, kind = (req.get(k) for k in ("target", "pattern", "kind"))
        limit = int(req.get("limit") or 100)
        for value in (target, pattern, kind):
            if value is not None and (not isinstance(value, str) or len(value) > 300):
                raise ValueError("target, pattern and kind are strings of at most 300 characters")
    except (ValueError, KeyError, TypeError) as exc:
        return await _send(send, 400, {"error": f"bad request: {exc}"[:300]})
    if (bad := views.problem(view, target, pattern, kind)) is not None:
        return await _send(send, 400, {"error": bad})
    if ticket_file:
        # A vault file or member: answered only from an analysis that is ready, because
        # opening it here could take an hour and would discard the file now open.
        path = members.resolve(sha)
        if path is None:
            return await _send(send, 404, {"error": "no such file"})
        current = _deep_state(sha)
        if current["state"] != "ready":
            return await _send(
                send, 409, {"error": "this file's code is not analysed", "analysis": current}
            )
    else:
        path = store.path_of(owner, sha)
        if path is None:
            return await _send(
                send,
                404,
                {"error": "no such file here: it was never submitted, or it has been cleared"},
            )
        busy = _deep_running()
        if busy is not None:
            return await _send(
                send, 429, {"error": f"busy: a large file ({busy[:12]}) is being analysed"}
            )
    if state["pending"] >= MAX_PENDING:
        return await _send(send, 429, {"error": "busy: another analysis is running"})
    state["pending"] += 1
    try:
        async with rea.lock:
            # Checked again under the lock: another file's analysis may have run while this
            # request waited, and opening this file again here could take an hour.
            if ticket_file and rea.target != str(path):
                return await _send(
                    send,
                    409,
                    {"error": "this file's code is not analysed", "analysis": _deep_state(sha)},
                )
            opened = await rea.ensure_open(str(path))
            out = await views.run(
                rea, str(path), opened, view, target=target, pattern=pattern, kind=kind, limit=limit
            )
    except ReaError as exc:
        log.info("inspect view=%s failed code=%s", view, exc.code)
        status = 504 if exc.code == "timeout" else 422
        return await _send(send, status, {"error": str(exc)[:800], "code": exc.code})
    finally:
        state["pending"] -= 1
    log.info("inspect owner=%s sha256=%s view=%s", owner, sha[:12], view)
    return await _send(send, 200, out)


async def _triage(send, method: str, sha: str):
    """POST starts triage of a vault file (or reports it already done); GET reports it."""
    if triage.vault_path(sha) is None and triage.status(sha)["state"] == "absent":
        return await _send(send, 404, {"error": "no such file in the vault"})
    if method == "GET":
        return await _send(send, 200, triage.status(sha))
    try:
        started = triage.start(sha)
    except LookupError as exc:
        return await _send(send, 404, {"error": str(exc)})
    except OverflowError as exc:
        return await _send(send, 429, {"error": str(exc)})
    log.info("triage requested sha256=%s state=%s", sha[:12], started["state"])
    return await _send(send, 200 if "result" in started else 202, started)


async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                asyncio.get_running_loop().run_in_executor(None, _startup)
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                await rea.stop()
                await send({"type": "lifespan.shutdown.complete"})
                return None
    if scope["type"] != "http":
        return None
    path, method = scope["path"], scope["method"]
    if path == "/healthz" and method == "GET":
        return await _send(send, 200 if state["ready"] else 503, state)
    if not state["ready"]:
        return await _send(send, 503, {"error": "not ready"})
    if method == "PUT" and path.startswith("/v1/files/"):
        return await _upload(scope, receive, send, path.removeprefix("/v1/files/"))
    if method == "POST" and path == "/v1/inspect":
        return await _inspect(receive, send)
    if path.startswith("/v1/triage/") and method in ("GET", "POST"):
        return await _triage(send, method, path.removeprefix("/v1/triage/"))
    if path.startswith("/v1/analyze/") and method in ("GET", "POST"):
        return await _analyze(send, method, path.removeprefix("/v1/analyze/"))
    if method == "POST" and path == "/v1/extract":
        return await _extract(receive, send)
    return await _send(send, 404, {"error": "not found"})


def _startup() -> None:
    try:
        store.ROOT.mkdir(parents=True, exist_ok=True)
        Path(os.environ.get("HOME", "/state/home")).mkdir(parents=True, exist_ok=True)
        # The engine's scratch (a copy of the file and its project) is on the work volume;
        # whatever an earlier run left there is dead weight.
        scratch = Path(os.environ.get("TMPDIR", "/tmp"))  # noqa: S108 -- the container's own
        if scratch != Path("/tmp"):  # noqa: S108
            shutil.rmtree(scratch, ignore_errors=True)
            scratch.mkdir(parents=True, exist_ok=True)
        state["selftest"] = selftest.boot(Path("/app/tests/boot"), prefix="REA_")
        state["ready"] = selftest.healthy(state["selftest"])
        state["status"] = "healthy" if state["ready"] else "unhealthy"
        if not state["ready"]:
            state["error"] = "boot suites failed"
        log.info("binary-analysis ready=%s", state["ready"])
    except Exception as exc:  # noqa: BLE001 -- reported through /healthz
        state["error"] = f"{type(exc).__name__}: {exc}"[:500]
        log.exception("startup failed")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(name)s | %(message)s")
    uvicorn.run(
        app,
        host="0.0.0.0",  # noqa: S104 -- listens only on rea-net, which is internal
        port=int(os.environ.get("REA_PORT", "8130")),
        log_level="warning",
    )
