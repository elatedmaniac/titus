"""The file vault's HTTP front (docs/file-vault.md).

Two callers, told apart by where they connect from on vault-net (which is internal):

The bot (VAULT_BOT_ADDR), for a person it has already admitted:
  POST /v1/uploads                 {owner, ticket, name, size, declared?} -> the upload
  GET  /v1/uploads/{id}            the upload: owner, ticket, size, offset, state, sha256
  POST /v1/uploads/{id}/registered the upload is on its ticket; it becomes a holding
  GET  /v1/files/{sha256}          {sha256, size, present, name, expires}
  GET  /v1/usage?owner=            bytes held against the limits

nginx (VAULT_PROXY_ADDR), carrying a browser's bytes and the identity it verified
(X-Auth-Email). A resumable upload in the manner of tus 1.0:
  HEAD   /uploads/{id}             Upload-Offset, Upload-Length
  PATCH  /uploads/{id}             append one chunk at Upload-Offset
  DELETE /uploads/{id}             give up

GET /healthz answers anyone. Nothing here reads what a file contains.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import urllib.parse
from pathlib import Path

import uvicorn

from . import selftest
from . import vault as limits
from .vault import Refused, Vault

log = logging.getLogger("file-vault")
BOT = os.environ.get("VAULT_BOT_ADDR", "10.77.9.21")
PROXY = os.environ.get("VAULT_PROXY_ADDR", "10.77.9.15")
SITE = os.environ.get("VAULT_SITE_ORIGIN", "https://agent.example.com")
CLIENT = "titus-settings"  # the header only same-origin script can add (mcp_api._csrf_problem)
MAX_JSON = 8 * 1024
SWEEP_SECONDS = 3600
state: dict = {"status": "starting", "ready": False, "error": "", "selftest": None}
vault: Vault | None = None
_locks: dict[str, asyncio.Lock] = {}


async def _send(send, status: int, payload: dict | None = None, headers: dict | None = None):
    data = b"" if payload is None else json.dumps(payload).encode()
    head = [(b"cache-control", b"no-store")]
    if payload is not None:
        head.append((b"content-type", b"application/json"))
    head += [(k.lower().encode(), str(v).encode()) for k, v in (headers or {}).items()]
    await send({"type": "http.response.start", "status": status, "headers": head})
    await send({"type": "http.response.body", "body": data})


async def _json(receive) -> dict:
    chunks, size = [], 0
    while True:
        msg = await receive()
        chunk = msg.get("body", b"")
        size += len(chunk)
        if size > MAX_JSON:
            raise Refused(413, "request too large")
        chunks.append(chunk)
        if not msg.get("more_body"):
            break
    try:
        body = json.loads(b"".join(chunks) or b"{}")
    except ValueError:
        raise Refused(400, "JSON body required") from None
    if not isinstance(body, dict):
        raise Refused(400, "JSON object required")
    return body


def _headers(scope) -> dict[str, str]:
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}


async def _internal(scope, receive, send, v: Vault):
    """The bot's routes."""
    path, method = scope["path"], scope["method"]
    parts = path.strip("/").split("/")
    if method == "POST" and parts == ["v1", "uploads"]:
        body = await _json(receive)
        made = v.create(
            str(body.get("owner") or ""),
            str(body.get("ticket") or ""),
            str(body.get("name") or ""),
            body.get("size"),
            str(body.get("declared") or ""),
        )
        log.info("upload created id=%s owner=%s bytes=%d", made["id"], made["owner"], made["size"])
        return await _send(send, 201, made)
    if len(parts) == 3 and parts[:2] == ["v1", "uploads"] and method == "GET":
        return await _send(send, 200, v.upload(parts[2]))
    if len(parts) == 4 and parts[:2] == ["v1", "uploads"] and parts[3] == "registered":
        if method != "POST":
            raise Refused(405, "POST only")
        return await _send(send, 200, v.register(parts[2]))
    if len(parts) == 3 and parts[:2] == ["v1", "files"] and method == "GET":
        query = urllib.parse.parse_qs(scope.get("query_string", b"").decode("latin-1"))
        one = lambda key: (query.get(key) or [""])[0]  # noqa: E731
        return await _send(send, 200, v.file(parts[2], one("owner").lower(), one("ticket").upper()))
    if parts == ["v1", "usage"] and method == "GET":
        query = urllib.parse.parse_qs(scope.get("query_string", b"").decode("latin-1"))
        return await _send(send, 200, v.usage((query.get("owner") or [""])[0].lower()))
    raise Refused(404, "not found")


def _offset(headers: dict[str, str]) -> int:
    try:
        offset = int(headers.get("upload-offset", ""))
    except ValueError:
        raise Refused(400, "Upload-Offset required") from None
    if offset < 0:
        raise Refused(400, "Upload-Offset required")
    return offset


async def _public(scope, receive, send, v: Vault):
    """A browser's routes, through nginx."""
    headers = _headers(scope)
    method = scope["method"]
    parts = scope["path"].strip("/").split("/")
    if len(parts) != 2 or parts[0] != "uploads":
        raise Refused(404, "not found")
    owner = headers.get("x-auth-email", "").strip().lower()
    if not owner:
        raise Refused(401, "verified identity required")
    upload = parts[1]
    if method == "HEAD":
        row = v.upload(upload)
        if row["owner"] != owner:
            raise Refused(403, "this upload belongs to someone else")
        return await _send(
            send, 200, None, {"Upload-Offset": row["offset"], "Upload-Length": row["size"]}
        )
    # A write must be what only this site's own page can send.
    origin = headers.get("origin")
    if origin is not None and origin != SITE:
        raise Refused(403, "Origin must be the site")
    if headers.get("sec-fetch-site") not in (None, "same-origin"):
        raise Refused(403, "cross-site request refused")
    if headers.get("x-requested-with") != CLIENT:
        raise Refused(403, "client header required")
    if method == "DELETE":
        v.cancel(upload, owner)
        log.info("upload cancelled id=%s owner=%s", upload, owner)
        return await _send(send, 204)
    if method != "PATCH":
        raise Refused(405, "HEAD, PATCH or DELETE")
    if headers.get("content-type", "") != "application/offset+octet-stream":
        raise Refused(415, "Content-Type must be application/offset+octet-stream")
    declared = headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limits.MAX_CHUNK:
        raise Refused(413, f"a chunk is limited to {limits.MAX_CHUNK // 1024**2} MiB")
    lock = _locks.setdefault(upload, asyncio.Lock())
    if lock.locked():
        raise Refused(409, "another chunk of this upload is being written")
    async with lock:
        chunk = v.begin(upload, owner, _offset(headers))
        try:
            while True:
                msg = await receive()
                if msg["type"] == "http.disconnect":
                    chunk.abort()
                    return None
                await asyncio.to_thread(chunk.write, msg.get("body", b""))
                if not msg.get("more_body"):
                    break
            row = await asyncio.to_thread(chunk.commit)
        except BaseException:
            with contextlib.suppress(Exception):
                chunk.abort()
            raise
    extra = {"Upload-Offset": row["offset"]}
    if row["state"] != "uploading":
        extra["Upload-Sha256"] = row["sha256"]
        _locks.pop(upload, None)
        log.info("upload complete id=%s owner=%s sha256=%s", upload, owner, row["sha256"][:12])
    return await _send(send, 204, None, extra)


async def _sweeper(v: Vault) -> None:
    while True:
        try:
            done = await asyncio.to_thread(v.sweep)
            if any(done.values()):
                log.info("sweep %s", done)
        except Exception:  # noqa: BLE001 -- upkeep must not stop the service
            log.exception("sweep failed")
        await asyncio.sleep(SWEEP_SECONDS)


async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        task = None
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await asyncio.to_thread(_startup)
                if vault is not None:
                    task = asyncio.create_task(_sweeper(vault))
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                if task is not None:
                    task.cancel()
                await send({"type": "lifespan.shutdown.complete"})
                return None
    if scope["type"] != "http":
        return None
    path, method = scope["path"], scope["method"]
    if path == "/healthz" and method == "GET":
        return await _send(send, 200 if state["ready"] else 503, state)
    if not state["ready"] or vault is None:
        return await _send(send, 503, {"error": "not ready"})
    peer = (scope.get("client") or ("", 0))[0]
    try:
        if path.startswith("/v1/") and peer == BOT:
            return await _internal(scope, receive, send, vault)
        if path.startswith("/uploads/") and peer == PROXY:
            return await _public(scope, receive, send, vault)
        raise Refused(403, "not permitted from here")
    except Refused as refusal:
        return await _send(send, refusal.status, {"error": refusal.message})
    except Exception:  # noqa: BLE001 -- one bad request must not take the service down
        log.exception("request failed path=%s", path)
        return await _send(send, 500, {"error": "the file store failed"})


def _startup() -> None:
    global vault  # noqa: PLW0603 -- the one store this process serves
    try:
        state["selftest"] = selftest.boot(Path("/app/tests/boot"), prefix="VAULT_")
        state["ready"] = selftest.healthy(state["selftest"])
        if state["ready"]:
            vault = Vault()
        state["status"] = "healthy" if state["ready"] else "unhealthy"
        if not state["ready"]:
            state["error"] = "boot suites failed"
        log.info("file-vault ready=%s", state["ready"])
    except Exception as exc:  # noqa: BLE001 -- reported through /healthz
        state["ready"] = False
        state["error"] = f"{type(exc).__name__}: {exc}"[:500]
        log.exception("startup failed")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(name)s | %(message)s")
    uvicorn.run(
        app,
        host="0.0.0.0",  # noqa: S104 -- listens only on vault-net, which is internal
        port=int(os.environ.get("VAULT_PORT", "8140")),
        log_level="warning",
    )
