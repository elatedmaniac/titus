"""POST /v1/check {"text": str, "checks": ["toxic", "injection"]} -> scores.
GET /healthz -> 200 once the models loaded and the canaries passed.

No auth: the service listens only on guard-net (internal), shared with the bot alone,
and returns scores, never stored data."""

from __future__ import annotations

import asyncio
import json
import logging
import os

import uvicorn

from . import canary, checks

log = logging.getLogger("guardrails")
# 200k characters as JSON (ensure_ascii escapes up to 6 bytes each) fits.
MAX_BODY = 2 * 1024 * 1024
# Requests waiting on the model lock beyond this get 429: the client counts that as
# unverified, so a burst of long pages cannot queue without bound.
MAX_PENDING = int(os.environ.get("GUARDS_MAX_PENDING", "4"))
state = {"ready": False, "error": "", "pending": 0}


async def _body(receive) -> bytes:
    chunks, size = [], 0
    while True:
        msg = await receive()
        chunk = msg.get("body", b"")
        size += len(chunk)
        if size > MAX_BODY:
            raise ValueError("body too large")
        chunks.append(chunk)
        if not msg.get("more_body"):
            return b"".join(chunks)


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


async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                asyncio.get_running_loop().run_in_executor(None, _startup)
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return None
    if scope["type"] != "http":
        return None
    path, method = scope["path"], scope["method"]
    if path == "/healthz" and method == "GET":
        return await _send(send, 200 if state["ready"] else 503, state)
    if path != "/v1/check" or method != "POST":
        return await _send(send, 404, {"error": "not found"})
    if not state["ready"]:
        return await _send(send, 503, {"error": "not ready"})
    try:
        req = json.loads(await _body(receive))
        text, wanted = req["text"], req.get("checks", ["toxic", "injection"])
        if not isinstance(text, str) or not set(wanted) <= set(checks.CHECKS):
            raise ValueError("bad request")
    except (ValueError, KeyError, TypeError) as exc:
        return await _send(send, 400, {"error": str(exc)[:200]})
    if state["pending"] >= MAX_PENDING:
        return await _send(send, 429, {"error": "busy"})
    state["pending"] += 1
    try:
        out = await asyncio.get_running_loop().run_in_executor(None, checks.run, text, list(wanted))
    finally:
        state["pending"] -= 1
    log.info("check chars=%d checks=%s ms=%d", len(text), ",".join(wanted), out["ms"])
    return await _send(send, 200, out)


def _startup() -> None:
    try:
        checks.load()
        failures = canary.run()
        if failures:
            state["error"] = "; ".join(failures)[:500]
            log.error("canaries failed: %s", state["error"])
            return
        state["ready"] = True
        log.info("guardrails ready")
    except Exception as exc:  # noqa: BLE001 -- reported through /healthz
        state["error"] = f"{type(exc).__name__}: {exc}"[:500]
        log.exception("model load failed")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(name)s | %(message)s")
    uvicorn.run(
        app,
        host="0.0.0.0",  # noqa: S104 -- listens only on guard-net, which is internal
        port=int(os.environ.get("GUARDS_PORT", "8120")),
        log_level="warning",
    )
