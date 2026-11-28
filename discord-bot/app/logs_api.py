"""Logs and traces for a debugger, behind the session API's gate (docs/agent-api.md).

`GET /api/logs` reads the bot's own log lines back from Loki, which only this container can
reach: the selector is fixed (`{container="discord-bot"}`), every parameter is allow-listed
and escaped here, and the window and the count are capped, so no LogQL from a client ever
reaches the store. Lines come back parsed: the bot's own time, level and logger, the message,
the request id Alloy extracted (monitoring/alloy/config.alloy) and the message's key=value
fields. `GET /api/traces…` serves app/traces.py, falling back to the log lines of a request
the index no longer holds.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import httpx
from starlette.requests import Request
from starlette.responses import JSONResponse

log = logging.getLogger("discord-bot.logs-api")

SELECTOR = '{container="discord-bot"}'
PARAMS = frozenset({"since", "until", "rid", "logger", "level", "text", "limit", "direction"})
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
RID = re.compile(r"^[0-9a-f]{6,32}$")
LOGGER = re.compile(r"^[a-z0-9_.-]{1,64}$")
RELATIVE = re.compile(r"^(\d{1,6})([smhd])$")
TEXT_MAX = 200
# A log line as app/__main__.py writes it: asctime, padded level, logger, " | ", message.
LINE = re.compile(r"^(?P<at>\S+)\s+(?P<level>[A-Z]+)\s+(?P<logger>\S+) \| (?P<message>.*)$", re.S)
RID_IN_LINE = re.compile(r"\brid=([0-9a-f]{6,32})\b")
# key=value, key="quoted", key='repr-quoted'; the words before the first pair are the kind.
PAIR = re.compile(
    r"""(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\S*)"""
)


def _settings() -> Any:
    from .config import settings

    return settings


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def parse_when(value: str, now: float) -> int:
    """A moment as unix nanoseconds: `15m`/`2h`/`3d` back from `now`, or ISO-8601."""
    value = value.strip()
    m = RELATIVE.match(value)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        seconds = n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        return int((now - seconds) * 1e9)
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{value!r} is not a time (ISO-8601, or 15m/2h/3d)") from None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return int(when.timestamp() * 1e9)


def build_query(
    params: Mapping[str, str], now: float
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """The LogQL query and the Loki window for allow-listed parameters, and the parameters
    as read (echoed to the caller). Raises ValueError with the reason to refuse."""
    settings = _settings()
    unknown = sorted(set(params) - PARAMS)
    if unknown:
        raise ValueError(f"unknown parameter(s): {', '.join(unknown)}")
    since = parse_when(params.get("since") or "15m", now)
    until = parse_when(params["until"], now) if params.get("until") else int(now * 1e9)
    if since >= until:
        raise ValueError("since must be before until")
    if until - since > int(settings.logs_window_max_hours) * 3600 * 10**9:
        raise ValueError(f"the window is wider than {settings.logs_window_max_hours} hours")
    limit = int(params.get("limit") or 200) if str(params.get("limit", "200")).isdigit() else -1
    if not 1 <= limit <= int(settings.logs_limit_max):
        raise ValueError(f"limit must be 1..{settings.logs_limit_max}")
    direction = params.get("direction") or "backward"
    if direction not in ("forward", "backward"):
        raise ValueError("direction must be forward or backward")
    query = SELECTOR
    rid = params.get("rid")
    if rid:
        if not RID.match(rid):
            raise ValueError("rid must be 6-32 hex characters")
        query += f' | rid="{rid}"'
    level = params.get("level")
    if level:
        level = level.upper()
        if level not in LEVELS:
            raise ValueError(f"level must be one of {', '.join(LEVELS)}")
        query += f' |= " {level:<7} "'
    logger = params.get("logger")
    if logger:
        if not LOGGER.match(logger):
            raise ValueError("logger must be a dotted name")
        query += f' |= " {_escape(logger)}"'
    text = params.get("text")
    if text:
        if len(text) > TEXT_MAX or not text.isprintable():
            raise ValueError(f"text must be printable and at most {TEXT_MAX} characters")
        query += f' |= "{_escape(text)}"'
    echo = {
        "since": datetime.fromtimestamp(since / 1e9, UTC).isoformat(timespec="seconds"),
        "until": datetime.fromtimestamp(until / 1e9, UTC).isoformat(timespec="seconds"),
        "rid": rid or None,
        "logger": logger or None,
        "level": level or None,
        "text": text or None,
        "limit": limit,
        "direction": direction,
    }
    window = {"start": str(since), "end": str(until), "limit": str(limit), "direction": direction}
    return query, window, echo


def logfmt(message: str) -> tuple[str, dict[str, str]]:
    """The message's kind (the words before its first key=value) and its fields. A quoted
    value loses its quotes; `title=%.60s` values with spaces are read up to the next key."""
    first = PAIR.search(message)
    kind = message[: first.start()].strip() if first else message.strip()
    fields: dict[str, str] = {}
    pairs = list(PAIR.finditer(message))
    for i, m in enumerate(pairs):
        value = m.group("value")
        end = pairs[i + 1].start() if i + 1 < len(pairs) else len(message)
        if value[:1] in ("'", '"') and len(value) >= 2 and value[-1] == value[0]:
            value = value[1:-1]
        else:
            # An unquoted value runs to the next pair: "title=Run a search subject=…".
            value = message[m.start("value") : end].strip()
        fields[m.group("key")] = value
    return kind, fields


def parse_line(
    line: str, *, ts: str | None = None, labels: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """One log line as the API returns it."""
    m = LINE.match(line.rstrip("\n"))
    if m:
        at, level, logger, message = (
            m.group("at"),
            m.group("level"),
            m.group("logger"),
            m.group("message"),
        )
    else:
        at, level, logger, message = "", "", "", line.rstrip("\n")
    kind, fields = logfmt(message)
    rid = (labels or {}).get("rid") or fields.get("rid")
    if rid and not RID.match(rid):
        rid = None
    if not rid:
        found = RID_IN_LINE.search(message)
        rid = found.group(1) if found else None
    return {
        "ts": ts,
        "at": at,
        "level": level,
        "logger": logger,
        "kind": kind,
        "message": message,
        "rid": rid,
        "fields": fields,
    }


_client: httpx.AsyncClient | None = None
_busy = asyncio.Semaphore(2)


def client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(
            timeout=float(_settings().loki_timeout_seconds), follow_redirects=False, trust_env=False
        )
    return _client


class StoreUnavailable(RuntimeError):
    pass


async def query_loki(query: str, window: Mapping[str, str]) -> list[dict[str, Any]]:
    """Parsed lines, oldest first, from one Loki range query."""
    url = str(_settings().loki_url).rstrip("/") + "/loki/api/v1/query_range"
    try:
        # The Loki URL from settings plus a literal path.
        # nosemgrep: project.python.httpx-url-not-fixed, python.fastapi.net.tainted-fastapi-http-request-httpx.tainted-fastapi-http-request-httpx
        r = await client().get(url, params={"query": query, **window})
    except httpx.HTTPError as exc:
        raise StoreUnavailable(type(exc).__name__) from None
    if r.status_code != 200:
        log.warning("loki query failed status=%s", r.status_code)
        raise StoreUnavailable(f"HTTP {r.status_code}")
    try:
        body = r.json()
        streams = body["data"]["result"]
    except (ValueError, KeyError, TypeError):
        raise StoreUnavailable("malformed response") from None
    rows: list[tuple[int, dict[str, Any]]] = []
    for stream in streams:
        labels = stream.get("stream") or {}
        for value in stream.get("values") or ():
            nanos = int(value[0])
            ts = datetime.fromtimestamp(nanos / 1e9, UTC).isoformat(timespec="microseconds")
            rows.append((nanos, parse_line(str(value[1]), ts=ts, labels=labels)))
    rows.sort(key=lambda x: x[0])
    return [line for _, line in rows]


# ── routes ───────────────────────────────────────────────────────────────────


class NotOwner(Exception):
    pass


def _gate(request: Request):
    """The session API's gate, and then the owner check again, here: the lines and traces
    these routes return are everyone's turns (the owner debugs the whole service), so they
    belong to the configured owner alone even if the API's admission were ever widened."""
    from . import session_api

    email, admitted_ns, bot = session_api._gate(request)
    owner = str(_settings().public_corpus_owner or "").strip().lower()
    if not owner or str(email).strip().lower() != owner:
        raise NotOwner()
    return email, admitted_ns, bot


def _error(status: int, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": message, **extra}, status)


async def logs(request: Request) -> JSONResponse:
    try:
        email, _ns, _bot = _gate(request)
    except NotOwner:
        return _error(403, "Owner only")
    params = dict(request.query_params.items())
    try:
        query, window, echo = build_query(params, time.time())
    except ValueError as exc:
        return _error(400, str(exc))
    if _busy.locked():
        return _error(429, "Log store busy")
    async with _busy:
        try:
            lines = await query_loki(query, window)
        except StoreUnavailable as exc:
            log.warning("logs query failed email=%s why=%s", email, exc)
            return _error(503, "Log store unavailable")
    if echo["direction"] == "backward":
        lines.reverse()
    log.info(
        "logs query email=%s rid=%s limit=%d n=%d",
        email,
        echo["rid"] or "-",
        echo["limit"],
        len(lines),
    )
    return JSONResponse({"query": echo, "lines": lines, "truncated": len(lines) >= echo["limit"]})


async def traces_list(request: Request) -> JSONResponse:
    from . import traces

    try:
        _gate(request)
    except NotOwner:
        return _error(403, "Owner only")
    raw = request.query_params.get("limit", "50")
    limit = int(raw) if raw.isdigit() else 0
    if not 1 <= limit <= 200:
        return _error(400, "limit must be 1..200")
    return JSONResponse({"traces": traces.summaries(limit)})


async def _trace_from_logs(rid: str) -> Any:
    from . import traces

    settings = _settings()
    now = time.time()
    window = {
        "start": str(int((now - settings.logs_window_max_hours * 3600) * 1e9)),
        "end": str(int(now * 1e9)),
        "limit": str(settings.logs_limit_max),
        "direction": "forward",
    }
    async with _busy:
        lines = await query_loki(f'{SELECTOR} | rid="{rid}"', window)
    return traces.from_lines(rid, lines)


async def trace_get(request: Request) -> JSONResponse:
    from . import traces

    try:
        _gate(request)
    except NotOwner:
        return _error(403, "Owner only")
    rid = request.path_params["rid"]
    if not RID.match(rid):
        return _error(400, "rid must be 6-32 hex characters")
    source = request.query_params.get("source", "auto")
    if source not in ("auto", "memory", "logs"):
        return _error(400, "source must be auto, memory or logs")
    brief = request.query_params.get("brief", "0") == "1"
    with_facts = request.query_params.get("facts", "0") == "1"
    found = traces.get(rid) if source != "logs" else None
    if found is None and source != "memory":
        try:
            found = await _trace_from_logs(rid)
        except StoreUnavailable:
            return _error(503, "Log store unavailable")
    if found is None:
        return _error(404, "No such request")
    return JSONResponse(found.to_json(brief=brief, facts=with_facts))


async def session_trace(request: Request) -> JSONResponse:
    from . import session_api, traces

    try:
        email, _ns, _bot = _gate(request)
    except NotOwner:
        return _error(403, "Owner only")
    session = session_api._find(request, email)
    if session is None:
        return _error(404, "No such session")
    if not session.request_id:
        return _error(409, "No turn yet")
    brief = request.query_params.get("brief", "0") == "1"
    found = traces.get(session.request_id)
    if found is None:
        try:
            found = await _trace_from_logs(session.request_id)
        except StoreUnavailable:
            return _error(503, "Log store unavailable")
    if found is None:
        return _error(404, "No trace for the current turn")
    out = found.to_json(brief=brief)
    out["history"] = list(session.history)
    return JSONResponse(out)
