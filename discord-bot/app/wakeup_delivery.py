"""Durable at-least-once notification inbox; no stored credentials or agent execution."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from pathlib import Path
import re
import sqlite3
import time
import uuid

from .config import settings

# The clock, as module attributes tests patch instead of rewriting rows.
_now = time.time


log = logging.getLogger("discord-bot.wakeup-delivery")


def connect():
    path = Path(settings.feed_db_path).with_name("wakeup-delivery.sqlite")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("""CREATE TABLE IF NOT EXISTS inbox(
        id TEXT PRIMARY KEY, payload TEXT NOT NULL, state TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, due REAL NOT NULL DEFAULT 0,
        lease TEXT, until REAL NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '')""")
    return conn


def enqueue(payload: dict) -> str:
    if payload.get("kind") == "goal_wakeup":
        if not (
            re.fullmatch(r"(?:TKT|WI)-[0-9]{4,}", str(payload.get("ticket", "")))
            and isinstance(payload.get("wakeup_id"), str)
            and 0 < len(payload["wakeup_id"]) <= 128
            and isinstance(payload.get("thread_id"), str)
            and 0 < len(payload["thread_id"]) <= 128
        ):
            raise ValueError("invalid goal wakeup")
        identity = ["goal", payload["ticket"], payload["wakeup_id"]]
    else:
        if (
            not isinstance(payload.get("operation_id"), str)
            or not 0 < len(payload["operation_id"]) <= 128
        ):
            raise ValueError("invalid operation wakeup")
        identity = ["operation", payload["operation_id"]]
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(raw.encode()) > 8192:
        raise ValueError("oversized wakeup")
    key = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    with connect() as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        old = conn.execute("SELECT payload FROM inbox WHERE id=?", (key,)).fetchone()
        if old:
            if old[0] != raw:
                raise ValueError("conflicting wakeup identity")
            return key
        if conn.execute("SELECT COUNT(*) FROM inbox").fetchone()[0] >= 10000:
            raise RuntimeError("notification inbox full; retained for operator review")
        conn.execute("INSERT INTO inbox(id,payload,state) VALUES(?,?,'pending')", (key, raw))
    return key


def claim(key: str | None = None):
    now = _now()
    with connect() as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """SELECT * FROM inbox WHERE state='pending' AND due<=?
            AND until<=? AND (? IS NULL OR id=?) ORDER BY due,id LIMIT 1""",
            (now, now, key, key),
        ).fetchone()
        if row is None:
            return None
        token = uuid.uuid4().hex
        conn.execute(
            "UPDATE inbox SET lease=?,until=?,attempts=attempts+1 WHERE id=?",
            (token, now + 60, row["id"]),
        )
        return {**dict(row), "lease": token, "attempts": row["attempts"] + 1}


def finish(entry: dict, error: str = ""):
    with connect() as conn, conn:
        conn.execute(
            """UPDATE inbox SET state=?,due=?,until=0,lease=NULL,last_error=?
            WHERE id=? AND lease=?""",
            (
                "pending" if error else "delivered",
                _now() + min(3600, 2 ** min(entry["attempts"], 12)),
                error[:200],
                entry["id"],
                entry["lease"],
            ),
        )


async def deliver(bot, key: str | None = None) -> str:
    from . import operation_watch

    entry = claim(key)
    if entry is None:
        return "nobody waiting"
    payload = json.loads(entry["payload"])
    try:
        if payload.get("kind") == "goal_wakeup":
            thread = payload["thread_id"]
            text = (
                f"Goal `{payload['ticket']}` has a scheduled wakeup. "
                "Send a new message to resume with fresh authorization. "
                "This notification does not assert completion."
            )
        else:
            watch = operation_watch.peek(payload["operation_id"])
            if watch is None:
                raise ValueError("operation watch not yet registered")
            thread = watch["thread_id"]
            text = operation_watch.message(watch, payload)
        if not thread.isdecimal():
            raise ValueError("no Discord delivery destination; manual session resume required")
        channel = bot.get_channel(int(thread)) or await bot.fetch_channel(int(thread))
        await asyncio.wait_for(channel.send(text), timeout=20)
        finish(entry)
        if payload.get("kind") != "goal_wakeup":
            operation_watch.mark_delivered(payload["operation_id"])
        return "posted"
    except Exception as exc:  # noqa: BLE001 -- retain delivery for retry, never acknowledge failure
        finish(entry, type(exc).__name__)
        log.warning(
            "wakeup retained for retry id=%s error=%s", entry["id"][:12], type(exc).__name__
        )
        return f"delivery pending: {type(exc).__name__}"


async def worker(bot):
    await bot.wait_until_ready()
    while True:
        try:
            await asyncio.wait_for(deliver(bot), timeout=40)
        except Exception:
            log.exception("wakeup delivery failed; lease expiry permits retry")
        await asyncio.sleep(2)
