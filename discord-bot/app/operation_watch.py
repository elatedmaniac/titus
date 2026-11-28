"""Tell the thread when a control-plane operation finishes, instead of polling.

When a resource tool returns an operation that is still running, the thread
that asked is recorded here. The control plane POSTs to `/operations/completed`
on the metrics listener when the operation ends (app/metrics.py); the record
says where to post. Nothing here needs a credential: the notification carries
only identifiers and the verdict, and the text posted names what the thread
already asked for.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from pathlib import Path
from typing import Any

from .config import settings

log = logging.getLogger("discord-bot.operation-watch")

TERMINAL = frozenset({"succeeded", "failed", "cancelled", "unknown"})
# Tools whose JSON answer may carry a still-running operation.
TOOLS = frozenset(
    {
        "resource_create",
        "resource_recover",
        "resource_purge",
        "graph_create",
        "graph_recover",
        "graph_write",
        "collection_upsert",
        "collection_delete_points",
        "database_mutate",
        "database_backup",
        "database_restore",
        "import_execute",
    }
)
NOTE = (
    " This continues in the background: this thread gets a message when it "
    "finishes, so do not poll its status."
)


def _connect() -> sqlite3.Connection:
    path = Path(settings.feed_db_path).with_name("operation-watch.sqlite")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS watch ("
        " operation_id TEXT PRIMARY KEY, resource_id TEXT NOT NULL, tool TEXT NOT NULL,"
        " label TEXT NOT NULL, thread_id TEXT NOT NULL, email TEXT NOT NULL,"
        " created REAL NOT NULL, notified REAL)"
    )
    return conn


def pending_operation(result: str) -> dict[str, Any] | None:
    """The still-running operation inside a tool's JSON answer, or None."""
    try:
        data = json.loads(result)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    op = data.get("operation") if isinstance(data.get("operation"), dict) else data
    if not isinstance(op, dict) or not op.get("id") or not op.get("resource_id"):
        return None
    if str(op.get("state", "")).lower() in TERMINAL:
        return None
    found = data.get("resource")
    resource = found if isinstance(found, dict) else {}
    return {
        "operation_id": str(op["id"]),
        "resource_id": str(op["resource_id"]),
        "action": str(op.get("action", "")),
        "name": str(resource.get("name", "") or ""),
    }


def record(result: str, *, tool: str, thread_id: str, email: str) -> bool:
    """Remember who to tell; True when the result named a running operation."""
    op = pending_operation(result)
    if op is None:
        return False
    label = f"{tool} {op['action']}".strip() + (f" ({op['name']})" if op["name"] else "")
    with _connect() as conn, conn:
        conn.execute(
            "INSERT OR IGNORE INTO watch"
            " (operation_id, resource_id, tool, label, thread_id, email, created)"
            " VALUES (?,?,?,?,?,?,?)",
            (op["operation_id"], op["resource_id"], tool, label, thread_id, email, time.time()),
        )
        conn.execute(
            "DELETE FROM watch WHERE notified IS NOT NULL AND created < ?",
            (time.time() - 7 * 86400,),
        )
    return True


def take(operation_id: str) -> dict[str, Any] | None:
    """The waiting thread for an operation, marked notified; None if nobody waits."""
    with _connect() as conn, conn:
        row = conn.execute(
            "SELECT * FROM watch WHERE operation_id=? AND notified IS NULL", (operation_id,)
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            "UPDATE watch SET notified=? WHERE operation_id=?", (time.time(), operation_id)
        )
        return dict(row)


def peek(operation_id: str) -> dict[str, Any] | None:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM watch WHERE operation_id=?", (operation_id,)).fetchone()
        return dict(row) if row is not None else None


def mark_delivered(operation_id: str) -> None:
    with _connect() as conn, conn:
        conn.execute(
            "UPDATE watch SET notified=? WHERE operation_id=?", (time.time(), operation_id)
        )


def message(entry: dict[str, Any], payload: dict[str, Any]) -> str:
    outcome = str(payload.get("outcome", "unknown"))
    head = {
        "succeeded": "Done",
        "failed": "Failed",
        "cancelled": "Cancelled",
    }.get(outcome, "Ended with an unknown result")
    text = f"{head}: {entry['label']} — operation `{entry['operation_id'][:8]}…` on resource `{entry['resource_id']}`."
    if payload.get("error"):
        text += f" Reason: `{str(payload['error'])[:120]}`."
    if outcome == "succeeded" and entry["tool"] in ("resource_create", "graph_create"):
        text += " The resource is ready to use."
    return text
