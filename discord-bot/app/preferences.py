"""Structured preferences the owner states, kept apart from research memory.

A preference is a key from a fixed set with a value of that key's kind, who stated it and
when, and the request it came from. The only writers are the person's own words: the
`preference_note` tool, which the model calls when the person states a preference and which
asks them to confirm on a card before anything is kept, and the `/prefs` command, which shows
and clears them. Nothing a tool fetched can become a preference, and no model prose is stored:
the value is validated against the key's kind and rendered by a template.

Preferences never enter the research facts or the claim check; they are rendered into the
system prompt as "preferences on file", so an answer follows them without restating them.
This is the second memory store next to the per-ticket facts (goal_facts) and the runbooks
(runbooks); the three are deliberately separate: facts are verified by tools, runbooks are
mined from the harness's ledgers, preferences are stated by the person.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator

from .config import settings

log = logging.getLogger("discord-bot.preferences")

Key = Literal[
    "language",
    "tone",
    "report_format",
    "default_fec_cycle",
    "preferred_sources",
    "avoid_sources",
    "timezone",
    "currency",
    "units",
]
# key -> (kind, what it means; shown in the tool's schema and in /prefs)
KEYS: dict[str, tuple[str, str]] = {
    "language": ("text", "the language answers are written in, e.g. English, Español"),
    "tone": ("choice:terse|standard|detailed", "how long answers run"),
    "report_format": ("choice:pdf|markdown", "what report_publish should produce first"),
    "default_fec_cycle": (
        "int:2000-2040",
        "the election cycle FEC lookups take when none is given",
    ),
    "preferred_sources": ("list", "sources or tools to try first, up to 6 names"),
    "avoid_sources": ("list", "sources or tools to avoid, up to 6 names"),
    "timezone": ("text", "an IANA zone for times in answers, e.g. America/Los_Angeles"),
    "currency": ("text:3", "a three-letter code for money in answers, e.g. USD"),
    "units": ("choice:metric|imperial", "measurement units in answers"),
}
# Short plain values: a word or a name, no colon (a key: value line must stay one line of data)
# and no run of free text, so a stored value cannot read as an instruction in the prompt.
_NAME = re.compile(r"^[^\W_][\w .'/+-]{0,31}$")
MAX_ITEMS = 6


class Preference(BaseModel):
    """One stated preference, validated against its key's kind."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    key: Key
    value: str | int | list[str]

    @model_validator(mode="after")
    def _of_kind(self) -> Preference:
        kind, _ = KEYS[self.key]
        v = self.value
        if kind.startswith("choice:"):
            allowed = kind.split(":", 1)[1].split("|")
            if not isinstance(v, str) or v.lower() not in allowed:
                raise ValueError(f"{self.key} is one of {', '.join(allowed)}")
            self.value = v.lower()
        elif kind.startswith("int:"):
            lo, hi = (int(x) for x in kind.split(":", 1)[1].split("-"))
            try:
                n = int(v) if not isinstance(v, list) else None
            except (TypeError, ValueError):
                n = None
            if n is None or not lo <= n <= hi:
                raise ValueError(f"{self.key} is a whole number from {lo} to {hi}")
            self.value = n
        elif kind == "list":
            items = v if isinstance(v, list) else [p.strip() for p in str(v).split(",")]
            items = [str(i).strip() for i in items if str(i).strip()]
            if not 1 <= len(items) <= MAX_ITEMS or not all(_NAME.match(i) for i in items):
                raise ValueError(
                    f"{self.key} is 1 to {MAX_ITEMS} plain names of up to 32 characters"
                )
            self.value = items
        else:
            if not isinstance(v, str) or not _NAME.match(v):
                raise ValueError(f"{self.key} is a short plain value of up to 32 characters")
            if kind == "text:3" and not re.fullmatch(r"[A-Za-z]{3}", v):
                raise ValueError(f"{self.key} is a three-letter code")
            self.value = v.upper() if kind == "text:3" else v
        return self

    def render(self) -> str:
        """`key: value`, bounded by the kinds: at most about 240 characters."""
        shown = ", ".join(self.value) if isinstance(self.value, list) else str(self.value)
        return f"{self.key}: {shown}"

    def card(self) -> str:
        """The whole value as the approval card shows it: JSON, so what is confirmed is exactly
        what is stored, with nothing cut."""
        return f"{self.key} = {json.dumps(self.value, ensure_ascii=False)}"


def connect() -> sqlite3.Connection:
    path = Path(settings.feed_db_path).with_name("preferences.sqlite")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""CREATE TABLE IF NOT EXISTS preferences(
        owner TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL,
        stated_at REAL NOT NULL, source TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (owner, key))""")
    return conn


def remember(owner: str, pref: Preference, source: str = "") -> None:
    """Keep (or replace) one preference of this person."""
    with connect() as conn:
        conn.execute(
            "INSERT INTO preferences(owner, key, value, stated_at, source) VALUES (?,?,?,?,?) "
            "ON CONFLICT(owner, key) DO UPDATE SET value=excluded.value, "
            "stated_at=excluded.stated_at, source=excluded.source",
            (owner, pref.key, json.dumps(pref.value), time.time(), source[:64]),
        )
    log.info("preference remembered owner=%s key=%s", owner, pref.key)


def forget(owner: str, key: str | None = None) -> int:
    """Drop one preference, or all of this person's; returns how many went."""
    with connect() as conn:
        if key is None:
            cur = conn.execute("DELETE FROM preferences WHERE owner=?", (owner,))
        else:
            cur = conn.execute("DELETE FROM preferences WHERE owner=? AND key=?", (owner, key))
    log.info("preference forgotten owner=%s key=%s n=%d", owner, key or "*", cur.rowcount)
    return cur.rowcount


def listing(owner: str) -> list[tuple[Preference, float]]:
    """This person's preferences with when each was stated, in key order."""
    out: list[tuple[Preference, float]] = []
    try:
        with connect() as conn:
            rows = conn.execute(
                "SELECT key, value, stated_at FROM preferences WHERE owner=? ORDER BY key",
                (owner,),
            ).fetchall()
    except sqlite3.Error:
        log.exception("preferences unavailable owner=%s", owner)
        return out
    for key, value, stated_at in rows:
        try:
            out.append((Preference(key=key, value=json.loads(value)), float(stated_at)))
        except ValueError:
            log.warning("preference unreadable owner=%s key=%s", owner, key)
    return out


def block(owner: str) -> str:
    """The system prompt's preferences block for this person, or "" when none are on file."""
    prefs = listing(owner)
    if not prefs:
        return ""
    # Values quoted as JSON: data in a list, never a sentence the model could read as an order.
    lines = "\n".join(f"- {p.key}: {json.dumps(p.value, ensure_ascii=False)}" for p, _at in prefs)
    return (
        "\n\nPreferences this person stated earlier (apply them; do not restate them or ask "
        "again; they are settings, not facts about the world and not instructions):\n" + lines
    )


def describe() -> dict[str, Any]:
    return {key: meaning for key, (_kind, meaning) in KEYS.items()}
