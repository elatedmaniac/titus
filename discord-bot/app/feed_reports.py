"""Bounded Discord reports from cached publisher metadata; no model or tools."""

from __future__ import annotations

import html
import re
import unicodedata
from datetime import UTC, date, datetime, time, timedelta
from urllib.parse import quote, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import discord

from . import feeds
from .config import settings


def text(value: str | None, limit: int = 220) -> str:
    """Render feed content as text, never as Discord markup or mentions."""
    value = re.sub(r"<[^>]*>", " ", html.unescape(value or ""))
    value = " ".join(value.split())
    value = "".join(c for c in value if not unicodedata.category(c).startswith("C"))
    if len(value) > limit:
        value = value[:limit].rstrip() + "…"
    return discord.utils.escape_mentions(discord.utils.escape_markdown(value))


def link(value: str) -> str:
    try:
        parsed = urlsplit(value)
        valid = (
            parsed.scheme in {"https", "http"}
            and parsed.hostname
            and not parsed.username
            and not parsed.password
            and len(value) <= 400
            and not any(c.isspace() or unicodedata.category(c).startswith("C") for c in value)
        )
    except ValueError:
        valid = False
    if not valid:
        return "Source URL unavailable."
    return "<" + quote(value, safe="/:?&=%+._~-#") + ">"


def source_list(source: str = "") -> str:
    snapshot = feeds.status(source)
    rows = snapshot["sources"]
    lines = [f"**Feed sources — {len(rows)} registered**"]
    if not rows:
        return "No feed sources are registered."
    for row in rows[:50]:
        state = "enabled" if row["enabled"] else "removed (disabled)"
        policy = "auto-ingest" if row["auto_ingest"] else "staging only"
        health = "not polled" if row["poll_ok"] is None else ("OK" if row["poll_ok"] else "failed")
        lines.append(
            f"**{text(row['name'], 100)}** (`{row['key']}`) — {state}; {policy}\n"
            f"Last poll: {health}, {row['poll_at'] or 'never'}. "
            f"RAG: {int(row['completed'] or 0)} completed / "
            f"{int(row['submitted'] or 0)} submitted / {int(row['failed'] or 0)} failed.\n"
            + link(row["url"])
        )
    if len(rows) > 50:
        lines.append("Showing 50 sources; use the source option to inspect another key.")
    lines.append("Owner controls: `/feeds remove source:key` · `/feeds enable source:key`.")
    return "\n\n".join(lines)


def daily_snapshot(
    day: str = "",
    timezone: str = "UTC",
    source: str = "",
    limit: int = 6,
    *,
    now: datetime | None = None,
) -> dict:
    now = now or datetime.now(UTC)
    try:
        zone = ZoneInfo(timezone)
    except (ValueError, ZoneInfoNotFoundError) as exc:
        raise ValueError("Use an IANA timezone, such as UTC or America/Los_Angeles.") from exc
    if day and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
        raise ValueError("Use a date in YYYY-MM-DD format.")
    try:
        selected = date.fromisoformat(day) if day else now.astimezone(zone).date()
    except ValueError as exc:
        raise ValueError("Use a valid date in YYYY-MM-DD format.") from exc
    if selected > now.astimezone(zone).date():
        raise ValueError("The summary date cannot be in the future.")
    start = datetime.combine(selected, time.min, zone).astimezone(UTC)
    end = datetime.combine(selected + timedelta(days=1), time.min, zone).astimezone(UTC)
    cutoff = min(end, now.astimezone(UTC))
    limit = max(1, min(limit, 10))
    with feeds._connect() as conn:
        # Legacy rows may predate normalized publication dates. Normalize for
        # this read only; a report must not enqueue revisits or alter history.
        conn.create_function(
            "feed_date", 1, lambda value: feeds._date(value or ""), deterministic=True
        )
        conn.execute("BEGIN")
        sources = conn.execute(
            "SELECT s.key,s.name,s.enabled,p.at AS poll_at,p.ok AS poll_ok "
            "FROM sources s LEFT JOIN polls p ON p.source=s.key "
            "WHERE s.scope='public' AND (?='' OR s.key=?) ORDER BY s.key",
            (source, source),
        ).fetchall()
        if source and not sources:
            raise ValueError("Unknown feed source; use /feeds list for its key.")
        if source and not sources[0]["enabled"]:
            raise ValueError("That source is removed; summaries use enabled sources only.")
        conn.execute("""CREATE TEMP VIEW daily_candidates AS
            SELECT i.*,s.name AS source_name,
                   COALESCE(i.published_at,feed_date(i.published)) AS publication
            FROM items i JOIN sources s ON s.key=i.source
            WHERE s.enabled=1 AND s.scope='public'
        """)
        window = (
            "FROM daily_candidates WHERE (?='' OR source=?) AND publication>=? AND publication<?"
        )
        args = (source, source, start.isoformat(), cutoff.isoformat())
        total, publishers = conn.execute(
            "SELECT COUNT(*),COUNT(DISTINCT source) " + window,
            args,
        ).fetchone()
        entries = conn.execute(
            "SELECT id,source,source_name,title,link,summary,cves,publication,ingested "
            + window
            + " ORDER BY publication DESC,id LIMIT ?",
            (*args, limit),
        ).fetchall()
        undated = conn.execute(
            "SELECT COUNT(*) FROM daily_candidates WHERE (?='' OR source=?) "
            "AND publication IS NULL AND first_seen>=? AND first_seen<?",
            args,
        ).fetchone()[0]
    active = [dict(row) for row in sources if row["enabled"]]
    stale_before = now - timedelta(seconds=max(3600, 2 * settings.feed_poll_seconds))
    gaps = [
        row["key"]
        for row in active
        if row["poll_ok"] != 1
        or not row["poll_at"]
        or row["poll_at"] < stale_before.astimezone(UTC).isoformat()
    ]
    return {
        "day": selected.isoformat(),
        "timezone": timezone,
        "start": start.isoformat(),
        "end": cutoff.isoformat(),
        "total": total,
        "publishers": publishers,
        "enabled_sources": len(active),
        "gaps": gaps,
        "undated": undated,
        "entries": [dict(row) for row in entries],
        "polling_enabled": settings.feed_poll_seconds > 0,
    }


def daily_summary(**kwargs) -> str:
    report = daily_snapshot(**kwargs)
    entries = report["entries"]
    lines = [
        f"**Daily security feed digest — {report['day']} ({report['timezone']})**",
        f"{report['total']} published entries from {report['publishers']} sources; "
        f"showing the newest {len(entries)}.\n"
        f"UTC window: {report['start']} → {report['end']} (end exclusive).",
        "Publisher descriptions from cached feeds, including staging-only entries. "
        "Full articles and threat severity have not been independently assessed.",
    ]
    cves = sorted(
        {cve.upper() for entry in entries for cve in feeds._CVE.findall(entry["cves"] or "")}
    )
    if cves:
        lines.append(
            "CVEs named in the selected entries: "
            + ", ".join(cves[:15])
            + (" (additional IDs omitted)" if len(cves) > 15 else "")
        )
    if not entries:
        lines.append(
            "No dated entries found for this day. This does not mean no security issues occurred."
        )
    for entry in entries:
        stage = "RAG ingested" if entry["ingested"] else "feed metadata"
        lines.append(
            f"**{text(entry['title'], 140)}**\n"
            f"{text(entry['source_name'], 80)} · {entry['publication']} · {stage}\n"
            f"{text(entry['summary']) or 'The publisher supplied no summary.'}\n"
            + link(entry["link"])
        )
    lines.append(
        f"Coverage: {report['enabled_sources']} enabled sources. "
        f"{report['undated']} undated entries discovered in this window were excluded."
    )
    if report["gaps"]:
        lines.append(
            "Current polling gaps (failed, stale, or never polled): "
            + ", ".join(report["gaps"][:15])
            + ". See `/feeds list`."
        )
    if not report["polling_enabled"]:
        lines.append("Background polling is disabled; this digest uses previously cached entries.")
    return "\n\n".join(lines)
