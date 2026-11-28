"""Read-only access to the congress store (congress/README.md), loaded by congress-sync.

One connection as the congress_reader role (read-only transactions, 5 s statement timeout
set on the role), reopened after a failure. Every function returns None when the store is
off or unreachable, so the caller falls back to congress.gov; a store that answers with no
rows returns an empty result, which is an answer.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import datetime as dt
import logging
from typing import Any

from .config import settings

log = logging.getLogger("discord-bot.congress_store")
_conn: Any = None
_lock = asyncio.Lock()


@dataclasses.dataclass(frozen=True)
class Seat:
    """A member's latest term, with the party in force at its end."""

    bioguide: str
    name: str
    first: str
    last: str
    chamber: str  # house|senate
    state: str
    district: int | None
    party: str
    start: dt.date
    end: dt.date
    current: bool
    fec_ids: tuple[str, ...]


def enabled() -> bool:
    return bool(
        settings.congress_store and settings.congress_db_host and settings.congress_db_password
    )


async def _connection():
    global _conn
    if _conn is not None and not _conn.closed:
        return _conn
    import psycopg

    _conn = await psycopg.AsyncConnection.connect(
        host=settings.congress_db_host,
        dbname="congress",
        user="congress_reader",
        password=settings.congress_db_password,
        # The server's certificate and name are checked against the project CA
        # (docs/encryption.md); there is no setting that turns this down.
        sslmode="verify-full",
        sslrootcert=settings.congress_db_ca,
        connect_timeout=3,
        autocommit=True,
    )
    return _conn


async def query(sql: str, args: tuple = ()) -> list[tuple] | None:
    """Rows, or None when the store is off or the query failed (logged, never raised)."""
    global _conn
    if not enabled():
        return None
    async with _lock:
        try:
            conn = await _connection()
            cur = await conn.execute(sql, args)
            return await cur.fetchall()
        except Exception as exc:  # noqa: BLE001 - any store failure falls back to the API
            log.warning("congress store query failed kind=%s", type(exc).__name__)
            if _conn is not None:
                with contextlib.suppress(Exception):
                    await _conn.close()
            _conn = None
            return None


_SEAT = """
SELECT m.bioguide, m.official_full, m.first, m.last, t.chamber, t.state, t.district,
       coalesce((SELECT p.party FROM congress.party_affiliation p WHERE p.bioguide = m.bioguide
                 ORDER BY p.end_date DESC LIMIT 1), t.party, ''),
       t.start_date, t.end_date, m.current, m.fec_ids
FROM congress.member m
JOIN LATERAL (SELECT * FROM congress.term t WHERE t.bioguide = m.bioguide
              ORDER BY t.end_date DESC LIMIT 1) t ON true
"""


def _seat(row: tuple) -> Seat:
    # mypy cannot count a starred slice, so it takes fec_ids as possibly given twice.
    return Seat(*row[:11], fec_ids=tuple(row[11] or ()))  # type: ignore[misc]


async def seats(bioguides: list[str]) -> dict[str, Seat] | None:
    rows = await query(_SEAT + "WHERE m.bioguide = ANY(%s)", (bioguides,))
    return None if rows is None else {r[0]: _seat(r) for r in rows}


async def sitting(state: str, chamber: str | None, on: dt.date | None = None) -> list[Seat] | None:
    """Members sitting for `state` on `on` (today), House seats in district order."""
    day = on or dt.datetime.now(dt.UTC).date()
    rows = await query(
        _SEAT.replace(
            "ORDER BY t.end_date DESC LIMIT 1",
            "AND t.start_date <= %s AND t.end_date > %s ORDER BY t.end_date DESC LIMIT 1",
        )  # fmt: skip
        + "WHERE t.state = %s AND (%s::text IS NULL OR t.chamber = %s) ORDER BY t.chamber DESC, t.district",
        (day, day, state.upper(), chamber, chamber),
    )
    return None if rows is None else [_seat(r) for r in rows]


async def committees(
    bioguide: str, congress: int | None = None
) -> list[tuple[str, str, str]] | None:
    """(committee id, name, title) for a member in a Congress (the latest one recorded),
    full committees before subcommittees."""
    rows = await query(
        """
        SELECT a.committee_id, coalesce(p.name || ': ', '') || c.name, coalesce(a.title, '')
        FROM congress.committee_assignment a
        JOIN congress.committee c ON c.committee_id = a.committee_id
        LEFT JOIN congress.committee p ON p.committee_id = c.parent_id
        WHERE a.bioguide = %s AND a.congress = coalesce(%s,
              (SELECT max(congress) FROM congress.committee_assignment WHERE bioguide = %s))
        ORDER BY c.parent_id NULLS FIRST, c.name
        """,
        (bioguide, congress, bioguide),
    )
    return None if rows is None else [tuple(r) for r in rows]


async def freshness() -> dt.datetime | None:
    """When the store's member data last loaded successfully."""
    rows = await query(
        "SELECT max(finished_at) FROM congress.loads WHERE job = 'legislators' AND status IN ('ok', 'unchanged')"
    )
    return rows[0][0] if rows else None
