"""Congress numbers and their dates. Since the 74th Congress (1935, the Twentieth
Amendment), a Congress runs from January 3 of an odd year to January 3 two years later."""

from __future__ import annotations

import datetime as dt

FIRST = 100  # the store covers the 100th Congress (1987) onward


def start(congress: int) -> dt.date:
    return dt.date(1789 + 2 * (congress - 1), 1, 3)


def end(congress: int) -> dt.date:
    return start(congress + 1)


def of(day: dt.date) -> int:
    """The Congress in session on `day` (January 1-2 belong to the previous one)."""
    n = (day.year - 1789) // 2 + 1
    return n if day >= start(n) else n - 1


def current(today: dt.date | None = None) -> int:
    return of(today or dt.datetime.now(dt.UTC).date())


def spanned(first: dt.date, last: dt.date) -> range:
    """The Congresses a span of service touches (a term ending on Jan 3 does not reach the
    next Congress)."""
    return range(of(first), of(last - dt.timedelta(days=1)) + 1)


def rows(through: int | None = None) -> list[dict]:
    return [
        {"congress": n, "start_date": start(n), "end_date": end(n)}
        for n in range(FIRST, (through or current()) + 1)
    ]
