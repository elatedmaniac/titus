"""What time it is, and when a relative time is: the arithmetic behind the `time_now` tool.

The model has no clock. It is given none in its prompt either, because a date written there
would be stale by the time a long goal reads it. So "today", "in two weeks", "Friday at 7pm"
and "how long until" are answered here, from the host's clock and the time zone database,
and the model copies the dates it is handed into the tools that need them.

`resolve` is pure: it is given the instant. Calendar units (years, months, weeks, days) move
the date and keep the clock time, across a clock change too; hours and minutes are elapsed
time. A month keeps its day number, or takes the last day of a shorter month.
"""

from __future__ import annotations

import calendar
import re
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
# Far enough for any plan, near enough that a date stays inside what `datetime` holds.
LIMITS = {
    "years": 200,
    "months": 2400,
    "weeks": 10_000,
    "days": 73_000,
    "hours": 1_000_000,
    "minutes": 60_000_000,
}
_ZONE = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}")
_AT = re.compile(r"([01]\d|2[0-3]):([0-5]\d)")


def now() -> datetime:
    """The present instant. The one clock read; a test replaces it."""
    return datetime.now(UTC)


def _zone(name: str) -> ZoneInfo:
    if not isinstance(name, str) or not _ZONE.fullmatch(name):
        raise ValueError("zone must be an IANA time zone such as America/Los_Angeles or UTC")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise ValueError(
            f"unknown time zone {name!r}; use an IANA name such as Europe/Rome"
        ) from None


def _whole(name: str, value) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be a whole number")
    if abs(value) > LIMITS[name]:
        raise ValueError(f"{name} must be within ±{LIMITS[name]}")
    return value


def _months_on(day: date, months: int) -> date:
    index = day.year * 12 + (day.month - 1) + months
    year, month = divmod(index, 12)
    if not date.min.year <= year <= date.max.year:
        raise ValueError("the offset leaves the calendar")
    return date(year, month + 1, min(day.day, calendar.monthrange(year, month + 1)[1]))


def _span(delta: timedelta) -> str:
    """The two largest units of a duration, with its direction: `in 2 hours 17 minutes`."""
    seconds = int(abs(delta.total_seconds()))
    days, rest = divmod(seconds, 86_400)
    hours, rest = divmod(rest, 3_600)
    parts = [(days, "day"), (hours, "hour"), (rest // 60, "minute")]
    kept = [f"{n} {unit}{'' if n == 1 else 's'}" for n, unit in parts if n][:2]
    if not kept:
        return "now"
    return f"in {' '.join(kept)}" if delta.total_seconds() > 0 else f"{' '.join(kept)} ago"


def _moment(at: datetime, local_now: datetime) -> dict:
    offset = at.strftime("%z")
    return {
        "iso": at.isoformat(timespec="seconds"),
        "date": at.date().isoformat(),
        "weekday": at.strftime("%A"),
        "time": at.strftime("%H:%M"),
        "zone_name": at.tzname() or "",
        "utc_offset": f"{offset[:3]}:{offset[3:5]}",
        "days_from_today": (at.date() - local_now.date()).days,
        "from_now": _span(at - local_now),
        "passed": at < local_now,
    }


def _asked(offsets: dict[str, int], weekday: str, at: str) -> str:
    text = "now"
    for unit, n in offsets.items():
        if n:
            text += f" {'+' if n > 0 else '-'} {abs(n)} {unit[:-1] if abs(n) == 1 else unit}"
    if weekday:
        text += f", the first {weekday.capitalize()} on or after"
    if at:
        text += f", at {at}"
    return text


def resolve(
    instant: datetime,
    zone: str,
    *,
    years: int = 0,
    months: int = 0,
    weeks: int = 0,
    days: int = 0,
    hours: int = 0,
    minutes: int = 0,
    weekday: str = "",
    at: str = "",
    until: str = "",
) -> dict:
    """`now` in `zone`; `then` when an offset, weekday or clock time is asked for; `following`
    when `then` is today's weekday or a clock time already gone; `until` for a named moment.
    Raises ValueError for anything it cannot resolve."""
    tz = _zone(zone)
    local_now = instant.astimezone(tz)
    offsets = {
        name: _whole(name, value)
        for name, value in (
            ("years", years),
            ("months", months),
            ("weeks", weeks),
            ("days", days),
            ("hours", hours),
            ("minutes", minutes),
        )
    }
    weekday = (weekday or "").strip().lower()
    if weekday and weekday not in WEEKDAYS:
        raise ValueError("weekday must be one of " + ", ".join(WEEKDAYS))
    if at and not (isinstance(at, str) and _AT.fullmatch(at)):
        raise ValueError("at must be a 24-hour clock time such as 19:00")
    out: dict = {"zone": zone, "now": _moment(local_now, local_now)}
    try:
        if any(offsets.values()) or weekday or at:
            day = _months_on(local_now.date(), offsets["years"] * 12 + offsets["months"])
            day += timedelta(weeks=offsets["weeks"], days=offsets["days"])
            wall = local_now.time().replace(tzinfo=None)
            moved = datetime.combine(day, wall, tz)
            # Elapsed time is added to the instant, not to the clock face.
            moved = (
                moved.astimezone(UTC)
                + timedelta(hours=offsets["hours"], minutes=offsets["minutes"])
            ).astimezone(tz)
            if weekday:
                ahead = (WEEKDAYS.index(weekday) - moved.weekday()) % 7
                moved = datetime.combine(
                    moved.date() + timedelta(days=ahead), moved.time().replace(tzinfo=None), tz
                )
            if at:
                moved = datetime.combine(moved.date(), time.fromisoformat(at), tz)
            out["then"] = {**_moment(moved, local_now), "asked": _asked(offsets, weekday, at)}
            step = None
            if weekday and moved.date() == local_now.date():
                step = timedelta(days=7)
            elif at and not weekday and not any(offsets.values()) and moved < local_now:
                step = timedelta(days=1)
            if step:
                later = datetime.combine(moved.date() + step, moved.time().replace(tzinfo=None), tz)
                out["following"] = _moment(later, local_now)
        if until:
            if not isinstance(until, str) or len(until) > 40:
                raise ValueError("until must be an ISO date or date and time")
            try:
                named = datetime.fromisoformat(until)
            except ValueError:
                raise ValueError(
                    "until must be an ISO date (2026-12-25) or date and time (2026-12-25T19:00)"
                ) from None
            # A date or time written without a zone is read in the zone asked about.
            named = named.replace(tzinfo=tz) if named.tzinfo is None else named.astimezone(tz)
            out["until"] = {**_moment(named, local_now), "asked": until}
    except OverflowError:
        raise ValueError("the offset leaves the calendar") from None
    return out


def _line(moment: dict) -> str:
    return f"{moment['weekday']} {moment['date']} {moment['time']} {moment['zone_name']}"


def render(resolved: dict) -> str:
    """The lines the model reads: every date in ISO form, so it can be copied into a tool."""
    now_ = resolved["now"]
    lines = [f"Now: {_line(now_)} (UTC{now_['utc_offset']}), {resolved['zone']}"]

    def relative(moment: dict) -> str:
        days_ = moment["days_from_today"]
        if days_ == 0:
            return "today, " + moment["from_now"]
        return f"{abs(days_)} day{'' if abs(days_) == 1 else 's'} {'from today' if days_ > 0 else 'before today'}"

    if then := resolved.get("then"):
        lines.append(f"{then['asked']}: {_line(then)}, {relative(then)}")
    if following := resolved.get("following"):
        lines.append(f"The one after that: {_line(following)}, {relative(following)}")
    if until := resolved.get("until"):
        lines.append(f"Until {until['asked']}: {_line(until)}, {until['from_now']}")
    return "\n".join(lines)
