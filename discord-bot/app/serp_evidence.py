"""Evidence contracts for the SerpApi (Google Maps, Google Flights, YouTube) and FRED tools.

Each contract turns one record of a tool's structured response (a place, a route leg, an
itinerary, a video, a series) into the ground facts the claims checker holds an answer to,
with a hashed receipt of the request and the response (`evidence.observed`). The tool's
prose never records anything; a record the adapter cannot validate records nothing and the
tool goes on (`safely`).

Subjects: `place:<place_id>` for a Google Maps place, airports by IATA code, a video by its
YouTube link, `fred:<SERIES_ID>` for a series. Route legs are keyed by their stops as the
user wrote them, which is also how an answer names them.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from .evidence import Contract, EvidenceError, Projection, observed

log = logging.getLogger("discord-bot.serp_evidence")


def safely(adapter: Any, request: BaseModel) -> BaseModel | None:
    """Run an observation adapter; a record the contract rejects is logged, not raised.

    The receipt of the failed observation is still emitted (status invalid), so the
    ledger shows that the record was seen and not admitted.
    """
    try:
        return adapter(request)
    except (EvidenceError, ValidationError) as exc:
        log.info("observation rejected contract=%s: %s", adapter.__name__, exc)
        return None


def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int | float):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v.replace(",", ""))
        except ValueError:
            return None
    return None


def _int(v: Any) -> int | None:
    n = _num(v)
    return int(n) if n is not None and n >= 0 else None


def _text(v: Any) -> str | None:
    s = " ".join(str(v).split()) if v is not None else ""
    return s or None


# ── Google Maps places (places_search, place_reviews) ────────────────────────


class PlaceRequest(BaseModel):
    """`payload` is one `local_results` entry or a reviews page's `place_info`."""

    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    payload: dict
    anchor: str | None = None  # where the search was anchored, as the user wrote it
    km: float | None = None  # straight-line distance from the anchor


class PlaceResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    name: str | None
    rating: float | None
    review_count: int | None
    price_level: str | None
    category: str | None
    anchor: str | None
    km: float | None


@observed(
    Contract(
        "google_maps.place",
        "1",
        "google_maps",
        PlaceRequest,
        PlaceResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("name", ("subject", "name")),
            Projection("rating", ("subject", "rating")),
            Projection("review_count", ("subject", "review_count")),
            Projection("price_level", ("subject", "price_level")),
            Projection("place_type", ("subject", "category")),
            Projection("distance_from", ("subject", "anchor", "km")),
        ),
    )
)
def place_observation(request: PlaceRequest) -> PlaceResult:
    p = request.payload
    pid = _text(p.get("place_id"))
    if pid is not None and request.subject != f"place:{pid}":
        raise EvidenceError("place_id does not match the subject")
    rating = _num(p.get("rating"))
    return PlaceResult(
        subject=request.subject,
        complete=True,
        name=_text(p.get("title")),
        rating=rating if rating is not None and 0 <= rating <= 5 else None,
        review_count=_int(p.get("reviews")),
        price_level=_text(p.get("price")),
        category=_text(p.get("type")),
        anchor=request.anchor,
        km=round(request.km, 3) if request.km is not None else None,
    )


# ── Google Maps directions (route_plan) ──────────────────────────────────────


class LegRequest(BaseModel):
    """`payload` is the chosen entry of a directions response's `directions` list."""

    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str  # "<from> → <to>"
    origin: str
    destination: str
    mode: str
    payload: dict


class LegResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    origin: str
    destination: str
    mode: str
    km: float | None
    minutes: float | None


@observed(
    Contract(
        "google_maps.leg",
        "1",
        "google_maps",
        LegRequest,
        LegResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("leg_distance", ("origin", "destination", "mode", "km")),
            Projection("leg_time", ("origin", "destination", "mode", "minutes")),
        ),
    )
)
def leg_observation(request: LegRequest) -> LegResult:
    if request.subject != f"{request.origin} → {request.destination}":
        raise EvidenceError("leg subject does not name its stops")
    metres, seconds = _num(request.payload.get("distance")), _num(request.payload.get("duration"))
    return LegResult(
        subject=request.subject,
        complete=True,
        origin=request.origin,
        destination=request.destination,
        mode=request.mode,
        km=round(metres / 1000, 3) if metres is not None else None,
        minutes=round(seconds / 60, 1) if seconds is not None else None,
    )


# ── Google Flights itineraries (flights_search) ──────────────────────────────


class ItineraryRequest(BaseModel):
    """`payload` is one entry of `best_flights` or `other_flights`."""

    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str  # "<origin>-<destination>-<depart>#<n>"
    origin: str
    destination: str
    depart: str
    currency: str
    payload: dict


class ItineraryResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    origin: str
    destination: str
    depart: str
    airline: str | None
    price: float | None
    currency: str
    minutes: float | None
    stops: int | None


@observed(
    Contract(
        "google_flights.itinerary",
        "1",
        "google_flights",
        ItineraryRequest,
        ItineraryResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("fare", ("origin", "destination", "depart", "airline", "price", "currency")),
            Projection("flight_time", ("origin", "destination", "depart", "airline", "minutes")),
            Projection("flight_stops", ("origin", "destination", "depart", "airline", "stops")),
        ),
    )
)
def itinerary_observation(request: ItineraryRequest) -> ItineraryResult:
    if not request.subject.startswith(f"{request.origin}-{request.destination}-{request.depart}#"):
        raise EvidenceError("itinerary subject does not name its route")
    it = request.payload
    segs = [s for s in (it.get("flights") or []) if isinstance(s, dict)]
    if not segs:
        raise EvidenceError("itinerary without flight segments")
    first, last = segs[0], segs[-1]
    if (first.get("departure_airport") or {}).get("id") not in (None, request.origin) or (
        last.get("arrival_airport") or {}
    ).get("id") not in (None, request.destination):
        raise EvidenceError("itinerary segments do not match the route")
    airlines = []
    for s in segs:
        a = _text(s.get("airline"))
        if a and a not in airlines:
            airlines.append(a)
    layovers = it.get("layovers")
    stops = len(layovers) if isinstance(layovers, list) else max(len(segs) - 1, 0)
    minutes = _num(it.get("total_duration"))
    return ItineraryResult(
        subject=request.subject,
        complete=True,
        origin=request.origin,
        destination=request.destination,
        depart=request.depart,
        airline="/".join(airlines) or None,
        price=_num(it.get("price")),
        currency=request.currency,
        minutes=float(minutes) if minutes is not None else None,
        stops=stops,
    )


# ── YouTube videos (youtube_search) ──────────────────────────────────────────

_CLOCK = re.compile(r"^(?:(\d+):)?(\d{1,2}):(\d{2})$")


def clock_minutes(length: Any) -> float | None:
    """YouTube's "18:59" / "1:02:30" as minutes."""
    m = _CLOCK.match(str(length or "").strip())
    if not m:
        return None
    h, mi, s = (int(g) if g else 0 for g in m.groups())
    return round(h * 60 + mi + s / 60, 2)


class VideoRequest(BaseModel):
    """`payload` is one `video_results` entry."""

    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str  # the video's link
    payload: dict


class VideoResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    title: str | None
    channel: str | None
    views: int | None
    minutes: float | None


@observed(
    Contract(
        "youtube.video",
        "1",
        "youtube",
        VideoRequest,
        VideoResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("name", ("subject", "title")),
            Projection("video_channel", ("subject", "channel")),
            Projection("video_views", ("subject", "views")),
            Projection("video_length", ("subject", "minutes")),
        ),
    )
)
def video_observation(request: VideoRequest) -> VideoResult:
    v = request.payload
    if _text(v.get("link")) != request.subject:
        raise EvidenceError("video link does not match the subject")
    channel = v.get("channel")
    return VideoResult(
        subject=request.subject,
        complete=True,
        title=_text(v.get("title")),
        channel=_text(channel.get("name")) if isinstance(channel, dict) else _text(channel),
        views=_int(v.get("views")),
        minutes=clock_minutes(v.get("length")),
    )


# ── FRED series (fred_series, economy_snapshot) ──────────────────────────────


class SeriesRequest(BaseModel):
    """`payload` is a FRED `seriess` entry (the series' metadata)."""

    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str  # fred:<SERIES_ID>
    payload: dict


class SeriesResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    title: str | None
    units: str | None


@observed(
    Contract(
        "fred.series",
        "1",
        "fred",
        SeriesRequest,
        SeriesResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("name", ("subject", "title")),
            Projection("series_units", ("subject", "units")),
        ),
    )
)
def series_observation(request: SeriesRequest) -> SeriesResult:
    p = request.payload
    sid = _text(p.get("id"))
    if sid is not None and request.subject != f"fred:{sid.upper()}":
        raise EvidenceError("series id does not match the subject")
    return SeriesResult(
        subject=request.subject,
        complete=True,
        title=_text(p.get("title")),
        units=_text(p.get("units")),
    )
