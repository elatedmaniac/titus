"""What a value is, independent of which predicate holds it or which source gave it.

Every argument of every predicate has a KIND. A kind reads a raw value -- from a tool's
structured data or from the translation step's output -- into ONE canonical form, or says
why the value is not of that kind. Facts and claims go through the same reader, so
comparison is equality in canonical space plus the few tolerances a kind defines (a year
is a prefix of a date, a number is read to the precision it was written with).

Two patterns, by where a value's vocabulary lives:

- a value drawn from a STANDARD shared by sources (a country, a date, a number, a fixed
  set of labels) is a kind here, with one canonical form: GLEIF's "MT" and the Offshore
  Leaks' "Malta" both read as MT, as does an answer's "Republic of Malta";
- a value drawn from ONE SOURCE'S OWN CATALOGUE (an ATT&CK tactic, a technique, a company)
  is an `entity`: the tool records the catalogue entry's id with `name`/`alias` facts, and
  a claim's name resolves to the id through them. The catalogue travels with the data, so
  a renamed tactic needs no code change.

A new fact family adds predicates and argument names; it adds a kind only when it brings
a value type that is not yet here.
"""

from __future__ import annotations

import contextvars
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pycountry

from . import numeric

# The sentence a number is being read for (reasoning.check sets it per claim), so its
# written precision and modifiers decide the comparison (app/numeric.py).
SENTENCE: contextvars.ContextVar[str | None] = contextvars.ContextVar("kind_sentence", default=None)

Names = dict[str, set[str]]  # normalized name -> ids carrying it


@dataclass(frozen=True)
class Kind:
    name: str
    family: str  # entity | text | date | number | label | place: what slots can be confused
    note: str  # how the translation prompt describes a value of this kind
    schema: dict  # JSON schema of a stated value; null is added for "not stated"
    read: Callable[[Any], tuple[Any, str | None]]  # (canonical, None) or (None, why not)
    same: Callable[[Any, Any, Names], bool]  # claimed vs fact value, both already read


# ── text and names ───────────────────────────────────────────────────────────


def _norm(s: Any) -> str:
    """A name's comparison form: ASCII, lower case, no punctuation, hyphens and underscores
    as spaces ("resource-development" is "Resource Development"), no corporate suffixes."""
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode().lower()
    s = re.sub(r"[^a-z0-9.$]+", " ", s)
    s = re.sub(
        r"\b(inc|corp|corporation|co|ltd|limited|llc|plc|lp|sa|ag|gmbh|holdings?|the|company)\b",
        " ",
        s,
    )
    # A removed suffix can leave its dot behind ("Inc." -> "."): drop bare punctuation.
    return " ".join(t for t in s.split() if re.search(r"[a-z0-9]", t))


def _text(raw: Any) -> tuple[Any, str | None]:
    s = " ".join(str(raw).split())
    return (s, None) if re.search(r"\w", s) else (None, f"{raw!r} is not text")


def _same_text(claimed: Any, value: Any, _names: Names) -> bool:
    c, v = str(claimed), str(value)
    return c.lower() == v.lower() or (bool(_norm(c)) and _norm(c) == _norm(v))


_ID_TOKEN = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|[TGSM]\d{4}(?:\.\d{3})?|TA\d{4}|[A-Z0-9]{18}\d{2}|[A-Z0-9]{12}|\d{6,})\b"
)


def _variants(claimed: str) -> list[str]:
    """The ways a model may have written one entity: as given, without a parenthetical,
    and each id inside it ("Microsoft (LEI INR2…)")."""
    c = str(claimed).strip()
    out = [c, re.sub(r"\s*\([^)]*\)", "", c).strip()]
    out += _ID_TOKEN.findall(c.upper())
    return [v for i, v in enumerate(out) if v and v not in out[:i]]


def _same_entity(claimed: Any, value: Any, names: Names) -> bool:
    """The value itself or its bare id ("INR2…" for "lei:INR2…"), a name or alias the
    value is the id of, or the same normalized name."""
    v = str(value)
    for c in _variants(claimed):
        if c.lower() == v.lower() or v.lower().endswith(":" + c.lower()):
            return True
        if v in names.get(_norm(c), set()):
            return True
        if _norm(c) and _norm(c) == _norm(v):
            return True
        # The claim names the id and the value is one of its names: "JPM" for a lobbying
        # line whose client, "JPMorgan Chase & Co", is an alias of JPM (2026-11-14).
        if c in names.get(_norm(v), set()):
            return True
    # Two ids that share a recorded name are one thing: a route stop written "Sr. Manuel
    # - Seafood Bar, Cascais" (aliased to its head) and the place `place:ChIJ…` that
    # Google names "Sr. Manuel - Seafood Bar".
    # Only for a value that is free text (a stop as the user wrote it), never for a
    # source's id: two companies that share a name are two companies.
    if re.match(r"^[a-z]+:\S", v) or _ID_TOKEN.fullmatch(v.upper()):
        return False
    mine = set(_variants(claimed))
    if any(v in ids and (mine & ids) for ids in names.values()):
        return True
    # A stop written in full ("Westlake Metro Station, 4th Ave & Westlake Ave, Seattle")
    # is what an answer shortens to ("Westlake Metro"): every distinctive word of the
    # short form appears in the long one's head, before its first comma. Never the
    # other way round, never through the address ("Seattle"), and never for a form
    # with nothing distinctive left.
    head = _distinctive(v.split(",", 1)[0])
    for c in mine:
        words = _distinctive(c)
        if words and words <= head:
            return True
    return False


_STOP_FILLER = frozenset(
    {"station", "metro", "stop", "link", "the", "of", "and", "at", "in", "to", "building"}
)


def _distinctive(s: str) -> set[str]:
    return {w for w in _norm(s).split() if w not in _STOP_FILLER and len(w) > 1}


# ── dates ────────────────────────────────────────────────────────────────────

_DATE = r"^\d{4}(-\d{2}(-\d{2})?)?$"


def _date(raw: Any) -> tuple[Any, str | None]:
    """Exactly one date, and no digit outside it: "2007-03-14 in Malta" reads as the date;
    "March 15, 2007" does not read as 2007, which would prove a wrong day. A timestamp's
    time part is dropped."""
    s = str(raw).strip()
    found = re.findall(r"(?<![\d-])\d{4}(?:-\d{2}(?:-\d{2})?)?(?![\d-])", s)
    rest = re.sub(r"T[\d:.]*Z?$", "", s.replace(found[0], "", 1)) if len(found) == 1 else s
    if len(found) != 1 or re.search(r"\d", rest):
        return None, f"{raw!r} is not a date"
    return found[0], None


def _same_date(claimed: Any, value: Any, _names: Names) -> bool:
    c, v = str(claimed), str(value)
    return c == v or (re.fullmatch(r"\d{4}(-\d{2})?", c) is not None and v.startswith(c))


# ── numbers ──────────────────────────────────────────────────────────────────

_INF = float("inf")
_RANGE = {
    "score": (0.0, 10.0),
    "probability": (0.0, 1.0),
    "money": (0.0, _INF),
    "signed_money": (-_INF, _INF),  # an obligation: negative when it is taken back
    "stars": (0.0, 5.0),  # a Google rating
    "count": (0.0, _INF),  # reviews, views, stops: a whole number of things
    "distance": (0.0, _INF),  # kilometres, however the answer wrote it
    "minutes": (0.0, _INF),  # a duration, however the answer wrote it
    "clock": (0.0, _INF),  # a video's running time: "18:59" is minutes and seconds
    "quantity": (-_INF, _INF),  # a statistical reading in the series' own units
    "change": (-1.0, _INF),  # a relative change: a 5.6% rise is 0.056, a 5.6% fall -0.056
}

# Currency marks an answer writes around an amount; the amount itself is the money.
_CURRENCY = re.compile(
    r"[$€£¥₹]|\b(?:usd|eur|gbp|jpy|cad|aud|chf|inr|brl|mxn|us\$|dollars?|euros?|pounds?)\b|"
    r"\b(?:per|a|each)\s+(?:person|adult|night|traveller|traveler|ticket)\b|\bround[- ]trip\b|"
    r"\bone[- ]way\b",
    re.I,
)


def _money(s: str) -> float | None:
    t = _CURRENCY.sub(" ", s).replace(",", "").strip().lower()
    mult = 1.0
    for suffix, k in (("billion", 1e9), ("million", 1e6), ("bn", 1e9), ("m", 1e6), ("b", 1e9)):
        if t.endswith(suffix):
            t, mult = t[: -len(suffix)].strip(), k
            break
    try:
        return float(t.rstrip("%")) * mult
    except ValueError:
        return None


_UNIT_KM = {
    "km": 1.0,
    "kms": 1.0,
    "kilometre": 1.0,
    "kilometres": 1.0,
    "kilometer": 1.0,
    "kilometers": 1.0,
    "m": 0.001,
    "metre": 0.001,
    "metres": 0.001,
    "meter": 0.001,
    "meters": 0.001,
    "mi": 1.609344,
    "mile": 1.609344,
    "miles": 1.609344,
    "ft": 0.0003048,
    "feet": 0.0003048,
}
_DISTANCE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([a-z]+)\s*$", re.I)


def _distance_km(s: str) -> float | None:
    """A distance as written ("26.1 km", "26,124 m", "16 miles"), in kilometres. A bare
    number is kilometres: the unit the tools write."""
    t = re.sub(r"(?<=\d)-(?=[a-zA-Z])", " ", s.replace(",", "").strip())  # "270-metre"
    t = re.sub(r"~|\b(?:about|around|approximately|roughly|circa|some)\b", " ", t).strip()
    if (m := _DISTANCE.match(t)) and m.group(2).lower() in _UNIT_KM:
        return float(m.group(1)) * _UNIT_KM[m.group(2).lower()]
    nums = re.findall(r"\d+(?:\.\d+)?", t)
    return float(nums[0]) if len(nums) == 1 and not re.search(r"[a-z]", t, re.I) else None


_DURATION = re.compile(
    r"(?:(\d+(?:\.\d+)?)\s*(?:h(?:ours?|rs?)?(?![a-z])|:(?=\d)))?\s*"
    r"(?:(\d+(?:\.\d+)?)\s*(?:m(?:in(?:ute)?s?)?(?![a-z]))?)?\s*(?:(\d+)\s*s(?:ec(?:ond)?s?)?\b)?",
    re.I,
)


def _duration_minutes(s: str) -> float | None:
    """A duration as written ("26 min", "1h02", "7h 00m", "2 hours", "1:35"), in minutes. A
    bare number is minutes: the unit the tools write."""
    t = s.replace(",", "").strip().lower()
    t = re.sub(r"~|\b(?:about|around|approximately|roughly|circa|some)\b", " ", t).strip()
    t = re.sub(r"(?<=\d)-(?=[a-z])", " ", t)  # "5-minute" is "5 minute"
    if re.fullmatch(r"\d+(?:\.\d+)?", t):
        return float(t)
    m = _DURATION.fullmatch(t)
    if not m or not any(m.groups()):
        return None
    h, mi, sec = (float(g) if g else 0.0 for g in m.groups())
    # "90" after "h" is minutes; a lone "2.5 hours" has no minutes part.
    return h * 60 + mi + sec / 60


_CLOCK = re.compile(r"^(?:(\d+):)?(\d{1,2}):(\d{2})$")


def _clock_minutes(s: str) -> float | None:
    """A video's running time: YouTube's "18:59" is minutes and seconds, "1:02:30" hours
    too; "19 min" or "about an hour" as a duration."""
    t = s.strip().lower()
    if m := _CLOCK.match(t):
        h, mi, sec = (int(g) if g else 0 for g in m.groups())
        return h * 60 + mi + sec / 60
    t = re.sub(r"\b(?:about|around|roughly|nearly|~)\s*", "", t)
    t = re.sub(r"\ban hour\b", "1 hour", t)
    return _duration_minutes(t)


# Signs an answer writes for a currency; the fact holds the ISO code the tool asked for.
_CURRENCY_SIGNS = {"$": "USD", "us$": "USD", "€": "EUR", "£": "GBP", "¥": "JPY", "₹": "INR"}


def _currency(raw: Any) -> tuple[Any, str | None]:
    t = str(raw).strip()
    if t.lower() in _CURRENCY_SIGNS:
        return _CURRENCY_SIGNS[t.lower()], None
    code = t.upper()
    if re.fullmatch(r"[A-Z]{3}", code) and pycountry.currencies.get(alpha_3=code):
        return code, None
    try:
        return pycountry.currencies.lookup(t).alpha_3, None
    except LookupError:
        return None, f"{raw!r} is not a currency"


def _same_currency(claimed: Any, value: Any, _names: Names) -> bool:
    return _currency(claimed)[0] == _currency(value)[0] is not None


def _one_number(kind: str, v: Any) -> float | None:
    """A number of `kind` as written: the value itself, or the one number in a string
    ("9.4 CRITICAL", "9.8/10", "76%" as a probability, "4.6★", "26.1 km", "1h02"). Two
    numbers ("CVSS 3.1 score 9.8") are ambiguous, and no number is not a value."""
    if isinstance(v, int | float) and not isinstance(v, bool):
        return float(v)
    s = str(v)
    if kind == "money":
        return _money(s)
    if kind == "distance":
        return _distance_km(s)
    if kind == "minutes":
        return _duration_minutes(s)
    if kind == "clock":
        return _clock_minutes(s)
    if kind == "score":
        s = re.sub(r"\s*(/|out of)\s*10(\.0)?\b", "", s)
    if kind == "stars":
        s = re.sub(r"\s*(/|out of)\s*5(\.0)?\b|[★☆*]|\bstars?\b", "", s, flags=re.I)
    if kind == "count":
        s = re.sub(r"\b(?:reviews?|views?|stops?|ratings|mentions?)\b", "", s, flags=re.I)
        if m := re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmb])\s*", s.replace(",", ""), re.I):
            return float(m.group(1)) * {"k": 1e3, "m": 1e6, "b": 1e9}[m.group(2).lower()]
        s = s.replace(",", "")
    if kind == "quantity":
        s = s.replace(",", "")
    nums = re.findall(r"-?\d+(?:\.\d+)?", s)
    if len(nums) != 1:
        return None
    if kind in ("probability", "change") and re.search(rf"{re.escape(nums[0])}\s*%", s):
        return float(nums[0]) / 100
    return float(nums[0])


# A number written as a range: two numbers around a dash or "to". A unit or percent sign on
# the second endpoint alone ("5-6%", "1.1-1.3M") belongs to both.
_RANGE_FORM = re.compile(
    r"^\s*(?P<lo>[$€£¥₹]?\s*-?\d[\d,]*(?:\.\d+)?\s*[a-z%]*)\s*(?:-|–|—|\bto\b)\s*"
    r"(?P<hi>[$€£¥₹]?\s*\d[\d,]*(?:\.\d+)?\s*[a-z%]*)\s*$",
    re.I,
)
_UNIT_TAIL = re.compile(r"(k|m|mn|b|bn|million|billion|thousand|%)$", re.I)


def _half(n: float) -> float:
    """The half-width of a stated number's rounding: 0.05 for "1.9", nothing for a whole."""
    places = re.fullmatch(r"-?\d+\.(\d+)", repr(float(n)))
    return 0.5 * 10 ** -len(places.group(1)) if places else 0.0


def _number_kind(kind: str, note: str) -> Kind:
    lo, hi = _RANGE[kind]

    def read(raw: Any) -> tuple[Any, str | None]:
        if isinstance(raw, str) and (m := _RANGE_FORM.match(raw)):
            a, b = m["lo"].strip(), m["hi"].strip()
            if (u := _UNIT_TAIL.search(b)) and not _UNIT_TAIL.search(a):
                a += u.group(1)
            x, y = _one_number(kind, a), _one_number(kind, b)
            if x is None or y is None or not lo <= x <= y <= hi:
                return None, f"{raw!r} is not a {kind} range"
            return numeric.Range(x, y), None
        n = _one_number(kind, raw)
        if n is None or not lo <= n <= hi:
            return None, f"{raw!r} is not a {kind}"
        return n, None

    def same(claimed: Any, value: Any, _names: Names) -> bool:
        # A stated number means the interval its rounding implies: "1.9%" (0.019) covers
        # 0.0194. Whole numbers get only the relative half percent. A range means the
        # interval between its endpoints, each with its own rounding.
        n: numeric.Range | float | None
        if isinstance(claimed, numeric.Range):
            n = claimed
        else:
            n = claimed if isinstance(claimed, float) else _one_number(kind, claimed)
        if n is None or not isinstance(value, int | float | numeric.Derived):
            return False
        sentence = SENTENCE.get()
        # A derived value (a sum over awards, a count of trades, a change between closes)
        # is checked as its derivation: the solver sees the parts, not a rounded total.
        if sentence and (fit := numeric.fits(kind, n, value, sentence)) is not None:
            return fit
        value = float(value)
        if isinstance(n, numeric.Range):
            slack = 1e-9 * max(abs(n.hi), abs(value), 1.0)
            return n.lo - _half(n.lo) - slack <= value <= n.hi + _half(n.hi) + slack
        half = _half(n)
        # The interval is closed: 0.025 written "about 2%" is a rounding of it (half to
        # even), and float error must not push the edge outside.
        slack = 1e-9 * max(abs(n), abs(value), 1.0)
        return abs(n - value) <= max(0.005 * max(abs(n), abs(value), 1e-9), half) + slack

    # An unbounded side has no JSON bound: infinity does not encode. A distance or a
    # duration is written WITH its unit ("270 m", "1h02"): a bare number would be read in
    # the tools' unit (km, minutes) and a sentence's "270 m" would become 270 km.
    num: dict[str, Any] = (
        {"type": "number"}
        | ({"minimum": lo} if lo != -_INF else {})
        | ({"maximum": hi} if hi != _INF else {})
    )
    if kind in ("distance", "minutes", "clock"):
        num = {"anyOf": [{"type": "string"}, num]}
    else:
        # ...or a range the sentence wrote, as "lo-hi" ("9-12", "1.1M-1.3M", "5-6%").
        num = {
            "anyOf": [
                num,
                {"type": "string", "pattern": "^[^-]*[0-9][^-]*(?:-|–| to )[^-]*[0-9].*$"},
            ]
        }
    return Kind(kind, "number", note, num, read, same)


# ── labels: a fixed set of values ────────────────────────────────────────────


def _label_kind(
    name: str, options: tuple[str, ...], note: str, aliases: dict[str, str] | None = None
) -> Kind:
    """A fixed set of labels. `aliases` are other spellings of one: a source's own code for a
    label ("attack-pattern") and the word prose uses for it ("technique") read the same."""
    key = lambda s: re.sub(r"[\s_-]+", "_", str(s).strip().lower())  # noqa: E731
    table = {key(o): o for o in options} | {key(a): o for a, o in (aliases or {}).items()}
    assert set(table.values()) <= set(options), name

    def read(raw: Any) -> tuple[Any, str | None]:
        got = table.get(key(raw))
        if got is not None:
            return got, None
        return None, f"{raw!r} is not one of {', '.join(options)}"

    def same(claimed: Any, value: Any, _names: Names) -> bool:
        c, v = read(claimed)[0], read(value)[0]
        return c is not None and c == v

    return Kind(name, "label", "|".join(options), {"enum": list(options)}, read, same)


# ── places: ISO 3166 countries and subdivisions ──────────────────────────────

# Spellings the standard does not list, lower case, after `_place_words`.
_PLACE_ALIASES = {
    "uk": "GB",
    "u.k.": "GB",
    "britain": "GB",
    "great britain": "GB",
    "england": "GB",
    "scotland": "GB",
    "wales": "GB",
    "usa": "US",
    "uae": "AE",
    "emirates": "AE",
    "u.s.": "US",
    "u.s.a.": "US",
    "america": "US",
    "bvi": "VG",
    "virgin islands british": "VG",
    "us virgin islands": "VI",
    "u.s. virgin islands": "VI",
    "cayman": "KY",
    "caymans": "KY",
    "nevis": "KN",
    "st kitts": "KN",
    "british anguilla": "AI",
    "hong kong sar": "HK",
    "macau": "MO",
    "russia": "RU",
    "south korea": "KR",
    "north korea": "KP",
    "taiwan": "TW",
    "czech republic": "CZ",
    "vietnam": "VN",
    "iran": "IR",
    "syria": "SY",
    "laos": "LA",
    "brunei": "BN",
    "bolivia": "BO",
    "venezuela": "VE",
    "tanzania": "TZ",
    "moldova": "MD",
    "ivory coast": "CI",
    "turkey": "TR",
    "cape verde": "CV",
    "swaziland": "SZ",
    "burma": "MM",
    "holland": "NL",
    "the netherlands": "NL",
    "netherlands antilles": "AN",
    "labuan": "MY-15",
    "dubai": "AE-DU",
    "abu dhabi": "AE-AZ",
    "ras al khaimah": "AE-RK",
    "sharjah": "AE-SH",
}
_PLACE_CODE = re.compile(r"^[A-Z]{2}(-[A-Z0-9]{1,3})?$")


# The styles a place is written with ("Bailiwick of Jersey", "Grand Duchy of Luxembourg",
# "State of Delaware"); the standard's own official names are also looked up.
_PLACE_STYLE = re.compile(
    r"^(?:the\s+)?(?:(?:[a-z']+\s+)?(?:republic|kingdom|state|commonwealth|bailiwick|"
    r"principality|duchy|federation|sultanate|emirate|dominion|territory|union|confederation|"
    r"states?|islands?)\s+of\s+)(?:the\s+)?"
)


def _place_words(s: str) -> str:
    s = re.sub(r"\bst\.?\s", "saint ", s.lower().strip())
    s = re.sub(r"^the\s+", "", s)
    s = _PLACE_STYLE.sub("", s)
    s = re.sub(r"\s+(special administrative region|sar)$", "", s)
    return " ".join(s.split())


def _place_code(s: str) -> str | None:
    """A country's alpha-2 or a subdivision's ISO 3166-2 code, or None."""
    low = _place_words(s)
    if low in _PLACE_ALIASES:
        return _PLACE_ALIASES[low]
    u = s.upper()
    if _PLACE_CODE.match(u):
        if "-" in u:
            return u if pycountry.subdivisions.get(code=u) else None
        if pycountry.countries.get(alpha_2=u) or pycountry.historic_countries.get(alpha_2=u):
            return u
        return None
    if re.fullmatch(r"[A-Z]{3}", u):
        c = pycountry.countries.get(alpha_3=u)
        return c.alpha_2 if c else None
    for table in (pycountry.countries, pycountry.historic_countries):
        try:
            return table.lookup(low).alpha_2
        except LookupError:
            pass
    try:
        return pycountry.subdivisions.lookup(low).code
    except LookupError:
        return None


def _place(raw: Any) -> tuple[Any, str | None]:
    """ "MT", "Malta", "Republic of Malta" and "the Maltese islands"? The first three read as
    MT; the last is not a place. "Delaware", "State of Delaware" and "USA (Delaware)" read
    as US-DE."""
    s = " ".join(str(raw).split())
    inner = re.search(r"\(([^)]+)\)", s)
    for cand in ([inner.group(1)] if inner else []) + [re.sub(r"\s*\([^)]*\)", "", s), s]:
        code = _place_code(cand) if cand.strip() else None
        if code:
            return code, None
    return None, f"{raw!r} is not a country or region"


def _same_place(claimed: Any, value: Any, _names: Names) -> bool:
    """The same code, or a country against one of its subdivisions: an answer's "United
    States" holds for a Delaware registration, and "Nevada" against "US-NV" is exact."""
    c = claimed if _PLACE_CODE.match(str(claimed)) else _place(claimed)[0]
    v = str(value)
    if c is None:
        return False
    return c == v or (("-" not in c or "-" not in v) and c.split("-")[0] == v.split("-")[0])


def place_name(code: str) -> str:
    """The standard's name for a canonical code, for the reader ("US-DE" -> "Delaware")."""
    if "-" in code:
        sub = pycountry.subdivisions.get(code=code)
        return sub.name if sub else code
    c = pycountry.countries.get(alpha_2=code) or pycountry.historic_countries.get(alpha_2=code)
    return (getattr(c, "common_name", None) or c.name) if c else code


# ── the registry ─────────────────────────────────────────────────────────────

_TEXT = {"type": "string"}

KINDS: dict[str, Kind] = {
    k.name: k
    for k in (
        Kind("entity", "entity", "id or name", _TEXT, _text, _same_entity),
        Kind("text", "text", "text", _TEXT, _text, _same_text),
        Kind(
            "date",
            "date",
            "YYYY-MM-DD, YYYY-MM or YYYY",
            {"type": "string", "pattern": _DATE},
            _date,
            _same_date,
        ),
        _number_kind("score", "number 0-10"),
        _number_kind("probability", "number 0-1"),
        _number_kind("money", "amount of money, without the currency"),
        _number_kind(
            "signed_money", "amount of money, without the currency; negative when taken back"
        ),
        _number_kind("stars", "rating 0-5"),
        _number_kind("count", "whole number"),
        _number_kind("distance", "kilometres (or as written, with its unit)"),
        _number_kind("minutes", "minutes (or as written, e.g. 1h02)"),
        _number_kind("clock", "as shown, e.g. 18:59 or 1:02:30"),
        Kind("currency", "label", "ISO code or sign", _TEXT, _currency, _same_currency),
        _number_kind("quantity", "number in the series' units"),
        _number_kind(
            "change", "relative change as a fraction: a 5.6% rise is 0.056, a fall negative"
        ),
        # How a route was travelled, as Google Maps names it; prose says car, bike, bus.
        _label_kind(
            "travel_mode",
            ("driving", "walking", "cycling", "transit"),
            "",
            {
                "car": "driving",
                "drive": "driving",
                "by car": "driving",
                "driven": "driving",
                "foot": "walking",
                "on foot": "walking",
                "walk": "walking",
                "bike": "cycling",
                "bicycle": "cycling",
                "biking": "cycling",
                "public transport": "transit",
                "public transit": "transit",
                "bus": "transit",
                "train": "transit",
                "metro": "transit",
            },
        ),
        # A disclosed trade's direction, as QuiverQuant files it ("Sale (Partial)") and as
        # prose says it ("sold", "bought").
        _label_kind(
            "trade_side",
            ("buy", "sell", "exchange"),
            "",
            {
                "purchase": "buy",
                "purchased": "buy",
                "bought": "buy",
                "buys": "buy",
                "sale": "sell",
                "sale (partial)": "sell",
                "sale (full)": "sell",
                "sold": "sell",
                "sells": "sell",
                "exchanged": "exchange",
            },
        ),
        # A recorded vote as the House clerk writes it ("Aye", "No", "Not Voting") and as
        # prose says it ("voted for", "against", "did not vote").
        _label_kind(
            "vote_position",
            ("yea", "nay", "present", "not_voting"),
            "",
            {
                "aye": "yea",
                "yes": "yea",
                "for": "yea",
                "in favor": "yea",
                "in favour": "yea",
                "supported": "yea",
                "no": "nay",
                "against": "nay",
                "opposed": "nay",
                "abstained": "present",
                "did not vote": "not_voting",
                "absent": "not_voting",
                "no vote": "not_voting",
            },
        ),
        # A party as the House clerk codes it (D, R, I) and as prose names it; "all" is the
        # whole chamber's total.
        _label_kind(
            "party",
            ("democratic", "republican", "independent", "all"),
            "",
            {
                "d": "democratic",
                "dem": "democratic",
                "dems": "democratic",
                "democrat": "democratic",
                "democrats": "democratic",
                "r": "republican",
                "rep": "republican",
                "republicans": "republican",
                "gop": "republican",
                "i": "independent",
                "ind": "independent",
                "independents": "independent",
                "total": "all",
                "both": "all",
                "overall": "all",
                "chamber": "all",
            },
        ),
        # Google's price level, which prose writes as "$$" or "moderately priced".
        _label_kind(
            "price_band",
            ("inexpensive", "moderate", "expensive", "very_expensive"),
            "",
            {
                **{
                    sym * n: band
                    for sym in "$€£¥"
                    for n, band in enumerate(
                        ("inexpensive", "moderate", "expensive", "very_expensive"), 1
                    )
                },
                "cheap": "inexpensive",
                "budget": "inexpensive",
                "mid range": "moderate",
                "mid-range": "moderate",
                "moderately priced": "moderate",
                "pricey": "expensive",
                "upscale": "expensive",
                "very expensive": "very_expensive",
                "luxury": "very_expensive",
            },
        ),
        _label_kind("severity", ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"), ""),
        _label_kind("known", ("Known", "Unknown"), ""),
        # The sources an absence claim can name: where the recording tools search.
        _label_kind(
            "source",
            (
                "gleif",
                "sec",
                "usaspending",
                "offshore_leaks",
                "nvd",
                "kev",
                "attack",
                "google_maps",
                "google_flights",
                "youtube",
                "fred",
                "lda",
                "fec",
                "congress",
                "quiver",
            ),
            "",
        ),
        # GLEIF's two statuses. The LEI record's registration lapses when its annual renewal
        # is overdue; the entity's own status is a different field.
        _label_kind(
            "lei_status",
            (
                "ISSUED",
                "LAPSED",
                "PENDING_TRANSFER",
                "PENDING_ARCHIVAL",
                "PENDING_VALIDATION",
                "RETIRED",
                "MERGED",
                "ANNULLED",
                "DUPLICATE",
                "CANCELLED",
                "TRANSFERRED",
            ),
            "",
        ),
        _label_kind("entity_status", ("ACTIVE", "INACTIVE"), ""),
        # How far a bill got, read from congress.gov's latest action (tools._bill_stage).
        _label_kind(
            "bill_stage",
            ("introduced", "passed_house", "passed_senate", "became_law", "vetoed"),
            "",
            {
                "enacted": "became_law",
                "law": "became_law",
                "public_law": "became_law",
                "signed": "became_law",
                "signed_into_law": "became_law",
            },
        ),
        # Which parent a GLEIF relationship record is about, and GLEIF's reporting-exception
        # reasons (the fixed list a company must choose from when it reports no parent).
        _label_kind("relation", ("direct", "ultimate"), ""),
        # What an ATT&CK object is. The catalogue files objects under STIX type names; prose
        # uses ATT&CK's own words for them. One label per kind of object, both spellings.
        _label_kind(
            "attack_type",
            ("technique", "tactic", "group", "software", "mitigation"),
            "",
            {
                "attack-pattern": "technique",
                "sub-technique": "technique",
                "subtechnique": "technique",
                "x-mitre-tactic": "tactic",
                "intrusion-set": "group",
                "threat group": "group",
                "malware": "software",
                "tool": "software",
                "course-of-action": "mitigation",
            },
        ),
        # An attribute a record can lack, named as the predicate that would state it. Only
        # single-valued attributes of one entity (see reasoning.RECORDED_BY).
        _label_kind(
            "attribute",
            (
                "created",
                "cvss",
                "entity_status",
                "epss",
                "inactivated",
                "jurisdiction",
                "lei_issued",
                "lei_status",
                "price_level",
                "published",
                "rating",
                "review_count",
                "severity",
                "series_units",
            ),
            "",
        ),
        _label_kind(
            "exception_reason",
            (
                "NO_LEI",
                "NATURAL_PERSONS",
                "NON_CONSOLIDATING",
                "NO_KNOWN_PERSON",
                "NON_PUBLIC",
                "BINDING_LEGAL_COMMITMENTS",
                "LEGAL_OBSTACLES",
                "CONSENT_NOT_OBTAINED",
                "DETRIMENT_NOT_EXCLUDED",
                "DISCLOSURE_DETRIMENTAL",
            ),
            "",
        ),
        Kind(
            "place",
            "place",
            "country or state as written, or its ISO code",
            _TEXT,
            _place,
            _same_place,
        ),
    )
}


def read(kind: str, raw: Any) -> tuple[Any, str | None]:
    """A value read as its kind: (canonical, None); (None, None) when it is not stated;
    (None, why) when it is not of that kind at all."""
    k = KINDS[kind]
    v = raw.strip() if isinstance(raw, str) else raw
    if k.family == "label" and isinstance(v, str):
        got, _ = k.read(v)
        if got is not None:  # "NONE" is a severity before it is a placeholder
            return got, None
    if v is None or (isinstance(v, str) and v.lower() in UNSTATED):
        return None, None
    return k.read(v)


# Old-style placeholders a model writes for "not stated", read as null.
UNSTATED = {"", "null", "none", "n/a", "_", "*", "any", "?"}


def same(kind: str, claimed: Any, value: Any, names: Names) -> bool:
    """A claimed argument against a fact's value, both read. An unstated (None) argument
    matches anything."""
    return claimed is None or KINDS[kind].same(claimed, value, names)


def schema(kind: str) -> dict:
    """The translation step's schema for one argument: a value of the kind, or null."""
    k = KINDS[kind]
    if "enum" in k.schema:
        return {"enum": [*k.schema["enum"], None]}
    return {"anyOf": [k.schema, {"type": "null"}]}
