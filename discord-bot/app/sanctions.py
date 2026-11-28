"""Client for the local OpenSanctions index (sanctions-yente, docs/sanctions-cache.md).

yente matches a described person or company against the sanctions lists, politically exposed
persons and other watch lists it has indexed, and scores each candidate. This module sends
one query and renders what comes back. The text in a candidate (names, datasets) is third-party
data, so the caller wraps it as untrusted content; free-text fields (notes, aliases) are never
rendered, only the structured ones.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

from .config import settings

TIMEOUT = httpx.Timeout(20.0, connect=5.0)
# What a caller may ask for -> the schema yente matches against. LegalEntity covers a person,
# a company and an organization when the caller does not know which.
KINDS = {
    "any": "LegalEntity",
    "person": "Person",
    "company": "Company",
    "organization": "Organization",
    "vessel": "Vessel",
}
# Hits shown at most; yente's own default cutoff and threshold decide which are returned.
MAX_RESULTS = 10
ENTITY_URL = "https://www.opensanctions.org/entities/"
# Topic codes (https://www.opensanctions.org/reference/#topics) in words; others are shown raw.
TOPICS = {
    "sanction": "sanctioned",
    "sanction.linked": "linked to a sanctioned party",
    "sanction.counter": "counter-sanctioned",
    "role.pep": "politically exposed person",
    "role.rca": "relative or close associate of a PEP",
    "role.oligarch": "oligarch",
    "role.pol": "politician",
    "poi": "person of interest",
    "crime": "crime",
    "crime.fin": "financial crime",
    "crime.terror": "terrorism",
    "crime.war": "war crimes",
    "crime.traffick": "trafficking",
    "wanted": "wanted",
    "debarment": "debarred",
    "export.control": "export control",
    "reg.action": "regulatory action",
    "asset.frozen": "assets frozen",
    "corp.disqual": "disqualified director",
    "mil": "military",
    "gov.soe": "state-owned enterprise",
}
_COUNTRY_FIELDS = ("country", "nationality", "citizenship", "jurisdiction")
_YEAR = re.compile(r"^(\d{4})")
_TEXT_MAX = 160


# Topics a caller may browse by (no name): the listing reasons people ask about.
BROWSE_TOPICS = (
    "sanction",
    "role.pep",
    "crime",
    "crime.terror",
    "crime.fin",
    "wanted",
    "debarment",
    "export.control",
)


# Words in a question that make it a sanctions question: they load this tool
# (tool_provider.TOPIC_CUES) and make web_search check the names it finds (names_in, check_names).
CUE = re.compile(
    r"sanction|\bofac\b|\bsdn\b|watch ?list|politically exposed|\bpeps?\b|debarred", re.I
)
# Candidates sent to the index per search result, how many matches and misses are shown, and
# how long the check may hold the result up.
CHECK_NAMES = 30
CHECK_SHOWN = 8
CHECK_TIMEOUT = httpx.Timeout(8.0, connect=3.0)
# A run of capitalized words: two to four is what a person's name looks like in English prose,
# and a longer run is a headline in title case, dropped whole (cutting names out of headlines
# filled the list with "Tether Announces Collaboration"). A short run also matches "United
# States"; _NOT_NAMES drops the common ones and the index is the judge of the rest (a phrase
# that is no person scores nothing).
_NAME = re.compile(r"(?<![\w.])[^\W\d_a-z][^\W\d_]+(?:[ \u00a0][^\W\d_a-z][^\W\d_'’-]+)+")
_LEAD = frozenset(
    [
        "the",
        "a",
        "an",
        "in",
        "on",
        "at",
        "by",
        "for",
        "from",
        "with",
        "and",
        "but",
        "after",
        "before",
        "when",
        "while",
        "under",
        "as",
        "mr",
        "mrs",
        "ms",
        "dr",
        "president",
        "chairman",
        "chairwoman",
        "ceo",
        "founder",
        "cofounder",
        "co-founder",
        "director",
        "minister",
        "general",
        "judge",
        "senator",
        "secretary",
        "oligarch",
        "businessman",
        "national",
        "citizen",
    ]
)
_NOT_NAMES = frozenset(
    [
        "united",
        "states",
        "kingdom",
        "america",
        "american",
        "european",
        "union",
        "nations",
        "council",
        "department",
        "treasury",
        "office",
        "foreign",
        "assets",
        "control",
        "specially",
        "designated",
        "nationals",
        "blocked",
        "persons",
        "list",
        "security",
        "north",
        "south",
        "korea",
        "new",
        "york",
        "times",
        "wall",
        "street",
        "journal",
        "press",
        "release",
        "summary",
        "bank",
        "central",
        "group",
        "ministry",
        "republic",
        "federation",
        "islamic",
        "revolutionary",
        "guard",
        "corps",
        "court",
        "district",
        "attorney",
        "justice",
        "state",
        "government",
        "agency",
        "bureau",
        "commission",
        "committee",
        "authority",
        "exchange",
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
        "russia",
        "russian",
        "iran",
        "iranian",
        "china",
        "chinese",
        "ukraine",
        "ukrainian",
    ]
)


def names_in(text: str, limit: int = CHECK_NAMES) -> list[str]:
    """Phrases in prose that look like a person's name, in order of first appearance."""
    found: dict[str, str] = {}
    for m in _NAME.finditer(text or ""):
        words = m.group(0).replace("\u00a0", " ").split()
        while words and words[0].lower() in _LEAD:
            words.pop(0)
        if not 2 <= len(words) <= 4 or any(w.lower() in _NOT_NAMES or w.isupper() for w in words):
            continue
        name = " ".join(words)
        found.setdefault(name.lower(), name)
        if len(found) >= limit:
            break
    return list(found.values())


class Refused(Exception):
    """yente answered and said no, or is not ready; the text is safe to show."""

    def __init__(self, message: str, status: int):
        super().__init__(message)
        self.message, self.status = message, status


_transport: httpx.AsyncBaseTransport | None = None  # tests replace it


def configured() -> bool:
    return bool(settings.sanctions_url)


def query_for(kind: str, name: str, birth_year: int | None, country: str | None) -> dict[str, Any]:
    """The one query sent to /match: the schema for the kind, and only what was given."""
    props: dict[str, list[str]] = {"name": [name]}
    if birth_year is not None:
        props["birthDate"] = [str(birth_year)]
    if country:
        props["country"] = [country.lower()]
    return {"schema": KINDS[kind], "properties": props}


async def match(
    kind: str, name: str, *, birth_year: int | None, country: str | None, limit: int
) -> dict[str, Any]:
    """yente's response for the query: {"results": [...], "total": ...}."""
    body = {"queries": {"q": query_for(kind, name, birth_year, country)}}
    async with httpx.AsyncClient(
        base_url=settings.sanctions_url, timeout=TIMEOUT, transport=_transport
    ) as client:
        response = await client.post("/match/default", params={"limit": limit}, json=body)
    if response.status_code == 503:
        raise Refused("the sanctions index is still being built or updated", 503)
    if response.status_code != 200:
        try:
            detail = str(response.json().get("detail") or "")
        except (ValueError, AttributeError):
            detail = ""
        raise Refused(detail[:200] or f"HTTP {response.status_code}", response.status_code)
    answer = response.json().get("responses", {}).get("q") or {}
    if answer.get("status", 200) != 200:
        raise Refused(f"yente refused the query: {answer.get('status')}", 400)
    return answer


async def search(
    kind: str,
    *,
    country: str | None,
    topic: str | None,
    limit: int,
    citizens_only: bool = False,
) -> dict[str, Any]:
    """Entities filtered by country and topic, no name: yente's /search with an empty query.

    yente's country filter matches any country-valued field (citizenship, address, the
    country of a listing), so the renderer says which field holds the country.
    """
    params: dict[str, Any] = {"q": "", "schema": KINDS[kind], "limit": limit}
    if country and citizens_only:
        # Citizenship only: an address or a listing country does not count.
        params["filter"] = f"properties.citizenship:{country.lower()}"
    elif country:
        params["countries"] = country.lower()
    if topic:
        params["topics"] = topic
    async with httpx.AsyncClient(
        base_url=settings.sanctions_url, timeout=TIMEOUT, transport=_transport
    ) as client:
        response = await client.get("/search/default", params=params)
    if response.status_code == 503:
        raise Refused("the sanctions index is still being built or updated", 503)
    if response.status_code != 200:
        raise Refused(f"HTTP {response.status_code}", response.status_code)
    return response.json()


async def match_people(names: list[str]) -> dict[str, dict[str, Any] | None]:
    """Each name's best candidate among people when yente counts it as a match, else None.
    One request carries every name."""
    queries = {f"n{i}": query_for("person", n, None, None) for i, n in enumerate(names)}
    async with httpx.AsyncClient(
        base_url=settings.sanctions_url, timeout=CHECK_TIMEOUT, transport=_transport
    ) as client:
        response = await client.post(
            "/match/default", params={"limit": 1}, json={"queries": queries}
        )
    response.raise_for_status()
    answers = response.json().get("responses") or {}
    out: dict[str, dict[str, Any] | None] = {}
    for i, n in enumerate(names):
        hits = (answers.get(f"n{i}") or {}).get("results") or []
        top = hits[0] if hits and isinstance(hits[0], dict) else None
        out[n] = top if top and top.get("match") else None
    return out


CHECK_NOTE = (
    "This check was automatic and by name alone: a listed line is a lead (compare its birth "
    "year, countries and datasets with what the search said about the person; a common name "
    "may be someone else), and a name with no match is not cleared (a different spelling "
    "hides a listing). In your answer, say which names the OpenSanctions copy lists and which "
    "only the web reported. Screen a name again with sanctions_screen only to add a birth year "
    "or country."
)


async def check_names(text: str) -> str:
    """The names in a search result checked against the index, as text to put under the
    result; empty when it names nobody or the index cannot be asked."""
    names = names_in(text)
    if not names:
        return ""
    try:
        matched = await match_people(names)
    except (httpx.HTTPError, ValueError):
        return ""
    # Two spellings in the text can be one record: show it once, under the first.
    seen: set[str] = set()
    hits = []
    for name, hit in matched.items():
        if hit and str(hit.get("id")) not in seen:
            seen.add(str(hit.get("id")))
            hits.append((name, hit))
    lines = [f"- {name}: listed. " + render_hit(hit)[2:] for name, hit in hits[:CHECK_SHOWN]]
    if len(hits) > CHECK_SHOWN:
        more = "; ".join(name for name, _ in hits[CHECK_SHOWN:])
        lines.append(f"- Also listed (screen by name for the listing): {more}.")
    missed = [name for name, hit in matched.items() if not hit]
    if missed:
        lines.append(
            "- No person scored as a match for these phrases (some may not be names): "
            + "; ".join(missed[:CHECK_SHOWN])
            + (f"; and {len(missed) - CHECK_SHOWN} more" if len(missed) > CHECK_SHOWN else "")
            + "."
        )
    return (
        "Names in these results, checked against the local OpenSanctions copy (people only):\n"
        + "\n".join(lines)
        + "\n"
        + CHECK_NOTE
    )


def country_fields(hit: dict[str, Any], code: str) -> list[str]:
    """Which country-valued fields of a hit hold the code, e.g. ["citizenship"]."""
    props = hit.get("properties") or {}
    code = code.lower()
    return [f for f in _COUNTRY_FIELDS if code in [v.lower() for v in _values(props, f)]]


def _line(value: Any, limit: int = _TEXT_MAX) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _values(props: dict[str, Any], key: str) -> list[str]:
    got = props.get(key)
    return [str(v) for v in got] if isinstance(got, list) else []


def _unique(items: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for item in items:
        seen.setdefault(item, None)
    return list(seen)


def render_hit(hit: dict[str, Any], scored: bool = True) -> str:
    """One candidate as a line: who, how strong, why listed, where, and the source link."""
    props = hit.get("properties") or {}
    score = float(hit.get("score") or 0)
    topics = [TOPICS.get(t, t) for t in _values(props, "topics")]
    countries = _unique(
        [c.upper() for field in _COUNTRY_FIELDS for c in _values(props, field) if len(c) <= 3]
    )
    years = _unique([m.group(1) for d in _values(props, "birthDate") if (m := _YEAR.match(d))])
    datasets = [str(d) for d in hit.get("datasets") or []]
    shown = ", ".join(datasets[:8]) + (f" (+{len(datasets) - 8} more)" if len(datasets) > 8 else "")
    # The features that scored, by name: a strong name with a disjoint birth year reads
    # differently from a strong name with nothing else to compare.
    why = [
        f"{k.replace('_', ' ')} {float(v.get('score') or 0):.2f}"
        for k, v in (hit.get("explanations") or {}).items()
        if isinstance(v, dict) and float(v.get("score") or 0) > 0
    ]
    parts = [
        f"{_line(hit.get('caption'))} [{_line(hit.get('schema'), 40)}]",
    ]
    if scored:
        parts.append(
            f"score {score:.2f}" + (", a match by yente's threshold" if hit.get("match") else "")
        )
    if topics:
        parts.append("listed as: " + ", ".join(_line(t, 60) for t in topics[:6]))
    if countries:
        parts.append("countries: " + ", ".join(countries[:6]))
    if years:
        parts.append("born: " + ", ".join(years[:4]))
    if datasets:
        parts.append("datasets: " + _line(shown, 300))
    if why and scored:
        parts.append("scored on: " + ", ".join(why[:6]))
    seen = [
        f"{label} {str(hit[key])[:10]}"
        for key, label in (("first_seen", "first seen"), ("last_seen", "last seen"))
        if hit.get(key)
    ]
    if seen:
        parts.append(", ".join(seen))
    ident = re.sub(r"[^\w.-]", "", str(hit.get("id") or ""))
    if ident:
        parts.append(f"{ENTITY_URL}{ident}/")
    return "- " + "; ".join(parts)


NOTE = (
    "Source: OpenSanctions (https://www.opensanctions.org), read from a local copy that "
    "updates about hourly and is used under its non-commercial licence "
    "(https://www.opensanctions.org/licensing/); cite OpenSanctions and the dataset. A score is "
    "a similarity of names and the other details given, not an identification: treat a hit as "
    "a lead to confirm against the listing itself (dates of birth, countries, the source list), "
    "never as a finding that this person or company is sanctioned. One record can merge "
    "listings from several datasets."
)
ABSENT = (
    "Nothing in the OpenSanctions copy scored above yente's cutoff for this name. That does not "
    "show the name is clear: the copy covers only the datasets OpenSanctions publishes, and a "
    "different spelling, a transliteration or a missing date of birth can hide a listing. Do "
    "not tell the user the name is not sanctioned; say this search found nothing."
)


BROWSE_NOTE = (
    "These are listed entities filtered by country and topic, not a ranked match: there is no "
    "score. Unless the search was for citizens only, the country filter matches any country "
    "field, so an entity tied to the country only by an address or a listing is included; each "
    "line says which field holds it. To check a "
    "particular name from this list or from elsewhere, screen it by name."
)


def render(answer: dict[str, Any], country: str | None = None) -> str:
    """The hits, best first, and the note that goes with them. With a country (browsing), each
    line says which fields tie the entity to it, and the browse note replaces the score note."""
    hits = [h for h in answer.get("results") or [] if isinstance(h, dict)][:MAX_RESULTS]
    lines = []
    for h in hits:
        line = render_hit(h, scored=country is None)
        if country:
            fields = country_fields(h, country) or ["another country field"]
            line += f"; {country.upper()} via: " + ", ".join(fields)
        lines.append(line)
    return "\n".join(lines) + "\n" + (BROWSE_NOTE + "\n" + NOTE if country is not None else NOTE)
