"""Who has served in Congress: the public congress-legislators roster, as a name index.

member_lookup used to search congress.gov's current-member list by name and guess each
member's FEC record by surname, which missed former members unless their state was known,
let lobbyist and donor names through as if they were legislators, and matched namesakes
in the FEC (Joel Turner for Michael Turner). The roster (unitedstates/congress-legislators,
public domain, maintained) lists every member, current and former, with bioguide ids,
nicknames, terms and the FEC candidate ids the FEC itself uses. It is fetched through the
upstream cache (a day, served stale up to a month if the host is down) and indexed here.

Only identity comes from here: who the person is, their bioguide id and FEC ids. Party,
district and the current term still come from congress.gov per lookup.
"""

from __future__ import annotations

import asyncio
import difflib
import json
import logging
import re
from dataclasses import dataclass
from typing import Any

import httpx

from . import upstream_cache
from .kinds import _norm

log = logging.getLogger("discord-bot.roster")

BASE = "https://unitedstates.github.io/congress-legislators/"
FILES = {"current": "legislators-current.json", "historical": "legislators-historical.json"}
_client = httpx.AsyncClient(
    base_url=BASE,
    timeout=90.0,
    follow_redirects=False,
    headers={"Accept": "application/json", "User-Agent": "titus-research-agent/1"},
)
# Words a question puts around a name that are not part of it.
_NOISE = {
    "rep", "representative", "sen", "senator", "congressman", "congresswoman", "member",
    "mr", "mrs", "ms", "dr", "hon", "the", "of", "jr", "sr", "ii", "iii", "iv",
}  # fmt: skip


# Common English short forms of given names, both ways, so "Mike Turner" finds Michael R.
# Turner when the roster records no nickname for him. A query word matches a person when it,
# or one of its forms, is a word of their name.
_FORMS = {
    "al": ["albert", "alan", "allen", "alfred"], "andy": ["andrew"], "barb": ["barbara"],
    "ben": ["benjamin"], "bernie": ["bernard"], "bill": ["william"], "billy": ["william"],
    "bob": ["robert"], "bobby": ["robert"], "brad": ["bradley"], "cathy": ["catherine"],
    "chris": ["christopher", "christine", "christina"], "chuck": ["charles"],
    "dan": ["daniel"], "danny": ["daniel"], "dave": ["david"], "deb": ["deborah"],
    "debbie": ["deborah"], "dick": ["richard"], "don": ["donald"], "doug": ["douglas"],
    "ed": ["edward"], "fred": ["frederick"], "greg": ["gregory"], "jack": ["john"],
    "jake": ["jacob"], "jeff": ["jeffrey"], "jerry": ["gerald", "jerome"], "jim": ["james"],
    "jimmy": ["james"], "joe": ["joseph"], "jon": ["jonathan"], "kate": ["katherine"],
    "kathy": ["kathleen", "katherine"], "ken": ["kenneth"], "larry": ["lawrence"],
    "liz": ["elizabeth"], "beth": ["elizabeth"], "matt": ["matthew"], "mike": ["michael"],
    "mitch": ["mitchell"], "nick": ["nicholas"], "pat": ["patrick", "patricia"],
    "pete": ["peter"], "phil": ["philip"], "ray": ["raymond"], "rick": ["richard"],
    "rob": ["robert"], "ron": ["ronald"], "sam": ["samuel"], "steve": ["steven", "stephen"],
    "sue": ["susan"], "ted": ["edward", "theodore"], "tim": ["timothy"], "tom": ["thomas"],
    "tommy": ["thomas"], "tony": ["anthony"], "val": ["valerie"], "vince": ["vincent"],
}  # fmt: skip
_ALTS: dict[str, set[str]] = {}
for _short, _longs in _FORMS.items():
    _ALTS.setdefault(_short, {_short}).update(_longs)
    for _long in _longs:
        _ALTS.setdefault(_long, {_long}).add(_short)


def _words(text: str) -> list[str]:
    """A name's words: lowercase letters and digits, so "Rep. Foxx" and "Michael R. Turner"
    lose their periods (the shared _norm keeps them)."""
    return re.findall(r"[a-z0-9]+", _norm(str(text)))


def _forms(word: str) -> set[str]:
    return _ALTS.get(word, {word})


@dataclass(frozen=True)
class Person:
    bioguide: str
    full: str
    first: str
    last: str
    nickname: str
    current: bool
    fec: tuple[str, ...]
    states: tuple[str, ...]
    chamber: str  # of the latest term: "Senate" or "House"
    first_year: int
    last_year: int
    tokens: frozenset[str]
    last_tokens: frozenset[str]

    def served(self) -> str:
        span = f"{self.first_year}–{'present' if self.current else self.last_year}"
        return f"{self.chamber} {'/'.join(self.states[-1:])} {span}"


def _person(raw: dict[str, Any], current: bool) -> Person | None:
    ids = raw.get("id") or {}
    name = raw.get("name") or {}
    terms = raw.get("terms") or []
    bioguide = str(ids.get("bioguide") or "")
    last = str(name.get("last") or "")
    if not bioguide or not last or not terms:
        return None
    first = str(name.get("first") or "")
    nickname = str(name.get("nickname") or "")
    full = str(
        name.get("official_full") or " ".join(x for x in (first, name.get("middle"), last) if x)
    )
    words: set[str] = set()
    for part in (first, nickname, name.get("middle") or "", last, full):
        words |= set(_words(part))
    years = [int(str(t.get(k) or "0")[:4] or 0) for t in terms for k in ("start", "end")]
    states: list[str] = []
    for t in terms:
        s = str(t.get("state") or "")
        if s and (not states or states[-1] != s):
            states.append(s)
    return Person(
        bioguide=bioguide,
        full=full,
        first=first,
        last=last,
        nickname=nickname,
        current=current,
        fec=tuple(str(x) for x in ids.get("fec") or ()),
        states=tuple(states),
        chamber="Senate" if terms[-1].get("type") == "sen" else "House",
        first_year=min((y for y in years if y), default=0),
        last_year=max(years, default=0),
        tokens=frozenset(words - _NOISE),
        last_tokens=frozenset(set(_words(last)) - _NOISE),
    )


class Index:
    """Everyone in the roster, findable by the words of their name."""

    def __init__(self, people: list[Person]):
        self.people = people
        self.by_last: dict[str, list[Person]] = {}
        for p in people:
            for t in p.last_tokens:
                self.by_last.setdefault(t, []).append(p)
        self._names = {" ".join(_words(p.full)): p for p in people}

    def search(
        self,
        query: str,
        *,
        state: str | None = None,
        chamber: str | None = None,
        current: bool | None = None,
    ) -> list[Person]:
        """People whose name has every word of the query, at least one of them a surname
        word; current members first, then the better match, then the most recent."""
        want = set(_words(query)) - _NOISE
        if not want:
            return []
        seen: dict[str, Person] = {}
        for t in want:
            for p in self.by_last.get(t, ()):
                seen[p.bioguide] = p
        out = []
        for p in seen.values():
            if not all(_forms(w) & p.tokens for w in want):
                continue
            if state and state.upper() not in p.states:
                continue
            if chamber and p.chamber.lower() != chamber.lower():
                continue
            if current is True and not p.current:
                continue
            names = set(_words(f"{p.first} {p.nickname}"))
            given = any(_forms(w) & names for w in want)
            out.append((p.current, given, p.last_year, p))
        out.sort(key=lambda r: r[:3], reverse=True)
        return [r[3] for r in out]

    def suggest(self, query: str, n: int = 3) -> list[Person]:
        """The closest names, for a query that matched no one (a misspelling, or a name that
        is not a legislator's)."""
        close = difflib.get_close_matches(
            " ".join(_words(query)), list(self._names), n=n, cutoff=0.8
        )
        return [self._names[c] for c in close]


_index: Index | None = None
_signature: tuple[float, ...] = ()
_lock = asyncio.Lock()


async def _file(which: str) -> upstream_cache.Entry:
    name = FILES[which]

    async def get() -> tuple[int, bytes]:
        # `name` is a value of FILES, the fixed file names on the roster client.
        # nosemgrep: project.python.httpx-url-not-fixed
        r = await _client.get(name)
        return r.status_code, r.content

    return await upstream_cache.fetch("roster", "roster", ("GET", BASE, name), get)


def build(current: list[dict[str, Any]], historical: list[dict[str, Any]]) -> Index:
    people = [p for raw in current if (p := _person(raw, True))]
    have = {p.bioguide for p in people}
    people += [p for raw in historical if (p := _person(raw, False)) and p.bioguide not in have]
    return Index(people)


async def index() -> Index | None:
    """The roster index, rebuilt when the cached files change; None if neither file can be
    had (member_lookup then searches congress.gov by name, as before)."""
    global _index, _signature
    async with _lock:
        try:
            cur = await _file("current")
        except httpx.HTTPError as exc:
            log.warning("roster current unavailable: %s", type(exc).__name__)
            return _index
        try:
            hist = await _file("historical")
        except httpx.HTTPError as exc:
            log.warning("roster historical unavailable: %s", type(exc).__name__)
            hist = None
        sig = (cur.fetched_at, hist.fetched_at if hist else 0.0)
        if _index is not None and sig == _signature:
            return _index
        if cur.status != 200:
            return _index
        try:
            current = json.loads(cur.body)
            historical = json.loads(hist.body) if hist is not None and hist.status == 200 else []
        except ValueError:
            log.warning("roster files are not JSON")
            return _index
        built = await asyncio.to_thread(build, current, historical)
        _index, _signature = built, sig
        log.info(
            "roster loaded people=%d current=%d",
            len(built.people),
            sum(p.current for p in built.people),
        )
        return _index
