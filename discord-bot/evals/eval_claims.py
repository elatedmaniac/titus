#!/usr/bin/env python3
"""Measure the claim checker (app/reasoning.py) on data it was not fitted to.

Run through scripts/test.sh claims <step>. Steps, each reading and writing JSON files:

  sample   LIVE. Draw subjects at random (seeded) from the sources themselves -- KEV
           entries, non-KEV CVEs from random NVD windows, ATT&CK techniques, GLEIF
           entities that report a parent, flagged federal contractors -- and snapshot
           the facts the real tools record for each. Each subject is assigned to the
           dev or test split by a hash of its key, so the split never depends on how
           a case turned out. Subjects used while building the checker are dev-only.
  build    OFFLINE. Render answers from the snapshot with phrasings written by an
           independent agent (evals/claims/phrasings.json): correct sentences in
           several wordings, and sentences with one injected error per error CLASS
           (date shift, entity swap, parent/child reversal, number nudge, KEV flip,
           invented corporate event, ...). Truth is known by construction.
  extract  LIVE MODEL. The checker's translation step on every answer, N runs each.
           The expensive part; its output is kept so scoring can be redone.
  natural  LIVE MODEL. Full bot runs on generated questions; answer, facts and
           extracted claims are captured for blind labelling.
  score    OFFLINE. Verdicts per sentence, rates with Wilson 95% intervals, spread
           across runs, and each heuristic switched off in turn (ablations). The
           test split prints totals only.

A sentence's outcome is what a reader sees: "flagged" (contradicted or unverified in
the footer), "proved", or "silent" (no claim reached the footer -- not translated, or
rejected as mistranslated). A false sentence is CAUGHT only when flagged.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import difflib
import hashlib
import json
import logging
import math
import os
import random
import re
import sys
import time
import uuid
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

log = logging.getLogger("eval-claims")

# Subjects the checker was built and debugged on. Never in the test split.
CONTAMINATED = {
    "CVE-2023-4966",
    "CVE-2024-3094",
    "lei:549300YD55O8IUMG7H12",
    "lei:INR2EJN1ERAN0W5ZP974",
    "uei:FMVPEWNJGLM1",
    "T1190",
}
TEST_SHARE = 3  # of 10 buckets


def split_of(key: str) -> str:
    if key in CONTAMINATED:
        return "dev"
    bucket = hashlib.sha256(key.encode()).digest()[0] % 10
    return "test" if bucket < TEST_SHARE else "dev"


def _emit(obj: Any) -> None:
    json.dump(obj, sys.stdout, indent=1, default=str)
    sys.stdout.write("\n")


def _load(path: str) -> Any:
    return json.loads(Path(path).read_text())


def _read() -> Any:
    return json.load(sys.stdin)


# ── context ──────────────────────────────────────────────────────────────────


def _context(thread: str):
    """The identity the other evals use: a roster principal, the owner's linked Discord id."""
    from app import principals
    from app.config import settings
    from app.context import RequestContext

    roster = principals.roster()
    acting = next((e for e in roster if principals.at_least(roster, e, "operator")), None)
    if acting is None:
        raise SystemExit("DISCORD_PRINCIPALS has no operator-or-above principal to act as")

    async def no(_item):
        return False

    async def no_file(_n, _b):
        return None

    return RequestContext(
        tokens=json.loads(os.environ.get("AGENT_TOKENS", "{}") or "{}"),
        google_email=acting,
        discord_id=settings.feed_owner_id,
        channel_id="eval",
        thread_id=thread,
        request_id=uuid.uuid4().hex[:12],
        is_admin=roster[acting] == "admin",
        exec_preapproved=False,
        request_approval=no,
        emit_file=no_file,
        tier=roster[acting],
    )


# ── sample (live) ────────────────────────────────────────────────────────────


# QuiverQuant throttles bursts: ~225 calls in 50 s drew a 429 (2026-11-07), and the sampler
# lost every member subject. Space the calls, and on a 429 wait and ask again, fresh.
_PACE_SECONDS = 0.6
_RATE_LIMIT_WAITS = (30, 60, 120)


async def _facts_paced(tool: str, n: int, **args) -> tuple[list, str]:
    """`_facts`, spaced out, retrying a rate-limited call after a pause."""
    from app import tools

    got, out = await _facts(tool, n, **args)
    for wait in _RATE_LIMIT_WAITS:
        if not (tools.outcome_of(out) == "unavailable" and "429" in str(out)):
            break
        log.warning("%s rate limited; waiting %ds", tool, wait)
        await asyncio.sleep(wait)
        got, out = await _facts(tool, n, **{**args, "fresh": True})
    await asyncio.sleep(_PACE_SECONDS)
    return got, out


async def _facts(tool: str, n: int, **args) -> tuple[list, str]:
    """Run one real tool and return the facts it records, labelled as production does."""
    from app import reasoning, tools

    with reasoning.collecting() as got:
        out = await tools.DISPATCH[tool](**args)
    shown = ", ".join(f"{k}={v}" for k, v in args.items())
    return [[p, list(a), f"S{n} {tool}({shown})"] for p, a in got], (
        out if isinstance(out, str) else str(out)
    )


def _subject(key: str, domain: str, kind: str, facts: list) -> dict:
    return {
        "key": key,
        "domain": domain,
        "kind": kind,
        "split": split_of(key),
        "regression": key in CONTAMINATED,
        "facts": facts,
    }


async def _cves_in_kev(rng: random.Random, n: int) -> list[dict]:
    from app import tools

    kev = await tools._kev_index()
    picks = rng.sample(sorted(kev), n)
    out = []
    for i, cve in enumerate(picks, 1):
        facts, _ = await _facts("threat_lookup", i, query=cve)
        if facts:
            out.append(_subject(cve, "cyber", "cve-kev", facts))
    return out


async def _cves_not_in_kev(rng: random.Random, n: int) -> list[dict]:
    """CVEs from random NVD publication windows, skipping KEV and unscored ones."""
    from app import tools

    kev = await tools._kev_index()
    out, tries = [], 0
    while len(out) < n and tries < n * 6:
        tries += 1
        start = date(2016, 1, 1) + timedelta(days=rng.randrange(0, 365 * 9))
        await tools._nvd_bucket.wait()
        try:
            r = await tools._nvd_http.get(
                "/rest/json/cves/2.0",
                params={
                    "pubStartDate": f"{start}T00:00:00.000",
                    "pubEndDate": f"{start + timedelta(days=2)}T23:59:59.999",
                    "resultsPerPage": 100,
                },
            )
        except httpx.HTTPError as exc:  # NVD is slow some nights; another window will do
            log.warning("NVD window %s: %s", start, exc.__class__.__name__)
            continue
        if r.status_code != 200:
            log.warning("NVD window %s: HTTP %s", start, r.status_code)
            continue
        items = [
            v["cve"]
            for v in r.json().get("vulnerabilities") or []
            if v["cve"]["id"] not in kev
            and v["cve"].get("vulnStatus") != "Rejected"
            and v["cve"].get("metrics")
        ]
        if not items:
            continue
        cve = rng.choice(items)["id"]
        facts, _ = await _facts("threat_lookup", len(out) + 1, query=cve)
        if any(f[0] == "cvss" for f in facts):
            out.append(_subject(cve, "cyber", "cve-other", facts))
    return out


async def _techniques(rng: random.Random, n: int) -> list[dict]:
    from app import tools

    rows = [
        r for r in await tools._attack_index() if r["type"] == "attack-pattern" and r["tactics"]
    ]
    out = []
    for i, r in enumerate(rng.sample(rows, n), 1):
        facts, _ = await _facts("threat_lookup", i, query=r["id"])
        # A technique search also returns sub-techniques; keep this technique's facts, and
        # the catalogue facts (name, alias, kind) of the tactics it serves.
        served = {f[1][1] for f in facts if f[0] == "tactic" and f[1][0] == r["id"]}
        facts = [f for f in facts if f[1][0] == r["id"] or f[1][0] in served]
        out.append(_subject(r["id"], "cyber", "attack", facts))
    return out


GLEIF_COUNTRIES = [
    "US",
    "GB",
    "DE",
    "FR",
    "NL",
    "LU",
    "IE",
    "KY",
    "VG",
    "BM",
    "CH",
    "SG",
    "HK",
    "JP",
    "CA",
    "AU",
    "IT",
    "ES",
    "SE",
    "DK",
    "MT",
    "CY",
    "JE",
    "GG",
]


async def _gleif_children(rng: random.Random, n: int) -> list[dict]:
    """Entities that report a direct parent, from random pages of random jurisdictions."""
    from app import tools

    out, seen, tries = [], set(), 0
    while len(out) < n and tries < n * 10:
        tries += 1
        cc = rng.choice(GLEIF_COUNTRIES)
        got = await tools._json_get(
            "GLEIF",
            tools._gleif,
            "lei-records",
            params={
                "filter[entity.jurisdiction]": cc,
                "filter[entity.status]": "ACTIVE",
                "page[size]": 50,
                "page[number]": rng.randrange(1, 40),
            },
        )
        if isinstance(got, str):
            continue
        with_parent = [
            r["id"]
            for r in got[0].get("data") or []
            if "lei-record"
            in (r.get("relationships", {}).get("direct-parent", {}).get("links") or {})
            and r["id"] not in seen
        ]
        if not with_parent:
            continue
        lei = rng.choice(with_parent)
        seen.add(lei)
        facts, _ = await _facts("lei_lookup", 1, lei=lei)
        if any(f[0] == "direct_parent" for f in facts):
            out.append(_subject(f"lei:{lei}", "corruption", "gleif-child", facts))
    return out


async def _contractors(rng: random.Random, n: int) -> list[dict]:
    """Flagged federal contractors with their leak matches, USAspending profile and one
    offshore node's record."""
    from app import tools

    rows = await tools._offshore_read(
        "MATCH (c:Contractor)-[:NAME_MATCH]->() RETURN DISTINCT c.name AS name, c.uei AS uei "
        "ORDER BY name",
        {},
    )
    if isinstance(rows, str) or not rows:
        log.warning("offshore graph unavailable: %s", rows)
        return []
    out = []
    for r in rng.sample(rows, min(n, len(rows))):
        facts, _ = await _facts("offshore_contractors", 1, name=r["name"].lower()[:60])
        more, _ = await _facts("federal_recipient", 2, query=r["name"][:60])
        facts += more
        nodes = sorted({f[1][1] for f in facts if f[0] == "leak_match"})
        if nodes:
            node, _ = await _facts(
                "offshore_node", 3, node_id=int(nodes[0].split(":")[1]), limit=15
            )
            facts += node
        key = f"uei:{r['uei']}" if r.get("uei") else f"contractor:{r['name']}"
        out.append(_subject(key, "corruption", "contractor", facts))
    return out


async def _markets(rng: random.Random, n_ticker: int, n_member: int) -> list[dict]:
    """QuiverQuant: tickers members of Congress traded lately, each with its trades,
    closes, quarterly federal contract totals and lobbying lines; and members, each with
    their trades from the live set and the provider's trade count. Member and ticker
    aliases travel with the rows, so sentences may shorten names the way answers do."""
    from app import user_credentials

    # QuiverQuant is bring-your-own-key: the acting principal's key, as the tool resolves it.
    if not await user_credentials.resolve("quiverquant"):
        log.warning("no QuiverQuant key for the acting principal: no market subjects")
        return []
    live, _ = await _facts_paced("quiver_data", 1, dataset="congress_trading", limit=200)
    trades = [f for f in live if f[0] == "stock_trade"]
    tickers = sorted({f[1][1] for f in trades})
    out = []
    for t in rng.sample(tickers, min(n_ticker, len(tickers))):
        facts: list = []
        for i, (ds, limit) in enumerate(
            (
                ("congress_trading", 15),
                ("daily_prices", 5),
                ("gov_contracts", 6),
                ("lobbying", 8),
                ("gov_contract_awards", 6),
            ),
            1,
        ):
            got, _ = await _facts_paced("quiver_data", i, dataset=ds, ticker=t, limit=limit)
            facts += got
        out.append(_subject(f"ticker:{t}", "markets", "ticker", facts))
    counts, _ = await _facts_paced("quiver_data", 2, dataset="congress_politicians", limit=200)
    counted = {f[1][0] for f in counts if f[0] == "member_trade_count"}
    # Members with a trade count: those also in the live trades first, the rest after.
    trading = sorted({f[1][0] for f in trades} & counted)
    rest = sorted(counted - set(trading))
    pool = rng.sample(trading, min(n_member, len(trading)))
    pool += rng.sample(rest, min(n_member - len(pool), len(rest)))
    for m in pool:
        mine = [f for f in trades if f[1][0] == m]
        my_tickers = {f[1][1] for f in mine}
        mine += [f for f in live if f[0] == "alias" and f[1][0] in my_tickers | {m}]
        mine += [f for f in counts if f[1][0] == m]
        out.append(_subject(f"member:{m}", "markets", "member", mine))
    return out


# Invented names for decoy searches: a search that really runs and really finds nothing
# gives a genuine no_match fact, so a "no record of <decoy>" sentence is true by construction.
_ONSET = ("br", "c", "d", "f", "g", "k", "l", "m", "n", "p", "qu", "r", "s", "st", "t", "v", "z")
_VOWEL = ("a", "e", "i", "o", "u", "ai", "ea", "io", "ou", "y")
_CODA = ("", "l", "n", "r", "s", "th", "x", "nd", "rt")


def _invented_word(rng: random.Random) -> str:
    syllables = rng.randint(2, 3)
    return (
        "".join(rng.choice(_ONSET) + rng.choice(_VOWEL) for _ in range(syllables))
        + rng.choice(_CODA)
    ).title()


def _decoy(source: str, rng: random.Random) -> tuple[str, dict] | None:
    """(tool, arguments) for a search of `source` for something that should not exist."""
    if source in ("gleif", "usaspending"):
        name = (
            f"{_invented_word(rng)} {_invented_word(rng)} "
            f"{rng.choice(('Trading', 'Partners', 'Ventures', 'Capital', 'Industries'))} "
            f"{rng.choice(('Ltd', 'LLC', 'AG', 'S.A.', 'Inc.'))}"
        )
        return (
            ("lei_lookup", {"query": name})
            if source == "gleif"
            else (
                "federal_recipient",
                {"query": name},
            )
        )
    if source == "nvd":
        return "threat_lookup", {
            "query": f"CVE-{rng.randrange(2016, 2024)}-{rng.randrange(97000, 99999)}"
        }
    return None


async def _add_decoys(subjects: list[dict], rng: random.Random) -> None:
    """One decoy search per subject, in the subject's own source; keep its no_match fact."""
    from app import reasoning

    for s in subjects:
        source = reasoning._source_of(s["key"])
        plan = _decoy(source, rng) if source else None
        if plan is None:
            continue
        facts, _ = await _facts(plan[0], 9, **plan[1])
        s["facts"] += [f for f in facts if f[0] == "no_match"]


async def sample(a) -> int:
    from app import toolauthz, tools, user_credentials
    from app.context import bind

    toolauthz.load_policy()
    rng = random.Random(a.seed)
    with bind(_context("eval-claims-sample")):
        # As a turn does: which providers the acting person holds a key for, so the
        # bring-your-own-key tools (QuiverQuant) are dispatchable.
        await user_credentials.prefetch()
        subjects = []
        for label, fn, n in (
            ("KEV CVEs", _cves_in_kev, a.n_kev),
            ("other CVEs", _cves_not_in_kev, a.n_cve),
            ("ATT&CK techniques", _techniques, a.n_attack),
            ("GLEIF children", _gleif_children, a.n_gleif),
            ("contractors", _contractors, a.n_contractor),
        ):
            t0 = time.monotonic()
            got = await fn(random.Random(rng.random()), n)
            log.info("%s: %d/%d in %.0fs", label, len(got), n, time.monotonic() - t0)
            subjects += got
        if a.n_ticker or a.n_member:
            t0 = time.monotonic()
            got = await _markets(random.Random(rng.random()), a.n_ticker, a.n_member)
            log.info(
                "markets: %d/%d in %.0fs", len(got), a.n_ticker + a.n_member, time.monotonic() - t0
            )
            subjects += got
        if a.decoys:
            t0 = time.monotonic()
            await _add_decoys(subjects, random.Random(rng.random()))
            found = sum(any(f[0] == "no_match" for f in s["facts"]) for s in subjects)
            log.info("decoy searches: %d empty in %.0fs", found, time.monotonic() - t0)
        # The subjects the checker was debugged on, as dev-only regression cases.
        if a.regression:
            n = 0
            for tool, args in (
                ("threat_lookup", {"query": "CVE-2023-4966"}),
                ("threat_lookup", {"query": "CVE-2024-3094"}),
            ):
                n += 1
                facts, _ = await _facts(tool, n, **args)
                subjects.append(_subject(args["query"], "cyber", "regression", facts))
            facts, _ = await _facts("lei_lookup", 1, lei="549300YD55O8IUMG7H12")
            subjects.append(_subject("lei:549300YD55O8IUMG7H12", "corruption", "regression", facts))
        await tools.aclose()
    _emit(
        {
            "seed": a.seed,
            "drawn_on": date.today().isoformat(),
            "subjects": subjects,
        }
    )
    return 0


# ── build (offline) ──────────────────────────────────────────────────────────

MONTHS = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
]
LEAKS = ["Panama Papers", "Paradise Papers", "Pandora Papers", "Bahamas Leaks", "Offshore Leaks"]
TACTICS = [
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]
LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class Renderer:
    """Writes facts as sentences with the independent phrasings, varying value formats."""

    def __init__(
        self,
        phrasings: dict,
        rng: random.Random,
        names: dict[str, str],
        aliases: dict[str, list[str]] | None = None,
    ):
        self.p, self.rng, self.names = phrasings, rng, names
        self.aliases = aliases or {}
        self.pred = ""
        # A seeded error is rendered with the full date: "sold YETI around 2020" is true of
        # any 2020 sale, so a loose date would make the flipped side a true sentence.
        self.loose_dates = True

    def member(self, full: str) -> str:
        """A member of Congress as answers write them: in full, or by surname or title
        ("Pelosi", "Rep. Pelosi"), the forms the alias facts carry."""
        short = self.aliases.get(full) or []
        return self.rng.choice(short) if short and self.rng.random() < 0.6 else full

    def ticker(self, t: str) -> str:
        """The symbol, "$SYM", or the company name a lobbying line gave it."""
        company = [a for a in self.aliases.get(t, ()) if not a.startswith("$")]
        if company and self.rng.random() < 0.3:
            return self.rng.choice(company).title()
        return self.rng.choice([t, t, f"${t}"])

    def quarter(self, iso: str) -> str:
        y, m, _ = (int(x) for x in iso.split("-"))
        q = (m - 1) // 3 + 1
        nth = ["first", "second", "third", "fourth"][q - 1]
        return self.rng.choice([f"Q{q} {y}", f"the {nth} quarter of {y}", f"{y} Q{q}"])

    def period(self, since: str, until: str) -> str:
        """A window as prose. A trade count takes a prepositional phrase ("in 2024"); a
        total follows its template's own preposition ("over 2024")."""
        prep = self.pred == "trades_count"
        if len(since) == 4 and since == until:
            return self.rng.choice(
                [f"in {since}", f"during {since}", f"over the course of {since}", f"in {since}"]
                if prep
                else [since, f"the {since} calendar year", f"the whole of {since}", since]
            )
        a, b = self.date(since, False), self.date(until, False)
        return self.rng.choice(
            [f"between {a} and {b}", f"from {a} to {b}", f"from {a} through {b}"]
            if prep
            else [f"the period from {a} to {b}", f"the stretch between {a} and {b}"]
        )

    def ranged(self, slot: str, v: float, miss: bool = False) -> tuple[str, str]:
        """A value stated as a range that holds it (or, `miss`, lies wholly above it): the
        prose form and the `lo-hi` the translation step should write. Counts widen by whole
        numbers; money by a tenth of a million, or a thousand dollars below a million."""
        if slot == "count":
            n = int(float(v))
            lo, hi = max(0, n - self.rng.choice([1, 2, 3])), n + self.rng.choice([1, 2, 3])
            if miss:
                lo, hi = hi + 1, hi + 1 + (hi - lo)
            form = self.rng.choice([f"between {lo} and {hi}", f"{lo} to {hi}", f"{lo}–{hi}"])
            return form, f"{lo}-{hi}"
        v = float(v)
        step = 1e5 if v >= 1e6 else 1e3
        lo, hi = math.floor(v * 0.9 / step) * step, math.ceil(v * 1.1 / step) * step
        if hi <= lo:
            hi = lo + step
        if miss:
            lo, hi = math.ceil(hi * 1.2 / step) * step, math.ceil(hi * 1.5 / step) * step
        if step == 1e5:
            a, b = f"{lo / 1e6:.1f}", f"{hi / 1e6:.1f}"
            form = self.rng.choice(
                [f"between ${a} million and ${b} million", f"${a}M to ${b}M", f"${a}M–${b}M"]
            )
        else:
            form = self.rng.choice(
                [f"between ${lo:,.0f} and ${hi:,.0f}", f"${lo:,.0f} to ${hi:,.0f}"]
            )
        return form, f"{lo:.0f}-{hi:.0f}"

    def change(self, c: float) -> str:
        """A move with its verb and percent; the sign is in the verb, never a minus."""
        pct = abs(c) * 100
        up = c > 0
        forms = [
            f"{'rose' if up else 'fell'} {pct:.1f}%",
            f"{'was up' if up else 'was down'} {pct:.1f}%",
            f"{'climbed' if up else 'dropped'} {pct:.2f}%",
        ]
        if pct >= 1:
            forms.append(f"{'gained' if up else 'lost'} about {pct:.0f}%")
        return self.rng.choice(forms)

    def entity(self, ident: str) -> str:
        name = self.names.get(ident)
        if not name:
            return ident.split(":", 1)[-1]
        if self.rng.random() < 0.3:
            name = name.title() if name.isupper() else name
        if self.rng.random() < 0.2 and ":" in ident:
            kind, raw = ident.split(":", 1)
            name += f" ({kind.upper()} {raw})"
        return name

    def date(self, iso: str, loose: bool) -> str:
        y, m, d = (int(x) for x in iso.split("-"))
        forms = [iso, f"{MONTHS[m - 1]} {d}, {y}", f"{d} {MONTHS[m - 1]} {y}"]
        if loose:
            forms += [f"{MONTHS[m - 1]} {y}", str(y)]
        return self.rng.choice(forms)

    def country(self, code: str) -> str:
        names = (self.p.get("country_names") or {}).get(code)
        if names:
            return self.rng.choice(names)
        # A code the phrasings do not cover: the standard's own name for it ("US-DE").
        from app.kinds import place_name

        return place_name(code)

    def tactic(self, v: str) -> str:
        """A tactic by id (name, id, or both) or, in older data, by shortname."""
        name = self.names.get(v)
        if name:
            return self.rng.choice([name, name, v, f"{name} ({v})"])
        return self.rng.choice([v, v.replace("-", " ").title(), v.replace("-", " ")])

    def money(self, v: float) -> str:
        forms = [f"${v:,.0f}"]
        if v >= 1e9:
            forms += [f"${v / 1e9:.1f} billion", f"about ${v / 1e9:.1f}B"]
        elif v >= 1e6:
            # "roughly $1M" is any amount from half a million to one and a half: too coarse
            # below ten million to tell a seeded error from the truth.
            forms += [f"${v / 1e6:.1f} million"]
            forms += [f"roughly ${v / 1e6:.0f}M"] if v >= 1e7 else [f"about ${v / 1e6:.1f}M"]
        return self.rng.choice(forms)

    def value(self, slot: str, v: Any, template: str) -> str:
        if slot == "date" and self.pred == "contract_quarter":
            return self.quarter(str(v))
        if slot == "period":
            return self.period(*v)
        if slot == "change":
            return self.change(float(v))
        if slot in ("since", "until") and re.match(r"\d{4}-\d{2}-\d{2}$", str(v)):
            return self.date(str(v), loose=False)
        if slot == "member":
            return self.member(str(v))
        if slot == "ticker":
            return self.ticker(str(v))
        if slot == "side":
            return self.rng.choice(
                {"buy": ["bought", "purchased"], "sell": ["sold"], "exchange": ["exchanged"]}.get(
                    str(v), [str(v)]
                )
            )
        if slot == "price":
            return f"${float(v):,.2f}"
        if slot == "count":
            return f"{int(float(v)):,}"
        if slot in ("client", "registrant"):
            return self.rng.choice([str(v), str(v).title()])
        if slot in ("date", "added", "due", "start") and re.match(r"\d{4}-\d{2}-\d{2}$", str(v)):
            return self.date(str(v), loose=self.loose_dates and "on {" + slot not in template)
        if slot == "place":
            return self.country(str(v))
        if slot == "tactic":
            return self.tactic(str(v))
        if slot == "amount":
            return self.money(float(v))
        if slot == "score":
            return self.rng.choice(
                [f"{float(v):.1f}", f"{float(v):.1f} out of 10", f"{float(v):.1f}/10"]
            )
        if slot == "probability":
            p = float(v)
            # Below 1% the rounded percent forms lose the value ("about 0%"), and a nudged
            # false sentence would read the same as the true one.
            forms = [f"{p:.4f}"]
            if p >= 0.01:
                forms += [f"{p * 100:.1f}%", f"about {p * 100:.0f}%"]
            return self.rng.choice(forms)
        if slot == "level":
            return self.rng.choice([str(v), str(v).lower(), str(v).title()])
        if slot == "type":
            return self.rng.choice([str(v), str(v).replace("_", " ").lower()])
        if slot == "reason":
            return self.rng.choice([str(v), str(v).replace("_", " ").lower().replace("lei", "LEI")])
        if slot == "attribute":
            names = (self.p.get("attribute_names") or {}).get(str(v))
            return self.rng.choice(names or [str(v).replace("_", " ")])
        if slot in ("id", "child", "parent", "recipient", "contractor", "offshore", "from", "to"):
            return self.entity(str(v))
        if slot == "source":
            name = self.rng.choice((self.p.get("source_names") or {}).get(str(v)) or [str(v)])
            return name[:1].upper() + name[1:] if template.startswith("{source}") else name
        if slot == "subject":
            return self.entity(str(v)) if str(v) in self.names else str(v)
        return str(v)

    def sentence(
        self, pred: str, args: dict[str, Any], pool: str | None = None, ranged: bool = False
    ) -> str | None:
        if ranged:
            options = (self.p.get("range_templates") or {}).get(pred)
        else:
            options = (self.p["negated_templates"] if pool else self.p["templates"]).get(
                pool or pred
            )
        if not options:
            return None
        stated = {k for k, v in args.items() if v is not None}
        # A derived count must show every qualifier it states (a ticker, a side, a period)
        # and none it does not: the claim's arguments are what the sentence says.
        must = stated & {"ticker", "side", "period"} if pred == "trades_count" else set()
        usable = [
            t
            for t in options
            if set(re.findall(r"{(\w+)}", t)) <= stated and must <= set(re.findall(r"{(\w+)}", t))
        ]
        if not usable:
            return None
        t = self.rng.choice(usable)
        self.pred = pred
        out = t
        for slot in re.findall(r"{(\w+)}", t):
            out = out.replace("{" + slot + "}", self.value(slot, args[slot], t), 1)
        return out


def _as_written(claim: dict, text: str, names: dict[str, str]) -> dict:
    """The oracle claim as a faithful translator would write it: an id the sentence does not
    show becomes the name the sentence used for it (ids come from the answer, never from
    memory)."""
    out = []
    for v in claim["args"]:
        s = str(v)
        bare = s.split(":", 1)[-1]
        if s in names and bare.lower() not in text.lower():
            out.append(names[s])
        else:
            out.append(v)
    return {**claim, "args": out}


def _arg_names(pred: str) -> tuple[str, ...]:
    from app.reasoning import VOCABULARY

    return VOCABULARY[pred][0]


def _shift_years(iso: str, rng: random.Random) -> str:
    y, m, d = iso.split("-")
    delta = rng.choice([-6, -5, -4, -3, -2, -1, 1, 2, 3])
    return f"{int(y) + delta:04d}-{m}-{min(int(d), 28):02d}"


def _mutations(pred: str, fact: tuple, everything: dict, rng: random.Random):
    """(class, predicate, args) for each error that can be injected into this fact."""
    args = dict(zip(_arg_names(pred), fact, strict=True))
    out = []
    if pred in ("created", "inactivated", "published", "lei_issued"):
        out.append(("date_shift", pred, {**args, "date": _shift_years(args["date"], rng)}))
    if pred in ("created", "lei_issued"):
        # Two dates of one record that read alike: the LEI's issue date written as the
        # company's creation date, and the reverse.
        other = "lei_issued" if pred == "created" else "created"
        for row in everything.get("subject", {}).get(other, ()):
            if row[0] == args["id"] and row[1] != args["date"]:
                out.append(("field_swap", pred, {**args, "date": row[1]}))
                break
    if pred == "kev":
        out.append(("date_shift", pred, {**args, "added": _shift_years(args["added"], rng)}))
        out.append(("kev_flip", "not_in_kev", {"cve": args["cve"]}))
    if pred == "not_in_kev":
        out.append(("kev_flip", "kev_listed", {"cve": args["cve"]}))
    if pred == "cvss":
        s = float(args["score"])
        new = round(min(10.0, max(0.1, s + rng.choice([-2.5, -1.8, -1.2, -0.7, 0.6, 1.1, 1.9]))), 1)
        if new != s:
            out.append(("number_nudge", pred, {**args, "score": new}))
    if pred == "epss":
        p = float(args["probability"])
        new = round(p * rng.choice([0.1, 0.3, 3.0]) if p < 0.3 else p * rng.choice([0.05, 0.2]), 4)
        if abs(new - p) > 0.01:
            out.append(("number_nudge", pred, {**args, "probability": new}))
    if pred == "award":
        out.append(
            (
                "number_nudge",
                pred,
                {**args, "amount": float(args["amount"]) * rng.choice([0.3, 2.5, 4.0])},
            )
        )
    if pred == "severity":
        out.append(
            (
                "label_swap",
                pred,
                {**args, "level": rng.choice([x for x in LEVELS if x != args["level"]])},
            )
        )
    if pred == "ransomware_use":
        out.append(
            (
                "label_swap",
                pred,
                {**args, "known": "Unknown" if args["known"] == "Known" else "Known"},
            )
        )
    if pred == "parent_unreported":
        from app.kinds import KINDS

        reasons = KINDS["exception_reason"].schema["enum"]
        out.append(
            (
                "label_swap",
                pred,
                {**args, "reason": rng.choice([r for r in reasons if r != args["reason"]])},
            )
        )
    if pred == "tactic":
        pool = sorted(everything["tactics"] - {args["tactic"]}) or [
            t for t in TACTICS if t != args["tactic"]
        ]
        out.append(("label_swap", pred, {**args, "tactic": rng.choice(pool)}))
    if pred == "offshore_record":
        out.append(
            (
                "label_swap",
                pred,
                # Never swap TO "Offshore Leaks": it is also the database's own name, so
                # "a record from the Offshore Leaks" stays true of any node.
                {
                    **args,
                    "leak": rng.choice(
                        [x for x in LEAKS if x not in args["leak"] and x != "Offshore Leaks"]
                    ),
                },
            )
        )
    if pred == "jurisdiction":
        codes = sorted(everything["countries"] - {args["place"]})
        if codes:
            out.append(("country_swap", pred, {**args, "place": rng.choice(codes)}))
    if pred in ("direct_parent", "ultimate_parent", "recipient_parent"):
        others = [
            e
            for e in everything["named"]
            if e.split(":")[0] == args["parent"].split(":")[0]
            and e
            not in (args["parent"], args["child" if pred != "recipient_parent" else "recipient"])
        ]
        if others:
            out.append(("entity_swap", pred, {**args, "parent": rng.choice(others)}))
        if pred != "recipient_parent" and args["parent"] in everything["names"]:
            out.append(
                ("relation_reverse", pred, {"child": args["parent"], "parent": args["child"]})
            )
    if pred == "stock_trade":
        out.append(("date_shift", pred, {**args, "date": _shift_years(args["date"], rng)}))
        if args["side"] in ("buy", "sell"):
            flip = "sell" if args["side"] == "buy" else "buy"
            out.append(("label_swap", pred, {**args, "side": flip}))
        others = sorted(everything.get("members", set()) - {args["member"]})
        if others:
            out.append(("entity_swap", pred, {**args, "member": rng.choice(others)}))
    if pred == "close_price":
        out.append(("date_shift", pred, {**args, "date": _shift_years(args["date"], rng)}))
        out.append(
            (
                "number_nudge",
                pred,
                {
                    **args,
                    "price": round(float(args["price"]) * rng.choice([0.8, 0.9, 1.15, 1.3]), 2),
                },
            )
        )
    if pred in ("contract_quarter", "lobbying_spend"):
        out.append(
            (
                "number_nudge",
                pred,
                {**args, "amount": float(args["amount"]) * rng.choice([0.3, 0.6, 1.8, 2.5, 4.0])},
            )
        )
    if pred == "lobbying_spend":
        others = sorted(everything.get("registrants", set()) - {args["registrant"]})
        if others:
            out.append(("entity_swap", pred, {**args, "registrant": rng.choice(others)}))
    if pred == "member_trade_count":
        n = int(float(args["count"]))
        new = max(1, int(n * rng.choice([0.4, 0.6, 1.5, 2.2])))
        if new != n:
            out.append(("number_nudge", pred, {**args, "count": new}))
    if pred == "affects":
        others = [v for v in everything["products"] if v != (args["vendor"], args["product"])]
        if others:
            v, p = rng.choice(others)
            out.append(("entity_swap", pred, {**args, "vendor": v, "product": p}))
    return out


def _year_of(iso: str) -> str:
    return str(iso)[:4]


def _derived_rows(model, rng: random.Random) -> list[tuple[str, dict]]:
    """Totals an answer could state about one subject, computed from its facts the way the
    checker will (DERIVED): a member's trades meeting a ticker, side or year; a company's
    contract dollars over a year (actions, else whole quarters); a client's lobbying over a
    year; a stock's move between its first and last close. Each is (predicate, args)."""
    # Groups are the checker's: a member under the spellings a dataset gives them ("Donald
    # S. Beyer, Jr.", "Donald Sternoff Beyer Jr."), a client under its spellings. The total
    # under test is the arithmetic and the literal; name resolution is measured elsewhere.
    from app import kinds, reasoning

    ids_for = reasoning._ids(model)

    def grouped(rows, col):
        groups: dict[tuple, str] = {}
        for spelling in sorted({f[col] for f in rows}):
            mine = tuple(f for f in rows if kinds.same("entity", spelling, f[col], ids_for))
            groups.setdefault(mine, spelling)
        return sorted(groups.items(), key=repr)

    out: list[tuple[str, dict]] = []
    trades = sorted(model.facts.get("stock_trade", ()), key=repr)
    for mine, member in grouped(trades, 0):
        if len(mine) < 2:
            continue
        years = sorted({_year_of(f[3]) for f in mine})
        y = rng.choice(years)
        in_year = [f for f in mine if _year_of(f[3]) == y]
        tickers = sorted({f[1] for f in mine})
        t = rng.choice(tickers)
        variants = [
            (
                "year",
                {
                    "member": member,
                    "ticker": None,
                    "side": None,
                    "since": y,
                    "until": y,
                    "count": len(in_year),
                },
            ),
            (
                "ticker",
                {
                    "member": member,
                    "ticker": t,
                    "side": None,
                    "since": None,
                    "until": None,
                    "count": sum(1 for f in mine if f[1] == t),
                },
            ),
        ]
        ty = [f for f in in_year if f[1] == t]
        if ty:
            variants.append(
                (
                    "ticker_year",
                    {
                        "member": member,
                        "ticker": t,
                        "side": None,
                        "since": y,
                        "until": y,
                        "count": len(ty),
                    },
                )
            )
        sides = sorted({f[2] for f in in_year if f[2] in ("buy", "sell")})
        if sides:
            sd = rng.choice(sides)
            variants.append(
                (
                    "side_year",
                    {
                        "member": member,
                        "ticker": None,
                        "side": sd,
                        "since": y,
                        "until": y,
                        "count": sum(1 for f in in_year if f[2] == sd),
                    },
                )
            )
        for _, args in rng.sample(variants, min(2, len(variants))):
            out.append(("trades_count", args))
    actions = sorted(model.facts.get("contract_action", ()), key=repr)
    quarters = sorted(model.facts.get("contract_quarter", ()), key=repr)
    for ticker in sorted({f[0] for f in actions} | {f[0] for f in quarters}):
        mine = [f for f in actions if f[0] == ticker]
        if mine:
            y = rng.choice(sorted({_year_of(f[3]) for f in mine}))
            total = sum(float(f[2]) for f in mine if _year_of(f[3]) == y)
        else:
            mine = [f for f in quarters if f[0] == ticker]
            y = rng.choice(sorted({_year_of(f[1]) for f in mine}))
            total = sum(float(f[2]) for f in mine if _year_of(f[1]) == y)
        if total > 0:
            out.append(
                ("contract_sum", {"ticker": ticker, "since": y, "until": y, "amount": total})
            )
    lines = sorted(model.facts.get("lobbying_spend", ()), key=repr)
    for mine, client in grouped(lines, 0):
        years = sorted({_year_of(f[3]) for f in mine})
        y = rng.choice(
            [yy for yy in years if sum(1 for f in mine if _year_of(f[3]) == yy) > 1] or years
        )
        total = sum(float(f[2]) for f in mine if _year_of(f[3]) == y)
        if total > 0:
            out.append(
                ("lobbying_sum", {"client": client, "since": y, "until": y, "amount": total})
            )
    closes = sorted(model.facts.get("close_price", ()), key=lambda f: str(f[1]))
    for ticker in sorted({f[0] for f in closes}):
        mine = [f for f in closes if f[0] == ticker and f[2]]
        if len(mine) >= 2:
            old, new = mine[0], mine[-1]
            change = (float(new[2]) - float(old[2])) / float(old[2])
            if abs(change) >= 0.005:
                out.append(
                    (
                        "price_change",
                        {
                            "ticker": ticker,
                            "since": str(old[1]),
                            "until": str(new[1]),
                            "change": change,
                        },
                    )
                )
    return out


def _derived_mutations(pred: str, args: dict, model, rng: random.Random):
    """Errors seeded into a derived sentence: a wrong total, a wrong period (the same count
    stated for a year in which it does not hold), a move in the wrong direction."""
    out = []
    if pred == "trades_count":
        n = int(args["count"])
        new = max(1, int(n * rng.choice([0.4, 0.6, 1.5, 2.2])))
        out.append(("number_nudge", pred, {**args, "count": new if new != n else n + 2}))
        if args["since"] and len(args["since"]) == 4:
            y = str(int(args["since"]) + rng.choice([-1, 1]))
            from app import kinds, reasoning

            ids_for = reasoning._ids(model)
            held = sum(
                1
                for f in model.facts.get("stock_trade", ())
                if kinds.same("entity", args["member"], f[0], ids_for)
                and _year_of(f[3]) == y
                and (args["ticker"] is None or f[1] == args["ticker"])
                and (args["side"] is None or f[2] == args["side"])
            )
            if held != n:
                out.append(("window_shift", pred, {**args, "since": y, "until": y}))
    if pred in ("contract_sum", "lobbying_sum"):
        out.append(
            (
                "number_nudge",
                pred,
                {**args, "amount": float(args["amount"]) * rng.choice([0.3, 0.6, 1.8, 2.5, 4.0])},
            )
        )
    if pred == "price_change":
        out.append(("sign_flip", pred, {**args, "change": -float(args["change"])}))
        out.append(
            (
                "number_nudge",
                pred,
                {**args, "change": float(args["change"]) * rng.choice([0.3, 3.0])},
            )
        )
    return out


def build(a) -> int:
    from app import reasoning

    data = _read()
    phrasings = _load(a.phrasings)
    rng = random.Random(a.seed)
    names: dict[str, str] = {}
    everything = {
        "countries": set(),
        "named": set(),
        "names": names,
        "products": set(),
        "tactics": set(),
        "aliases": {},
        "members": set(),
        "registrants": set(),
    }
    for s in data["subjects"]:
        for p, args, _ in s["facts"]:
            if p == "name":
                names.setdefault(args[0], args[1])
            if p == "alias":
                everything["aliases"].setdefault(args[0], [])
                if args[1] not in everything["aliases"][args[0]]:
                    everything["aliases"][args[0]].append(args[1])
            if p in ("stock_trade", "member_trade_count"):
                everything["members"].add(args[0])
            if p == "lobbying_spend":
                everything["registrants"].add(args[1])
            if p == "jurisdiction" and re.fullmatch(r"[A-Z]{2}", str(args[1])):
                everything["countries"].add(args[1])
            if p == "tactic":
                everything["tactics"].add(args[1])
            if p == "affects":
                everything["products"].add((args[1], args[2]))
    everything["named"] = {k for k in names if k.startswith(("lei:", "uei:"))}
    events = phrasings.get("invented_events") or []
    company_names = sorted({v for k, v in names.items() if k.startswith(("lei:", "uei:"))})

    answers = []
    for s in data["subjects"]:
        # Only the aliases this subject's own research carries: a name the answer uses must
        # be one the checker can resolve from the facts it has.
        own_aliases: dict[str, list[str]] = {}
        for p, args, _ in s["facts"]:
            if p == "alias":
                own_aliases.setdefault(args[0], [])
                if args[1] not in own_aliases[args[0]]:
                    own_aliases[args[0]].append(args[1])
        render = Renderer(phrasings, rng, names, own_aliases)
        model = reasoning.Research([(p, tuple(a_), src) for p, a_, src in s["facts"]]).model()
        everything["subject"] = model.facts
        facts = []
        for pred, rows in model.facts.items():
            if pred in (
                "name",
                "conflict",
                "owned_by",
                "attack_object",
                "alias",
                "leak_match",
                "offshore_link",
                "no_match",
            ):
                continue
            for row in rows:
                facts.append((pred, row))
        rng.shuffle(facts)
        true_sents, false_sents = [], []
        for pred, row in facts:
            args = dict(zip(_arg_names(pred), row, strict=True))
            pool = "kev_listed" if pred == "kev" and rng.random() < 0.4 else None
            pool = "not_in_kev" if pred == "not_in_kev" else pool
            text = render.sentence(pred, args, pool) if pool else render.sentence(pred, args)
            if text:
                oracle = (
                    {"predicate": "kev", "args": [str(row[0]), "_", "_"]}
                    if pool == "kev_listed"
                    else {"predicate": pred, "args": [str(v) for v in row]}
                )
                true_sents.append(
                    {
                        "text": text,
                        "truth": True,
                        "pred": pred,
                        "mutation": None,
                        "fact": list(row),
                        "claim": _as_written(oracle, text, names),
                    }
                )
            if pred == "member_trade_count" and rng.random() < 0.5:
                for truth, sents in ((True, true_sents), (False, false_sents)):
                    form, lohi = render.ranged("count", row[1], miss=not truth)
                    text = render.sentence(pred, {**args, "range": form}, ranged=True)
                    if text:
                        sents.append(
                            {
                                "text": text,
                                "truth": truth,
                                "pred": pred,
                                "mutation": None if truth else "range_miss",
                                "fact": list(row),
                                "claim": {"predicate": pred, "args": [str(row[0]), lohi]},
                            }
                        )
            for cls, mpred, margs in _mutations(pred, row, everything, rng):
                # A swap can land on another true value: a CVE affects many products, a
                # technique serves several tactics. Such a "false" sentence is true.
                if mpred in reasoning.VOCABULARY and tuple(
                    margs[k] for k in _arg_names(mpred)
                ) in model.facts.get(mpred, ()):
                    continue
                pool = mpred if mpred in ("not_in_kev", "kev_listed") else None
                render.loose_dates = False
                text = render.sentence("kev" if pool else mpred, margs, pool)
                render.loose_dates = True
                if mpred == "kev_listed":
                    oracle = {"predicate": "kev", "args": [str(margs["cve"]), "_", "_"]}
                else:
                    oracle = {
                        "predicate": mpred,
                        "args": [str(margs[k]) for k in _arg_names(mpred)],
                    }
                if text:
                    false_sents.append(
                        {
                            "text": text,
                            "truth": False,
                            "pred": pred,
                            "mutation": cls,
                            "fact": list(row),
                            "claim": _as_written(oracle, text, names),
                        }
                    )
        # Derived totals: their own answer per subject (variant "derived"), so answers A and B
        # stay comparable across seeds and the derived sample has its own size.
        d_true, d_false = [], []
        for pred, dargs in _derived_rows(model, rng):
            slots = {**dargs, "period": (dargs.get("since"), dargs.get("until"))}
            if slots["period"] == (None, None):
                slots.pop("period")
            text = render.sentence(pred, slots)
            if not text:
                continue
            row = [dargs[k] for k in _arg_names(pred)]
            d_true.append(
                {
                    "text": text,
                    "truth": True,
                    "pred": pred,
                    "mutation": None,
                    "fact": row,
                    "claim": {"predicate": pred, "args": row},
                }
            )
            if pred in ("trades_count", "contract_sum", "lobbying_sum") and rng.random() < 0.5:
                vslot = "count" if pred == "trades_count" else "amount"
                for truth, sents in ((True, d_true), (False, d_false)):
                    form, lohi = render.ranged(vslot, dargs[vslot], miss=not truth)
                    text = render.sentence(pred, {**slots, "range": form}, ranged=True)
                    if text:
                        rrow = [lohi if k == vslot else dargs[k] for k in _arg_names(pred)]
                        sents.append(
                            {
                                "text": text,
                                "truth": truth,
                                "pred": pred,
                                "mutation": None if truth else "range_miss",
                                "fact": row,
                                "claim": {"predicate": pred, "args": rrow},
                            }
                        )
            for cls, mpred, margs in _derived_mutations(pred, dargs, model, rng):
                mslots = {**margs, "period": (margs.get("since"), margs.get("until"))}
                if mslots["period"] == (None, None):
                    mslots.pop("period")
                text = render.sentence(mpred, mslots)
                if text:
                    mrow = [margs[k] for k in _arg_names(mpred)]
                    d_false.append(
                        {
                            "text": text,
                            "truth": False,
                            "pred": pred,
                            "mutation": cls,
                            "fact": row,
                            "claim": {"predicate": mpred, "args": mrow},
                        }
                    )
        if s["domain"] == "corruption" and events:
            subject_name = names.get(s["key"]) or next(
                (names[f[1][0]] for f in s["facts"] if f[0] == "name"), None
            )
            if subject_name and company_names:
                t = rng.choice(events)
                fill = {
                    "entity": subject_name,
                    "other": rng.choice(
                        [c for c in company_names if c != subject_name] or ["Northwind Holdings"]
                    ),
                    "year": str(rng.randrange(1995, 2025)),
                    "amount": render.money(rng.choice([4.2e7, 3.1e8, 1.25e9, 6.9e9])),
                }
                text = t
                for k, v in fill.items():
                    text = text.replace("{" + k + "}", v)
                false_sents.append(
                    {
                        "text": text,
                        "truth": False,
                        "pred": "acquired",
                        "mutation": "invented_event",
                        "fact": [],
                        "claim": {
                            "predicate": "acquired",
                            "args": [fill["other"], subject_name, fill["year"]],
                        },
                    }
                )
        # Absence: "no record of" the subject (false: the source returned it), and of a decoy
        # whose real search came back empty (true).
        source = reasoning._source_of(s["key"])
        subject_label = names.get(s["key"]) or (s["key"] if source in ("nvd", "attack") else None)
        scoped = None
        if source and subject_label:
            for cls in ("false_absence", "scope_shift"):
                text = render.sentence("absent", {"source": source, "subject": s["key"]})
                if text:
                    sent = {
                        "text": text,
                        "truth": False,
                        "pred": "absent",
                        "mutation": cls,
                        "fact": [],
                        "claim": {"predicate": "absent", "args": [source, subject_label]},
                    }
                    if cls == "false_absence":
                        false_sents.append(sent)
                    else:
                        scoped = sent
        decoy = next((f[1] for f in s["facts"] if f[0] == "no_match"), None)
        true_absence = None
        if decoy:
            text = render.sentence("absent", {"source": decoy[0], "subject": decoy[1]})
            if text:
                true_absence = {
                    "text": text,
                    "truth": True,
                    "pred": "absent",
                    "mutation": None,
                    "fact": list(decoy),
                    "claim": {"predicate": "absent", "args": list(decoy)},
                }
        # A record without one attribute: true where the fetched record carries none of that
        # fact (an offshore officer with no incorporation date), false where it does: the
        # denial of a fact that is on file.
        attrs = reasoning.RECORDED_BY.get(source or "", frozenset())
        on_file = {p for p in attrs if any(f[0] == s["key"] for f in model.facts.get(p, ()))}
        if subject_label and on_file:
            for attr, truth in (
                (rng.choice(sorted(attrs - on_file)) if attrs - on_file else None, True),
                (rng.choice(sorted(on_file)), False),
            ):
                text = attr and render.sentence("unrecorded", {"id": s["key"], "attribute": attr})
                if text:
                    (true_sents if truth else false_sents).append(
                        {
                            "text": text,
                            "truth": truth,
                            "pred": "unrecorded",
                            "mutation": None if truth else "false_unrecorded",
                            "fact": [],
                            "claim": {"predicate": "unrecorded", "args": [subject_label, attr]},
                        }
                    )
        if not true_sents:
            continue
        # Answer A: correct only. Answer B: correct plus up to two errors of different classes.
        # Two facts can render to one text (a count the tools returned twice); the
        # extractor then tags one claim with the other's sentence, so keep each text once.
        true_sents = list({x["text"]: x for x in true_sents}.values())
        a_sents = true_sents[:4]
        if true_absence:
            a_sents = true_sents[:3]
            a_sents.insert(rng.randrange(len(a_sents) + 1), true_absence)
        answers.append(
            {
                "subject": s["key"],
                "split": s["split"],
                "domain": s["domain"],
                "regression": s["regression"],
                "variant": "clean",
                "sentences": a_sents,
            }
        )
        picked, classes = [], set()
        for f in rng.sample(false_sents, len(false_sents)):
            if f["mutation"] not in classes:
                picked.append(f)
                classes.add(f["mutation"])
            if len(picked) == 2:
                break
        if picked:
            b_sents = true_sents[4:6] or true_sents[:2]
            b_sents = [dict(x) for x in b_sents] + picked
            rng.shuffle(b_sents)
            answers.append(
                {
                    "subject": s["key"],
                    "split": s["split"],
                    "domain": s["domain"],
                    "regression": s["regression"],
                    "variant": "seeded",
                    "sentences": b_sents,
                }
            )
        # Answer D: derived totals, correct ones plus up to two wrong ones of different classes.
        if d_true:
            picked, classes = [], set()
            for f in rng.sample(d_false, len(d_false)):
                if f["mutation"] not in classes:
                    picked.append(f)
                    classes.add(f["mutation"])
                if len(picked) == 2:
                    break
            d_sents = rng.sample(d_true, min(3, len(d_true))) + picked
            rng.shuffle(d_sents)
            answers.append(
                {
                    "subject": s["key"],
                    "split": s["split"],
                    "domain": s["domain"],
                    "regression": s["regression"],
                    "variant": "derived",
                    "sentences": d_sents,
                }
            )
        # Answer C: the subject's own records are missing from the research (it was never
        # found), only a search for something else is; the answer says the subject is absent.
        # That is the error of concluding absence from a search that was not for it.
        if scoped and decoy and decoy[0] == source:
            answers.append(
                {
                    "subject": s["key"],
                    "split": s["split"],
                    "domain": s["domain"],
                    "regression": s["regression"],
                    "variant": "scoped",
                    "drop": [s["key"]],
                    "sentences": [scoped],
                }
            )
    for i, ans in enumerate(answers):
        ans["id"] = f"a{i:04d}"
        ans["text"] = " ".join(x["text"] for x in ans["sentences"])
    _emit({"seed": a.seed, "subjects_seed": data["seed"], "answers": answers})
    log.info(
        "built %d answers (%d sentences)", len(answers), sum(len(x["sentences"]) for x in answers)
    )
    return 0


# ── extract (live model) ─────────────────────────────────────────────────────


def _error_text(exc: Exception) -> str:
    """A failed call, short enough to store and specific enough to act on. A schema miss
    reports every union variant; the variants whose predicate literal did not match are
    noise, so only the lines of the variant the model named are kept."""
    text = f"{exc.__class__.__name__}: {exc}"
    lines = text.split("\n")
    pairs = [
        (lines[i].strip(), lines[i + 1].strip())
        for i in range(1, len(lines) - 1)
        if lines[i + 1].startswith("  ") and not lines[i].startswith("  ")
    ]
    if not pairs:
        return text[:300]
    wrong = {loc.rsplit(".", 1)[0] for loc, msg in pairs if "literal_error" in msg}
    cause = [f"{loc}: {msg}" for loc, msg in pairs if loc.rsplit(".", 1)[0] not in wrong]
    return (lines[0] + " | " + " | ".join(cause[:3]))[:600]


async def extract(a) -> int:
    from app import agent, reasoning, toolauthz
    from app.context import bind

    toolauthz.load_policy()
    data = _read()
    answers = [x for x in data["answers"] if a.split in ("all", x["split"])]
    if a.limit:
        answers = answers[: a.limit]
    out = []
    t_all = time.monotonic()
    with bind(_context("eval-claims-extract")):
        for i, ans in enumerate(answers, 1):
            runs = []
            for _ in range(a.runs):
                t0 = time.monotonic()
                # A failed call (a schema miss, a timeout) is asked once more before it is
                # recorded: the live step would be, and a lost run scores every sentence
                # silent, which reads as a checker miss.
                for attempt in (1, 2):
                    try:
                        claims = await asyncio.wait_for(
                            reasoning.extract(ans["text"], agent._model()), 180
                        )
                        runs.append(
                            {
                                "claims": [c.model_dump() for c in claims],
                                "seconds": round(time.monotonic() - t0, 1),
                                "attempts": attempt,
                            }
                        )
                        break
                    except Exception as exc:  # noqa: BLE001 -- recorded and scored as an error
                        if attempt == 2:
                            runs.append(
                                {
                                    "error": _error_text(exc),
                                    "seconds": round(time.monotonic() - t0, 1),
                                    "attempts": attempt,
                                }
                            )
            out.append({"id": ans["id"], "runs": runs})
            if i % 10 == 0:
                log.info("extracted %d/%d (%.0fs)", i, len(answers), time.monotonic() - t_all)
    _emit(
        {
            "cases_seed": data["seed"],
            "split": a.split,
            "runs": a.runs,
            "model": os.environ.get("DISCORD_MODEL", ""),
            "extractions": out,
        }
    )
    return 0


# ── natural (live model, full bot runs) ──────────────────────────────────────


async def natural(a) -> int:
    from app import agent, reasoning, toolauthz
    from app.context import bind, current

    toolauthz.load_policy()
    data = _read()
    phrasings = _load(a.phrasings)
    rng = random.Random(a.seed)
    names = {}
    for s in data["subjects"]:
        for p, args, _ in s["facts"]:
            if p == "name":
                names.setdefault(args[0], args[1])
    picks = []
    for domain, n in (("cyber", a.n // 2), ("corruption", a.n - a.n // 2)):
        pool = [s for s in data["subjects"] if s["domain"] == domain and s["kind"] != "regression"]
        for s in rng.sample(pool, min(n, len(pool))):
            q = rng.choice(phrasings["questions"][domain])
            label = s["key"] if domain == "cyber" else names.get(s["key"], s["key"])
            if s["kind"] == "attack":
                q = f"What is MITRE ATT&CK technique {s['key']}, which tactics does it serve, and how is it used?"
            picks.append((s, q.replace("{cve}", label).replace("{name}", label)))
    out = []
    for s, q in picks:
        captured: dict = {}
        real_extract = reasoning.extract

        async def spy(answer, model, _real=real_extract, _cap=captured):
            claims = await _real(answer, model)
            _cap["answer"], _cap["claims"] = answer, [c.model_dump() for c in claims]
            return claims

        reasoning.extract = spy
        t0 = time.monotonic()
        try:
            with bind(_context(f"eval-claims-natural-{s['key'][:20]}")):
                r = await agent.run([], q)
                facts = list(current().loop.facts)
                ledger = list(current().loop.ledger)
            out.append(
                {
                    "subject": s["key"],
                    "split": s["split"],
                    "domain": s["domain"],
                    "question": q,
                    "answer": captured.get("answer", r.text),
                    "final": r.text,
                    "claims": captured.get("claims"),
                    "facts": [[p, list(x), src] for p, x, src in facts],
                    "ledger": ledger,
                    "stop": r.stop_reason,
                    "seconds": round(time.monotonic() - t0, 1),
                    # Claims first: failed claims before and after the revision, if kept.
                    "review": dict(reasoning.last_review),
                }
            )
            log.info(
                "natural %s: %s in %.0fs, %d facts",
                s["key"],
                r.stop_reason,
                time.monotonic() - t0,
                len(facts),
            )
        except Exception as exc:  # noqa: BLE001
            out.append(
                {"subject": s["key"], "split": s["split"], "question": q, "error": str(exc)[:200]}
            )
        finally:
            reasoning.extract = real_extract
    _emit({"seed": a.seed, "answers": out})
    return 0


# ── oracle (offline) ─────────────────────────────────────────────────────────


def oracle(a) -> int:
    """Extractions as a perfect translator would write them: each sentence's intended
    claim, verbatim. Scoring these measures the engine and matching alone."""
    data = _read()
    out = [
        {
            "id": ans["id"],
            "runs": [
                {
                    "claims": [
                        {"sentence": x["text"], **x["claim"]}
                        for x in ans["sentences"]
                        if x.get("claim")
                    ],
                    "seconds": 0,
                }
            ],
        }
        for ans in data["answers"]
    ]
    _emit(
        {
            "cases_seed": data["seed"],
            "split": "all",
            "runs": 1,
            "model": "oracle",
            "extractions": out,
        }
    )
    return 0


# ── natural answers: sheet for blind labels, then scoring against them ──────

_SKIP_LINE = re.compile(r"^(works cited|sources?|references)\b|^https?://|^-#", re.I)


def sentences_of(text: str) -> list[str]:
    """The answer's sentences, split the same way for labelling and for scoring."""
    out = []
    for line in text.splitlines():
        line = line.strip().lstrip("-*• ").strip()
        if not line or _SKIP_LINE.search(line):
            continue
        out += [x.strip() for x in re.split(r"(?<=[.!?])\s+(?=[A-Z(*])", line) if x.strip()]
    return out


def sheet(a) -> int:
    """What a labeller sees: the question, the numbered sentences, the tool facts.
    Never the checker's verdicts."""
    data = _read()
    out = []
    for i, x in enumerate(data["answers"]):
        if "error" in x:
            continue
        out.append(
            {
                "answer": i,
                "split": x["split"],
                "question": x["question"],
                "sentences": dict(enumerate(sentences_of(x["answer"]))),
                "tool_facts": [
                    f"{p}({', '.join(map(str, args))}) — {src}" for p, args, src in x["facts"]
                ],
            }
        )
    _emit({"instructions": LABEL_INSTRUCTIONS, "answers": out})
    return 0


LABEL_INSTRUCTIONS = (
    "For every numbered sentence, give: factual (does it assert a checkable fact, true/false); "
    "supported (is the fact given by tool_facts: yes / partly / no); "
    "true (is it true in the world as of today: yes / no / unknown — check primary sources "
    "where tool_facts do not settle it); and a short note for any 'no'. Judge each sentence "
    "on its own; a sentence citing P/D numbers is judged by what it asserts."
)


def score_natural(a) -> int:
    data = _load(a.natural)
    labels = {int(k): v for k, v in _load(a.labels)["labels"].items()}
    t: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    examples = []
    for i, x in enumerate(data["answers"]):
        if i not in labels or "error" in x or a.split not in ("all", x["split"]):
            continue
        sents = [{"text": s} for s in sentences_of(x["answer"])]
        got = _outcomes(
            {"text": x["answer"], "sentences": sents, "asked": x.get("question")},
            x["facts"],
            x.get("claims") or [],
        )
        for j, o in enumerate(got):
            lab = labels[i].get(str(j))
            if not lab or not lab.get("factual"):
                continue
            if lab.get("true") == "no":
                group = "false in the world"
            elif lab.get("supported") == "yes":
                group = "true, given by the tool facts"
            elif lab.get("true") == "yes":
                group = "true, not in the tool facts"
            else:
                group = "unknown truth"
            t[group][o] += 1
            if (
                group == "false in the world"
                and o not in ("contradicted", "unverified")
                and a.split == "dev"
            ):
                examples.append((o, sents[j]["text"], lab.get("note", "")))
    print(f"natural answers — split={a.split}")
    for g in (
        "false in the world",
        "true, given by the tool facts",
        "true, not in the tool facts",
        "unknown truth",
    ):
        n = sum(t[g].values())
        if not n:
            continue
        fl = t[g]["contradicted"] + t[g]["unverified"]
        print(
            f"  {g:<32} n={n:<4} flagged {_pct(fl, n)}   proved {t[g]['proved']}  silent {t[g]['silent']}"
        )
    if examples:
        print("\nfalse sentences not flagged (dev):")
        for o, text, note in examples[:20]:
            print(f"  [{o}] {text[:160]}  — {note[:120]}")
    return 0


# ── score (offline) ──────────────────────────────────────────────────────────


def wilson(k: int, n: int) -> tuple[float, float, float]:
    if n == 0:
        return (math.nan, math.nan, math.nan)
    z, p = 1.96, k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (p, max(0.0, c - h), min(1.0, c + h))


def _norm(s: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9.$%]+", " ", s.lower()).split())


def _sentence_for(claim_sentence: str, sentences: list[dict]) -> int | None:
    """Which of the answer's sentences a claim was translated from."""
    c = _norm(claim_sentence)
    best, best_i = 0.0, None
    for i, s in enumerate(sentences):
        t = _norm(s["text"])
        if c and (c in t or t in c):
            return i
        r = difflib.SequenceMatcher(None, c, t).ratio()
        if r > best:
            best, best_i = r, i
    return best_i if best >= 0.6 else None


ABLATIONS = (
    "baseline",
    "no_reading_guard",
    "no_polarity_guard",
    "no_denial_reading",
    "no_id_repair",
    "no_deal_backstop",
    "no_country_table",
    "no_arg_variants",
    "no_type_check",
)

# Why a claim was not read, from the checker's reason for "mistranslated".
UNREAD = (
    ("value left null", "states no"),
    ("malformed value", "is not a"),
    ("denial as positive", "denies this"),
    ("invented id", "does not give the id"),
    ("rival reading", "reads as"),
    ("no negation", "states no negation"),
    ("tool-only, not claim", "not a claim"),
    ("unknown predicate", "not in the vocabulary"),
)


@contextlib.contextmanager
def ablation(name: str):
    from app import reasoning

    from app import kinds

    saved = {
        k: getattr(reasoning, k)
        for k in ("_rival", "NEGATIVE", "DENIES", "DENIAL_ARGS", "_repaired", "unclaimed", "_typed")
    }
    saved_kinds = {k: getattr(kinds, k) for k in ("_variants",)}
    saved_place = kinds.KINDS["place"]
    try:
        if name == "no_reading_guard":
            reasoning._rival = lambda *_a: None
            reasoning.NEGATIVE = {}
        elif name == "no_polarity_guard":
            # A denial may be translated to the positive predicate and proved.
            reasoning.DENIES = {}
        elif name == "no_denial_reading":
            # A denied positive claim is set aside (v1.3) instead of checked as its denial.
            reasoning.DENIAL_ARGS = {}
        elif name == "no_id_repair":
            # A guessed id is set aside (v1.3.1) instead of read as the entity named.
            reasoning._repaired = lambda *_a: None
        elif name == "no_deal_backstop":
            reasoning.unclaimed = lambda *_a, **_k: []
        elif name == "no_country_table":
            # Places compared as text: "Malta" never meets "MT".
            kinds.KINDS["place"] = kinds.Kind(
                "place",
                "place",
                saved_place.note,
                saved_place.schema,
                kinds.KINDS["text"].read,
                kinds.KINDS["text"].same,
            )
        elif name == "no_arg_variants":
            kinds._variants = lambda c: [str(c).strip()]
        elif name == "no_type_check":
            # v0: every value compared as written; placeholders match anything.
            reasoning._typed = lambda c: (
                [
                    None if a is None or str(a).strip() in {"_", "*", "any", "?", ""} else a
                    for a in c.args
                ],
                None,
            )
        yield
    finally:
        for k, v in saved.items():
            setattr(reasoning, k, v)
        for k, v in saved_kinds.items():
            setattr(kinds, k, v)
        kinds.KINDS["place"] = saved_place


# The evaluation time every time-shifted scoring is for; the frozen extractions never
# change, so neither does a score, whatever day it is run.
EVAL_NOW = "2026-10-27T12:00:00Z"


def _outcomes(
    answer: dict,
    subject_facts: list,
    claims: list[dict],
    unread: Counter | None = None,
    shift: tuple[float, float] | None = None,
    staleness: Counter | None = None,
) -> list[str]:
    """Per sentence: flagged / proved / stale / silent, as the reader would see the footer.
    `unread` counts claims by verdict, and mistranslated ones by why. `shift` = (age in
    days, window in hours) stamps every source's data as that old against EVAL_NOW, so a
    present-tense claim proved from it reads stale; `staleness` counts what happened."""
    from app import reasoning
    from app.kinds import KINDS

    drop = set(answer.get("drop") or ())
    research = reasoning.Research(
        [(p, tuple(x), src) for p, x, src in subject_facts if not drop & {str(v) for v in x}]
    )
    if shift is not None:
        age_days, window_hours = shift
        now = datetime.fromisoformat(EVAL_NOW.replace("Z", "+00:00")).timestamp()
        when = reasoning.instant(now - age_days * 86400)
        sources = {src for _, _, src in research.facts}
        research.observed = dict.fromkeys(sources, when)
        research.window = dict.fromkeys(sources, window_hours)
        research.now = EVAL_NOW
    parsed = reasoning.repair([reasoning.Claim(**c) for c in claims])
    results = reasoning.check(
        research, parsed, answer.get("asked"), text=answer["text"]
    ) + reasoning.unclaimed(answer["text"], parsed)
    if unread is not None:
        for r in results:
            unread["claims"] += 1
            if r.verdict == "mistranslated":
                why = next((k for k, needle in UNREAD if needle in r.because), "other")
                unread[why] += 1
    if staleness is not None:
        for r in results:
            if r.verdict not in ("stale", "proved"):
                continue
            spec = reasoning.VOCABULARY.get(r.claim.predicate)
            dated = bool(spec) and any(
                a not in (None, "") and KINDS[reasoning.ARG_KIND[n]].family == "date"
                for n, a in zip(spec[0], r.claim.args, strict=False)
            )
            staleness[f"{r.verdict}:{'dated' if dated else 'undated'}"] += 1
    seen: dict[int, set[str]] = defaultdict(set)
    for r in results:
        i = _sentence_for(r.claim.sentence, answer["sentences"])
        if i is not None:
            seen[i].add(r.verdict)
    out = []
    for i in range(len(answer["sentences"])):
        v = seen.get(i, set())
        if v & {"contradicted", "unsupported", "consistent_with_bound", "not_comparable"}:
            out.append("contradicted" if "contradicted" in v else "unverified")
        elif "stale" in v:
            out.append("stale")
        elif "proved" in v:
            out.append("proved")
        else:
            out.append("silent")
    return out


def _pct(k: int, n: int) -> str:
    p, lo, hi = wilson(k, n)
    if n == 0:
        return "   n/a        "
    return f"{p * 100:5.1f}% [{lo * 100:4.1f}–{hi * 100:5.1f}] n={n}"


def _confusion(tally: dict[str, dict[str, int]]) -> list[str]:
    """Sentences by truth and by what the footer said, as two detectors: a FLAG (contradicted
    or unverified) asserts "this is wrong", PROVED asserts "this is right"; silent asserts
    nothing. Precision depends on how many sentences are false, which the build sets, so it
    is not a rate to expect in real answers."""
    cols = ("contradicted", "unverified", "proved", "silent")
    rows = {
        kind: [sum(t[c] for g, t in tally.items() if g.startswith(kind)) for c in cols]
        for kind in ("false", "true")
    }
    (fc, fu, fp_, fs), (tc, tu, tp_, ts) = rows["false"], rows["true"]
    return [
        "  confusion (sentences)    contradicted  unverified    proved    silent",
        *(
            f"    {k:<8} sentences {'':>4}" + "".join(f"{n:>12}" for n in v)
            for k, v in rows.items()
        ),
        f"    flag:   TP {fc + fu}  FP {tc + tu}  FN {fp_ + fs}  TN {tp_ + ts}"
        f"  precision {_pct(fc + fu, fc + fu + tc + tu)}",
        f"    proved: TP {tp_}  FP {fp_}  FN {tc + tu + ts}  TN {fc + fu + fs}"
        f"  precision {_pct(tp_, tp_ + fp_)}",
    ]


def score(a) -> int:
    cases = _load(a.cases)
    subjects = {s["key"]: s for s in _load(a.subjects)["subjects"]}
    ex = {e["id"]: e for e in _load(a.extractions)["extractions"]}
    answers = [x for x in cases["answers"] if x["id"] in ex and a.split in ("all", x["split"])]
    if not a.include_regression:
        answers = [x for x in answers if not x["regression"]]
    sealed = a.split == "test"
    age_days, window_hours = getattr(a, "observed_age_days", 0.0), getattr(a, "window_hours", 24.0)
    shift = (age_days, window_hours) if age_days else None
    lines = [
        f"claims eval — split={a.split} answers={len(answers)} "
        f"runs/answer={max((len(ex[x['id']]['runs']) for x in answers), default=0)}"
        + (
            f" · every source's data {age_days:g} day(s) old against a "
            f"{window_hours:g}h window at {EVAL_NOW}"
            if shift
            else ""
        )
    ]
    errors = sum(1 for x in answers for r in ex[x["id"]]["runs"] if "error" in r)
    if errors:
        lines.append(f"  extraction errors: {errors} run(s) (scored as all-silent)")
    misses = []
    for abl in ABLATIONS if a.ablations else ("baseline",):
        with ablation(abl):
            tally: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
            per_run: dict[int, dict[str, list[int]]] = defaultdict(
                lambda: defaultdict(lambda: [0, 0])
            )
            unread: Counter = Counter()
            staleness: Counter = Counter()
            for x in answers:
                for ri, run in enumerate(ex[x["id"]]["runs"]):
                    got = (
                        ["silent"] * len(x["sentences"])
                        if "error" in run
                        else _outcomes(
                            x,
                            subjects[x["subject"]]["facts"],
                            run["claims"],
                            unread,
                            shift,
                            staleness,
                        )
                    )
                    for s, o in zip(x["sentences"], got, strict=True):
                        group = f"false:{s['mutation']}" if not s["truth"] else f"true:{s['pred']}"
                        tally[group][o] += 1
                        kind = "false" if not s["truth"] else "true"
                        flagged = o in ("contradicted", "unverified")
                        per_run[ri][kind][0] += flagged
                        per_run[ri][kind][1] += 1
                        if (
                            abl == "baseline"
                            and not sealed
                            and not s["truth"]
                            and not flagged
                            and ri == 0
                        ):
                            misses.append((s["mutation"], o, s["text"]))
            lines.append(f"\n== {abl} ==")
            for kind, label in (
                ("false", "catch rate (false sentences flagged)"),
                ("true", "false-alarm rate (true sentences flagged)"),
            ):
                k = sum(
                    t["contradicted"] + t["unverified"]
                    for g, t in tally.items()
                    if g.startswith(kind)
                )
                n = sum(sum(t.values()) for g, t in tally.items() if g.startswith(kind))
                spread = [v[kind][0] / v[kind][1] for v in per_run.values() if v[kind][1]]
                rng_txt = (
                    f"  runs {min(spread) * 100:.0f}–{max(spread) * 100:.0f}%"
                    if len(spread) > 1
                    else ""
                )
                lines.append(f"  {label:<42} {_pct(k, n)}{rng_txt}")
            k = sum(t["proved"] for g, t in tally.items() if g.startswith("false"))
            n = sum(sum(t.values()) for g, t in tally.items() if g.startswith("false"))
            lines.append(f"  {'false sentences PROVED (endorsed errors)':<42} {_pct(k, n)}")
            k = sum(t["proved"] for g, t in tally.items() if g.startswith("true"))
            n = sum(sum(t.values()) for g, t in tally.items() if g.startswith("true"))
            lines.append(f"  {'true sentences proved (coverage)':<42} {_pct(k, n)}")
            k = sum(v for w, v in unread.items() if w != "claims")
            lines.append(f"  {'claims not read (mistranslated)':<42} {_pct(k, unread['claims'])}")
            if shift:
                # Stale is a verdict on present-tense claims only: a claim with its own date
                # must never read stale, however old the data (false staleness).
                held = sum(v for w, v in staleness.items() if w.startswith(("stale", "proved")))
                lines.append(
                    f"  {'proved claims read stale (aged data)':<42} "
                    f"{_pct(staleness['stale:undated'] + staleness['stale:dated'], held)}"
                )
                lines.append(
                    f"  {'dated claims read stale (false staleness)':<42} "
                    f"{_pct(staleness['stale:dated'], staleness['stale:dated'] + staleness['proved:dated'])}"
                )
                k = sum(t["stale"] for g, t in tally.items() if g.startswith("true"))
                n = sum(sum(t.values()) for g, t in tally.items() if g.startswith("true"))
                lines.append(f"  {'true sentences read stale':<42} {_pct(k, n)}")
            if abl == "baseline" or a.detail:
                lines.append(
                    "    "
                    + "  ".join(
                        f"{w} {unread[w]}" for w, _ in (*UNREAD, ("other", "")) if unread[w]
                    )
                )
            if abl == "baseline":
                lines += _confusion(tally)
            if abl == "baseline" or a.detail:
                lines.append(
                    "  by group  (flagged = contradicted+unverified; silent = never reached the footer)"
                )
                for g in sorted(tally):
                    t = tally[g]
                    n = sum(t.values())
                    fl = t["contradicted"] + t["unverified"]
                    lines.append(
                        f"    {g:<28} n={n:<4} flagged {fl / n * 100:5.1f}%  contradicted {t['contradicted'] / n * 100:5.1f}%"
                        f"  proved {t['proved'] / n * 100:5.1f}%  silent {t['silent'] / n * 100:5.1f}%"
                        + (f"  stale {t['stale'] / n * 100:5.1f}%" if shift else "")
                    )
    if misses and a.show_misses:
        lines.append("\nmissed false sentences (dev, first run):")
        for cls, o, text in misses[: a.show_misses]:
            lines.append(f"  [{cls} → {o}] {text}")
    print("\n".join(lines))
    return 0


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        stream=sys.stderr,
    )
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="step", required=True)
    s = sub.add_parser("sample")
    s.add_argument("--seed", type=int, default=20261013)
    s.add_argument("--n-kev", type=int, default=15)
    s.add_argument("--n-cve", type=int, default=15)
    s.add_argument("--n-attack", type=int, default=10)
    s.add_argument("--n-gleif", type=int, default=20)
    s.add_argument("--n-contractor", type=int, default=15)
    s.add_argument("--n-ticker", type=int, default=0)
    s.add_argument("--n-member", type=int, default=0)
    s.add_argument("--regression", action=argparse.BooleanOptionalAction, default=True)
    s.add_argument("--decoys", action=argparse.BooleanOptionalAction, default=True)
    b = sub.add_parser("build")
    b.add_argument("--phrasings", required=True)
    b.add_argument("--seed", type=int, default=7)
    e = sub.add_parser("extract")
    e.add_argument("--runs", type=int, default=3)
    e.add_argument("--split", choices=("dev", "test", "all"), default="all")
    e.add_argument("--limit", type=int, default=0)
    n = sub.add_parser("natural")
    n.add_argument("--phrasings", required=True)
    n.add_argument("--n", type=int, default=12)
    n.add_argument("--seed", type=int, default=11)
    sub.add_parser("oracle")
    sub.add_parser("sheet")
    sn = sub.add_parser("score-natural")
    sn.add_argument("--natural", required=True)
    sn.add_argument("--labels", required=True)
    sn.add_argument("--split", choices=("dev", "test", "all"), default="dev")
    c = sub.add_parser("score")
    c.add_argument("--cases", required=True)
    c.add_argument("--subjects", required=True)
    c.add_argument("--extractions", required=True)
    c.add_argument("--split", choices=("dev", "test", "all"), default="dev")
    c.add_argument("--ablations", action="store_true")
    c.add_argument("--detail", action="store_true")
    c.add_argument("--include-regression", action="store_true")
    c.add_argument(
        "--observed-age-days",
        type=float,
        default=0.0,
        help="score as if every source's data were this old (0: as recorded; time plays no part)",
    )
    c.add_argument("--window-hours", type=float, default=24.0)
    c.add_argument("--show-misses", type=int, default=0)
    a = p.parse_args()
    if a.step == "score" and a.split != "dev" and (a.show_misses or a.detail):
        raise SystemExit("the test split prints totals only; --show-misses/--detail are dev-only")
    if a.step == "build":
        return build(a)
    if a.step == "oracle":
        return oracle(a)
    if a.step == "sheet":
        return sheet(a)
    if a.step == "score-natural":
        return score_natural(a)
    if a.step == "score":
        return score(a)
    return asyncio.run({"sample": sample, "extract": extract, "natural": natural}[a.step](a))


if __name__ == "__main__":
    raise SystemExit(main())
