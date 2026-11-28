"""The sync jobs: what each downloads, the tables it owns, and the gates its load must pass."""

from __future__ import annotations

import collections
import dataclasses
import datetime as dt
import json
import logging
import pathlib
from collections.abc import Callable

import httpx

from . import academic, bills, caucus, db, history, legislators, sessions, votes

log = logging.getLogger("congress-sync.jobs")
HOUSE_SEATS = (425, 441)  # 435 voting seats plus 6 delegates, less vacancies
SENATE_SEATS = (95, 100)
UNMATCHED_MAX = 0.02


@dataclasses.dataclass(frozen=True)
class Job:
    name: str
    run: Callable[[object, httpx.Client, dt.date], db.Result]
    hour: int  # UTC hour of the daily (or weekly) slot
    weekday: int | None = None  # 0 = Monday; None = daily
    source: str = legislators.SOURCE
    graph: bool = True  # a changed load triggers a graph rebuild
    once: bool = False  # a backfill: due until it has succeeded once

    def slot(self, now: dt.datetime) -> dt.datetime:
        """The most recent scheduled time at or before `now`."""
        t = now.replace(hour=self.hour, minute=0, second=0, microsecond=0)
        if t > now:
            t -= dt.timedelta(days=1)
        if self.weekday is not None:
            t -= dt.timedelta(days=(t.weekday() - self.weekday) % 7)
        return t


def fetch(client: httpx.Client, url: str) -> bytes:
    # Every caller passes a URL built from this package's own constants and tables
    # (legislators.BASE, votes.urls, caucus.KNOWN, ...).
    # nosemgrep: project.python.httpx-url-not-fixed
    r = client.get(url)
    r.raise_for_status()
    return r.content


LEGISLATOR_SPECS = [
    db.Spec("congress_session", keep_missing=True),
    db.Spec("member"),
    db.Spec("member_name", parent=("member", "bioguide")),
    db.Spec("term"),
    db.Spec("party_affiliation"),
    db.Spec("leadership_role"),
    db.Spec("social_account", keep_missing=True, preserve=("seen_first",), touch=("seen_last",)),
    db.Spec("committee"),
    db.Spec("committee_name", parent=("committee", "committee_id")),
    db.Spec("committee_assignment"),
]


def seats_gate(today: dt.date) -> Callable:
    def gate(conn):
        for chamber, (low, high) in (("house", HOUSE_SEATS), ("senate", SENATE_SEATS)):
            n = conn.execute(
                "SELECT count(DISTINCT bioguide) FROM s_term WHERE chamber = %s AND start_date <= %s AND end_date > %s",
                (chamber, today, today),
            ).fetchone()[0]
            if not low <= n <= high:
                raise db.Refused(f"{n} sitting {chamber} members, expected {low}-{high}")

    return gate


def unmatched_gate(unmatched: int, total: int) -> Callable:
    def gate(_conn):
        if total and unmatched / total > UNMATCHED_MAX:
            raise db.Refused(f"{unmatched} of {total} rows matched no member or committee")

    return gate


def run_legislators(conn, client: httpx.Client, today: dt.date) -> db.Result:
    raw = {name: fetch(client, legislators.BASE + name) for name in legislators.FILES}
    files = {name: json.loads(body) for name, body in raw.items()}
    tables, unmatched = legislators.build(files, today)
    total = sum(len(v) for v in files["committee-membership-current.json"].values())
    return db.load(
        conn,
        job="legislators",
        source_id=legislators.SOURCE,
        digest=db.checksum(raw[n] for n in legislators.FILES),
        specs=LEGISLATOR_SPECS,
        tables=tables,
        unmatched=unmatched,
        gates=[seats_gate(today), unmatched_gate(len(unmatched), total)],
    )


def combine(results: list[db.Result]) -> db.Result:
    """One result for a job made of several loads: the worst status, the summed counts."""
    order = ["failed", "refused", "ok", "unchanged"]
    status = min((r.status for r in results), key=order.index, default="unchanged")
    return db.Result(
        status,
        sum(r.rows_in for r in results),
        sum(r.rows_changed for r in results),
        "; ".join(r.reason for r in results if r.reason)[:2000],
    )


def run_votes_for(conn, client: httpx.Client, congress: int, letter: str) -> db.Result:
    """One chamber of one Congress: roll calls and votes in one load, the vote partition
    replaced whole."""
    raw = {kind: fetch(client, url) for kind, url in votes.urls(congress, letter).items()}
    with conn.transaction():
        conn.execute(f"CREATE TABLE IF NOT EXISTS congress.vote_{congress:d} PARTITION OF congress.vote "
                     f"FOR VALUES IN ({congress:d})")  # fmt: skip
        known = {r[0] for r in conn.execute("SELECT bioguide FROM congress.member").fetchall()}
    tables, unmatched = votes.build(
        congress, letter, *(raw[k].decode() for k in ("rollcalls", "votes", "members")), known
    )
    chamber = votes.CHAMBERS[letter]
    total = len(tables["vote"]) + len(unmatched)

    def calls_gate(c):
        orphan = c.execute(
            "SELECT count(*) FROM s_vote v WHERE NOT EXISTS "
            "(SELECT 1 FROM s_rollcall r WHERE r.rollcall_id = v.rollcall_id)"
        ).fetchone()[0]
        if orphan:
            raise db.Refused(f"{orphan} votes reference no roll call")

    # Both chambers share a Congress's vote partition: each load replaces only its own
    # chamber's slice, by roll-call id prefix ('h119-').
    prefix = f"{chamber[0]}{congress}-%"
    return db.load(
        conn,
        job=f"votes:{letter}{congress}",
        source_id=votes.SOURCE,
        digest=db.checksum(raw[k] for k in ("rollcalls", "votes", "members")),
        specs=[
            db.Spec("rollcall", scope=(("congress", congress), ("chamber", chamber))),
            db.Spec("vote", scope=(("congress", congress), ("rollcall_id", prefix))),
        ],
        tables=tables,
        unmatched=unmatched,
        gates=[calls_gate, unmatched_gate(len(unmatched), total)],
    )


def run_votes(congresses: Callable[[dt.date], range]) -> Callable:
    def run(conn, client: httpx.Client, today: dt.date) -> db.Result:
        return combine(
            [run_votes_for(conn, client, n, letter) for n in congresses(today) for letter in "HS"]
        )

    return run


def bill_specs(congress: int, kind: str) -> list[db.Spec]:
    return [
        db.Spec("bill", scope=(("congress", congress), ("type", kind))),
        db.Spec("bill_subject", parent=("bill", "bill_id")),
        db.Spec("bill_cosponsor", parent=("bill", "bill_id")),
        db.Spec("bill_committee", parent=("bill", "bill_id")),
    ]


def run_bills_for(conn, client: httpx.Client, congress: int, kind: str) -> db.Result:
    archive = fetch(client, bills.url(congress, kind))
    tables, unmatched = bills.build(archive)
    return db.load(
        conn,
        job=f"bills:{kind}{congress}",
        source_id=bills.SOURCE,
        digest=db.checksum([archive]),
        specs=bill_specs(congress, kind),
        tables=tables,
        unmatched=unmatched,
        gates=[unmatched_gate(len(unmatched), len(tables["bill"]) + len(unmatched))],
    )


def run_bills(congresses: Callable[[dt.date], range]) -> Callable:
    def run(conn, client: httpx.Client, today: dt.date) -> db.Result:
        return combine(
            [run_bills_for(conn, client, n, k) for n in congresses(today) for k in bills.TYPES]
        )

    return run


def _known(conn) -> tuple[set[str], set[str], dict[str, str]]:
    members = conn.execute("SELECT bioguide, thomas FROM congress.member").fetchall()
    committees = {
        r[0] for r in conn.execute("SELECT committee_id FROM congress.committee").fetchall()
    }
    conn.commit()
    return {m[0] for m in members}, committees, {m[1]: m[0] for m in members if m[1]}


def coverage(
    source: str, chamber: str, first: int, last: int, note: str, known: bool = True
) -> dict:
    return {"source_id": source, "kind": "committee_assignment", "chamber": chamber,
            "congress_from": first, "congress_to": last, "known": known, "note": note}  # fmt: skip


def run_committee_history(conn, client: httpx.Client, today: dt.date) -> db.Result:
    through = sessions.current(today) - 1
    dated = [(sha, d) for sha, d in history.commits(client)
             if sessions.start(history.FIRST) <= d < sessions.start(through + 1)]  # fmt: skip
    snapshots = [(d, history.snapshot(client, sha)) for sha, d in dated]
    members, committees, by_thomas = _known(conn)
    names = dict(conn.execute("SELECT committee_id, name FROM congress.committee").fetchall())
    conn.commit()
    rows, extra, unmatched = history.build(
        snapshots, by_thomas, members, committees, through, names
    )
    return db.load(
        conn,
        job="committee_history",
        source_id=history.SOURCE,
        digest=db.checksum(sha.encode() for sha, _ in dated),
        specs=[
            db.Spec("coverage"),
            db.Spec("committee", keep_missing=True),
            db.Spec("committee_assignment"),
        ],
        tables={
            "committee": extra,
            "committee_assignment": rows,
            "coverage": [
                coverage(
                    history.SOURCE,
                    "both",
                    history.FIRST,
                    through,
                    "committees and subcommittees; dates are the first and last commit listing the "
                    "seat, so a seat held from the start of a Congress may show a later start",
                )
            ],
        },  # fmt: skip
        unmatched=unmatched,
        gates=[unmatched_gate(len(unmatched), len(rows) + len(unmatched))],
    )


def _serving(conn) -> tuple[dict[int, str], dict[tuple[int, str], list[tuple[str, str, str]]]]:
    """Members' own ICPSR ids, and who sat in each chamber in each Congress (for name matching)."""
    by_icpsr = {
        i: b
        for b, i in conn.execute(
            "SELECT bioguide, icpsr FROM congress.member WHERE icpsr IS NOT NULL"
        )
    }
    serving = collections.defaultdict(list)
    for b, last, first, nick, chamber, start, end in conn.execute(
        "SELECT m.bioguide, m.last, m.first, coalesce(m.nickname, ''), t.chamber, t.start_date, t.end_date "
        "FROM congress.member m JOIN congress.term t USING (bioguide)"
    ):
        sur = " ".join(legislators.words(last).split())
        initials = {
            w[:1]
            for w in (legislators.words(first).split()[:1] + legislators.words(nick).split()[:1])
        }
        for n in sessions.spanned(start, end):
            serving[(n, chamber)].append((b, sur, "".join(sorted(initials))))
    conn.commit()
    return by_icpsr, serving


def run_committee_backfill(conn, client: httpx.Client, today: dt.date) -> db.Result:
    raw = {k: fetch(client, u) for k, u in academic.URLS.items()}
    to_bioguide = academic.icpsr_map(raw["voteview_members"].decode())
    rows = {
        academic.SOURCES["stewart"]: academic.stewart(raw["house_xls"], "house")
        + academic.stewart(raw["senate_xls"], "senate"),
        academic.SOURCES["nelson"]: academic.nelson(raw["house_mit"].decode("latin-1"))
        + academic.nelson(raw["senate_mit"].decode("latin-1")),
    }
    members, _, _ = _known(conn)
    known = conn.execute(
        "SELECT bioguide, committee_id, congress FROM congress.committee_assignment WHERE source_id = %s",
        (history.SOURCE,),
    ).fetchall()
    names = collections.defaultdict(list)
    for cid, chamber, nm in conn.execute(
        "SELECT c.committee_id, c.chamber, c.name FROM congress.committee c UNION ALL "
        "SELECT n.committee_id, c.chamber, n.name FROM congress.committee_name n JOIN congress.committee c USING (committee_id)"
    ).fetchall():
        names[cid].append((chamber, nm))
    conn.commit()
    committees = {cid: (v[0][0], " ".join(n for _, n in v)) for cid, v in names.items()}
    mapping = academic.crosswalk(
        [r for v in rows.values() for r in v], to_bioguide, known, committees
    )
    by_icpsr, serving = _serving(conn)
    notes = {
        academic.SOURCES["stewart"]: [coverage(academic.SOURCES["stewart"], "house", 103, 117, "standing committees only"),
                                      coverage(academic.SOURCES["stewart"], "senate", 103, 115, "standing committees only")],
        academic.SOURCES["nelson"]: [coverage(academic.SOURCES["nelson"], "both", 100, 102,
                                              "standing and select committees; no subcommittees")],
    }  # fmt: skip
    results = []
    for source, source_rows in rows.items():
        assignments, extra, unmatched = academic.build(
            source_rows, source, to_bioguide, mapping, members, by_icpsr, serving
        )
        results.append(db.load(
            conn,
            job=f"committee_backfill:{source}",
            source_id=source,
            digest=db.checksum([raw[k] for k in academic.URLS] + [repr(sorted(mapping.items())).encode()]),
            specs=[db.Spec("coverage"), db.Spec("committee", keep_missing=True), db.Spec("committee_assignment")],
            tables={"coverage": notes[source], "committee": extra, "committee_assignment": assignments},
            unmatched=unmatched,
            gates=[unmatched_gate(len(unmatched), len(assignments) + len(unmatched))],
        ))  # fmt: skip
    log.info("committee crosswalk: %d codes mapped, %s", len(mapping), sorted(mapping.items()))
    return combine(results)


def caucus_coverage(
    source: str, chamber: str, first: int, last: int, note: str, known: bool = True
) -> dict:
    return {**coverage(source, chamber, first, last, note, known), "kind": "caucus_membership"}


def run_caucus_backfill(conn, client: httpx.Client, today: dt.date) -> db.Result:
    """The Data Task Force workbook (117th on) and Victor's matrices (109th-111th)."""
    members, _, _ = _known(conn)
    try:
        xlsx = pathlib.Path(caucus.CDTF_FILE).read_bytes()
    except FileNotFoundError as exc:
        raise ValueError(
            f"{caucus.CDTF_FILE} missing: download it by hand (congress/README.md)"
        ) from exc
    tables, unmatched = caucus.cdtf(xlsx, members)
    tables["coverage"] = [caucus_coverage(caucus.SOURCES["cdtf"], "house", 117, 119,
                                          "ten House caucuses; one snapshot per Congress; Freedom Caucus from "
                                          "secondary reports (it publishes no roster)")]  # fmt: skip
    results = [db.load(
        conn, job="caucus_backfill:cdtf", source_id=caucus.SOURCES["cdtf"], digest=db.checksum([xlsx]),
        specs=[db.Spec("coverage"), db.Spec("caucus", keep_missing=True), db.Spec("caucus_membership")],
        tables=tables, unmatched=unmatched,
        gates=[unmatched_gate(len(unmatched), len(tables["caucus_membership"]) + len(unmatched))],
    )]  # fmt: skip
    files = {
        n: {k: fetch(client, caucus.VICTOR.format(kind=k, congress=n)).decode("latin-1")
            for k in ("membership", "leadership", "Caucuses")}
        for n in caucus.VICTOR_CONGRESSES
    }  # fmt: skip
    to_bioguide = academic.icpsr_map(fetch(client, academic.URLS["voteview_members"]).decode())
    tables, unmatched = caucus.victor(files, to_bioguide, members)
    tables["coverage"] = [caucus_coverage(caucus.SOURCES["victor"], "house", 109, 111,
                                          "every House member organization; non-commercial research use only")]  # fmt: skip
    results.append(db.load(
        conn, job="caucus_backfill:victor", source_id=caucus.SOURCES["victor"],
        digest=db.checksum(v.encode() for f in files.values() for v in f.values()),
        specs=[db.Spec("coverage"), db.Spec("caucus", keep_missing=True), db.Spec("caucus_membership")],
        tables=tables, unmatched=unmatched,
        gates=[unmatched_gate(len(unmatched), len(tables["caucus_membership"]) + len(unmatched))],
    ))  # fmt: skip
    return combine(results)


def run_caucus_sites(conn, client: httpx.Client, today: dt.date) -> db.Result:
    """Current rosters from the caucuses' own pages, matched by members' official sites."""
    congress = sessions.current(today)
    by_host = {}
    for bioguide, url in conn.execute(
        "SELECT bioguide, url FROM congress.term WHERE start_date <= %s AND end_date > %s",
        (today, today),
    ).fetchall():
        if h := caucus.host(url):
            by_host[h] = bioguide
    conn.commit()
    previous = {}
    for bioguide, cid, as_of in conn.execute(
        "SELECT bioguide, caucus_id, as_of FROM congress.caucus_membership WHERE source_id = %s AND congress = %s",
        (caucus.SOURCES["sites"], congress),
    ).fetchall():
        previous.setdefault(cid, []).append(
            caucus.membership(cid, bioguide, congress, "matched_by_name", as_of=as_of)
        )
    conn.commit()

    def keep(cid: str, name: str, why: str) -> None:
        """A page that failed keeps the roster last read from it, and says so."""
        rows.extend(previous.get(cid, []))
        gaps.append(caucus_coverage(caucus.SOURCES["sites"], "both", congress, congress,
                                    f"{name}: {why}; last good roster kept", False))  # fmt: skip

    rows, caucuses, gaps, pages = [], [], [], []
    for cid, (name, chamber, _, page) in caucus.KNOWN.items():
        caucuses.append(caucus.caucus_row(cid))
        if not page:
            gaps.append(caucus_coverage(caucus.SOURCES["sites"], chamber if chamber != "both" else "both",
                                        congress, congress, f"{name}: no machine-readable roster page", False))  # fmt: skip
            continue
        try:
            html = fetch(client, page)
        except httpx.HTTPError as exc:
            keep(cid, name, f"roster page unavailable ({type(exc).__name__})")
            continue
        pages.append(html)
        found = caucus.site_members(html.decode("utf-8", "replace"), by_host, caucus.host(page))
        if len(found) < 5:
            keep(cid, name, f"only {len(found)} members recognised on the roster page")
            continue
        rows += [
            caucus.membership(cid, b, congress, confidence="matched_by_name", as_of=today)
            for b in sorted(found)
        ]
    # The coverage key is (source, kind, chamber, Congress): one row, every gap in its note.
    notes = [caucus_coverage(
        caucus.SOURCES["sites"], "both", congress, congress,
        "matched by the member's official site linked from the roster page. Not covered: "
        + ("; ".join(g["note"] for g in gaps) or "none"),
    )]  # fmt: skip
    return db.load(
        conn, job="caucus_sites", source_id=caucus.SOURCES["sites"], digest=db.checksum(pages),
        specs=[db.Spec("coverage", scope=(("congress_from", congress),)), db.Spec("caucus", keep_missing=True),
               db.Spec("caucus_membership", scope=(("congress", congress),), shrink=0.3)],
        tables={"coverage": notes, "caucus": caucuses, "caucus_membership": rows},
    )  # fmt: skip


JOBS = [
    Job("legislators", run_legislators, hour=4),
    Job("caucus_backfill", run_caucus_backfill, hour=9, once=True, source=caucus.SOURCES["cdtf"]),
    Job("caucus_sites", run_caucus_sites, hour=6, weekday=0, source=caucus.SOURCES["sites"]),
    Job("committee_history", run_committee_history, hour=8, once=True, source=history.SOURCE),
    # After the history: its 113th-117th assignments decide the code crosswalk.
    Job(
        "committee_backfill",
        run_committee_backfill,
        hour=9,
        once=True,
        source=academic.SOURCES["stewart"],
    ),
    Job(
        "bills_current",
        run_bills(lambda d: range(sessions.current(d), sessions.current(d) + 1)),
        hour=5,
        source=bills.SOURCE,
    ),
    Job(
        "bills_full",
        run_bills(lambda d: range(bills.FIRST, sessions.current(d))),
        hour=7,
        weekday=6,
        source=bills.SOURCE,
    ),
    Job(
        "votes_current",
        run_votes(lambda d: range(sessions.current(d), sessions.current(d) + 1)),
        hour=5,
        source=votes.SOURCE,
    ),
    Job(
        "votes_full",
        run_votes(lambda d: range(sessions.FIRST, sessions.current(d) + 1)),
        hour=6,
        weekday=6,
        source=votes.SOURCE,
    ),
]
