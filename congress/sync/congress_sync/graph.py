"""The congress graph: a projection of congress-db into Neo4j, rebuilt as whole generations.

A rebuild writes every node and relation with a new `gen`, checks the counts against
Postgres, then flips (:Meta {name: 'congress'}).gen in one transaction and deletes the old
generation. Readers match on the live gen, so they never see a partial graph; a failed
rebuild leaves the previous generation serving. A rebuild runs when a load has changed rows
since the generation was built (its load id is the generation).
"""

from __future__ import annotations

import collections
import logging
import pathlib
from typing import Any
from collections.abc import Iterable

import numpy as np
import yaml

from . import sessions

log = logging.getLogger("congress-sync.graph")
ONTOLOGY = yaml.safe_load(
    (pathlib.Path(__file__).resolve().parent.parent / "ontology.yaml").read_text()
)
BATCH = 5000
TOP = 20  # VOTED_WITH partners kept per member per Congress
ASSIGNMENT_PRIORITY = [
    "congress-legislators",
    "congress-legislators-history",
    "stewart-woon",
    "nelson",
]
CAUCUS_PRIORITY = ["caucus-sites", "cdtf-factions", "victor-caucus"]


# The URL schemes that ask for TLS with the certificate and the name verified, and what the
# driver is given for each once the CA is passed to it separately.
VERIFIED_SCHEMES = {"bolt+s": "bolt", "neo4j+s": "neo4j"}


class Refused(Exception):
    pass


def verified(url: str) -> str:
    """`url`, if it asks for TLS with the server's certificate and name verified
    (docs/encryption.md). `bolt://` is plaintext and `+ssc` accepts any certificate, so the
    service refuses both rather than send the graph's password to whatever answers."""
    scheme, _, rest = url.partition("://")
    if scheme not in VERIFIED_SCHEMES or not rest:
        raise ValueError("the graph URL must be bolt+s://host:port (TLS, verified)")
    return url


def connect(url: str, password: str, ca: str, **options: Any):
    """A driver for congress-graph that trusts only the CA in the file `ca` and checks the
    server's name against its certificate. The driver takes a custom CA only beside a plain
    scheme, so the `+s` the URL must carry is spelled out for it here: `encrypted=True` and
    `TrustCustomCAs`. There is no fallback to plaintext or to another trust store."""
    import neo4j

    scheme, _, rest = verified(url).partition("://")
    return neo4j.GraphDatabase.driver(
        f"{VERIFIED_SCHEMES[scheme]}://{rest}",
        auth=("neo4j", password),
        encrypted=True,
        trusted_certificates=neo4j.TrustCustomCAs(ca),
        **options,
    )


def _rows(conn, query: str, args: tuple = ()) -> list[tuple]:
    out = conn.execute(query, args).fetchall()
    conn.commit()
    return out


def _d(v) -> str | None:
    return v.isoformat() if v else None


def nodes_and_relations(conn) -> tuple[dict[str, list[dict]], dict[str, list[dict]]]:
    """Everything but VOTED_WITH, as {label: [props]} and {relation: [{a, b, **props}]}."""
    nodes: dict[str, list[dict]] = collections.defaultdict(list)
    rels: dict[str, list[dict]] = collections.defaultdict(list)
    members = _rows(conn, """
        SELECT m.bioguide, m.official_full, m.first, m.last, m.current, t.chamber, t.state, t.district,
               coalesce((SELECT p.party FROM congress.party_affiliation p WHERE p.bioguide = m.bioguide
                         ORDER BY p.end_date DESC LIMIT 1), t.party, '')
        FROM congress.member m JOIN LATERAL (SELECT * FROM congress.term t WHERE t.bioguide = m.bioguide
                                             ORDER BY t.end_date DESC LIMIT 1) t ON true""")  # fmt: skip
    for b, name, first, last, current, chamber, state, district, party in members:
        nodes["Member"].append({"id": f"bioguide:{b}", "bioguide": b, "name": name, "first": first, "last": last,
                                "party": party, "state": state, "chamber": chamber, "district": district,
                                "current": current})  # fmt: skip
    known = {b for b, *_ in members}
    congresses = {}
    for n, start, end in _rows(
        conn, "SELECT congress, start_date, end_date FROM congress.congress_session"
    ):
        congresses[n] = True
        nodes["Congress"].append(
            {"id": f"congress:{n}", "number": n, "start": _d(start), "end": _d(end)}
        )
    states, districts, served_in, represented = set(), set(), set(), set()
    for b, chamber, state, district, start, end in _rows(
        conn, "SELECT bioguide, chamber, state, district, start_date, end_date FROM congress.term"
    ):
        states.add(state)
        rels["SERVED"].append({"a": f"bioguide:{b}", "b": f"state:{state}", "chamber": chamber,
                               "start": _d(start), "end": _d(end), "district": district})  # fmt: skip
        for n in sessions.spanned(start, end):
            if n in congresses:
                served_in.add((b, n, chamber))
                if chamber == "house" and district is not None:
                    districts.add((state, district))
                    represented.add((b, f"district:{state}-{district}", n))
    nodes["State"] = [{"id": f"state:{s}", "code": s} for s in sorted(states)]
    nodes["District"] = [
        {"id": f"district:{s}-{d}", "state": s, "number": d} for s, d in sorted(districts)
    ]
    rels["IN"] = [{"a": f"district:{s}-{d}", "b": f"state:{s}"} for s, d in sorted(districts)]
    rels["SERVED_IN"] = [
        {"a": f"bioguide:{b}", "b": f"congress:{n}", "chamber": c} for b, n, c in served_in
    ]
    rels["REPRESENTED"] = [{"a": f"bioguide:{b}", "b": d, "congress": n} for b, d, n in represented]
    parties = set()
    for b, party, start, end in _rows(
        conn, "SELECT bioguide, party, start_date, end_date FROM congress.party_affiliation"
    ):
        parties.add(party)
        rels["AFFILIATED"].append(
            {"a": f"bioguide:{b}", "b": f"party:{party}", "start": _d(start), "end": _d(end)}
        )
    nodes["Party"] = [{"id": f"party:{p}", "name": p} for p in sorted(parties)]
    for cid, name, chamber, kind, parent, last in _rows(
        conn,
        "SELECT committee_id, name, chamber, type, parent_id, last_congress FROM congress.committee",
    ):
        nodes["Committee"].append({"id": f"committee:{cid}", "committee_id": cid, "name": name, "chamber": chamber,
                                   "type": kind, "current": last is None})  # fmt: skip
        if parent:
            rels["SUBCOMMITTEE_OF"].append({"a": f"committee:{cid}", "b": f"committee:{parent}"})
    best: dict[tuple, dict] = {}
    for b, cid, n, rank, title, source, confidence in _rows(
        conn,
        "SELECT bioguide, committee_id, congress, rank, title, source_id, confidence FROM congress.committee_assignment",
    ):
        key = (b, cid, n)
        row = best.get(key)
        if row is None:
            best[key] = {"a": f"bioguide:{b}", "b": f"committee:{cid}", "congress": n, "rank": rank, "title": title,
                         "sources": [source], "confidence": confidence, "_p": ASSIGNMENT_PRIORITY.index(source)}  # fmt: skip
        else:
            row["sources"].append(source)
            if ASSIGNMENT_PRIORITY.index(source) < row["_p"]:
                row.update(
                    rank=rank,
                    title=title,
                    confidence=confidence,
                    _p=ASSIGNMENT_PRIORITY.index(source),
                )
    rels["MEMBER_OF"] = [{k: v for k, v in r.items() if k != "_p"} for r in best.values()]
    restricted = {
        s for (s,) in _rows(conn, "SELECT source_id FROM congress.sources WHERE NOT commercial")
    }
    for cid, name, alignment in _rows(
        conn, "SELECT caucus_id, name, alignment FROM congress.caucus"
    ):
        nodes["Caucus"].append(
            {"id": f"caucus:{cid}", "caucus_id": cid, "name": name, "alignment": alignment}
        )
    best = {}
    for b, cid, n, role, source, confidence in _rows(
        conn,
        "SELECT bioguide, caucus_id, congress, role, source_id, confidence FROM congress.caucus_membership",
    ):
        key = (b, cid, n)
        row = best.setdefault(key, {"a": f"bioguide:{b}", "b": f"caucus:{cid}", "congress": n, "role": role,
                                    "sources": [], "confidence": confidence, "restricted": True})  # fmt: skip
        row["sources"].append(source)
        row["restricted"] = (
            row["restricted"] and source in restricted
        )  # restricted only if every source is
        if confidence == "exact":
            row["confidence"] = "exact"
        row["role"] = row["role"] or role
    rels["IN_CAUCUS"] = list(best.values())
    bills = {}
    for bid, n, kind, number, title, area, status, sponsor in _rows(
        conn,
        "SELECT bill_id, congress, type, number, coalesce(short_title, title), policy_area, status, "
        "sponsor_bioguide FROM congress.bill",
    ):
        bills[bid] = {"id": f"bill:{bid}", "bill_id": bid, "congress": n, "type": kind, "number": number,
                      "title": title, "policy_area": area, "status": status}  # fmt: skip
        if sponsor in known:
            rels["SPONSORED"].append({"a": f"bioguide:{sponsor}", "b": f"bill:{bid}"})
    for bid, n, desc in _rows(
        conn,
        "SELECT DISTINCT ON (bill_id) bill_id, congress, description FROM congress.rollcall "
        "WHERE bill_id IS NOT NULL ORDER BY bill_id, date",
    ):
        if bid not in bills:  # 100th-107th: the roll call's bill number and description only
            kind, number = (
                bid.split("-")[0].rstrip("0123456789"),
                int("".join(ch for ch in bid.split("-")[0] if ch.isdigit())),
            )
            bills[bid] = {"id": f"bill:{bid}", "bill_id": bid, "congress": n, "type": kind, "number": number,
                          "title": desc, "policy_area": None, "status": None}  # fmt: skip
    nodes["Bill"] = list(bills.values())
    nodes["Subject"] = [
        {"id": f"subject:{s}", "name": s}
        for (s,) in _rows(conn, "SELECT DISTINCT subject FROM congress.bill_subject")
    ]
    for b, platform, handle in _rows(
        conn, "SELECT bioguide, platform, handle FROM congress.social_account"
    ):
        sid = f"social:{platform}:{handle}"
        nodes["SocialAccount"].append({"id": sid, "platform": platform, "handle": handle})
        rels["HAS_ACCOUNT"].append({"a": f"bioguide:{b}", "b": sid})
    return dict(nodes), dict(rels)


def agreement(
    votes: Iterable[tuple[str, str, str]], top: int = TOP
) -> list[tuple[str, str, float, int]]:
    """(member, partner, agreement, shared) for each member's `top` partners, from
    (rollcall, member, position) rows of one chamber of one Congress."""
    calls, members = {}, {}
    rows = []
    for rid, b, pos in votes:
        if pos not in ("Yea", "Nay"):
            continue
        rows.append(
            (calls.setdefault(rid, len(calls)), members.setdefault(b, len(members)), pos == "Yea")
        )
    if not rows or len(members) < 2:
        return []
    yea = np.zeros((len(members), len(calls)), dtype=np.float32)
    nay = np.zeros_like(yea)
    for c, m, is_yea in rows:
        (yea if is_yea else nay)[m, c] = 1
    cast = yea + nay
    shared = cast @ cast.T
    same = yea @ yea.T + nay @ nay.T
    with np.errstate(divide="ignore", invalid="ignore"):
        agree = np.where(shared > 0, same / shared, 0.0)
    np.fill_diagonal(agree, -1)
    ids = list(members)
    out = []
    for i in range(len(ids)):
        # A partner must share at least a quarter of the votes this member shared with anyone
        # (and ten): a senator sworn in for the last 12 votes of a Congress is not a top partner.
        floor = max(10.0, 0.25 * float(np.max(np.where(np.arange(len(ids)) == i, 0, shared[i]))))
        ranked = np.where(shared[i] >= floor, agree[i], -1)
        order = np.argsort(-ranked)[:top]
        out += [
            (ids[i], ids[j], round(float(agree[i, j]), 4), int(shared[i, j]))
            for j in order
            if ranked[j] >= 0
        ]
    return out


# The large relations, streamed from server-side cursors in batches rather than held in
# memory: (relation, query, row -> relation dict).
STREAMS = [
    (
        "COSPONSORED",
        "SELECT c.bill_id, c.bioguide, c.date FROM congress.bill_cosponsor c "
        "JOIN congress.member m USING (bioguide) WHERE c.withdrawn IS NULL",
        lambda r: {"a": f"bioguide:{r[1]}", "b": f"bill:{r[0]}", "date": _d(r[2])},
    ),
    (
        "REFERRED_TO",
        "SELECT bc.bill_id, bc.committee_id FROM congress.bill_committee bc JOIN congress.committee c USING (committee_id)",
        lambda r: {"a": f"bill:{r[0]}", "b": f"committee:{r[1]}"},
    ),
    (
        "HAS_SUBJECT",
        "SELECT bill_id, subject FROM congress.bill_subject",
        lambda r: {"a": f"bill:{r[0]}", "b": f"subject:{r[1]}"},
    ),
]


def stream(conn, query: str) -> Iterable[list[tuple]]:
    """Batches of a query's rows from a server-side cursor."""
    with conn.transaction(), conn.cursor(name="congress_graph_stream") as cur:
        cur.itersize = BATCH
        cur.execute(query)
        while batch := cur.fetchmany(BATCH):
            yield batch


def voted_with(conn) -> Iterable[list[dict]]:
    """VOTED_WITH rows one chamber of one Congress at a time (each about 10,000)."""
    for (n,) in _rows(conn, "SELECT DISTINCT congress FROM congress.rollcall ORDER BY 1"):
        for letter, chamber in (("h", "house"), ("s", "senate")):
            votes = _rows(conn, "SELECT rollcall_id, bioguide, position FROM congress.vote WHERE congress = %s "
                                "AND rollcall_id LIKE %s", (n, f"{letter}{n}-%"))  # fmt: skip
            rows = [{"a": f"bioguide:{a}", "b": f"bioguide:{b}", "congress": n, "chamber": chamber,
                     "agreement": ag, "shared": sh} for a, b, ag, sh in agreement(votes)]  # fmt: skip
            del votes
            if rows:
                yield rows


def check_ontology(nodes: dict[str, list[dict]], rels: dict[str, list[dict]]) -> None:
    """Every label, relation and property written is declared in ontology.yaml."""
    for label, rows in nodes.items():
        spec = ONTOLOGY["nodes"].get(label)
        if spec is None:
            raise Refused(f"label {label} is not in the ontology")
        allowed = {"id", *spec["properties"]}
        extra = {k for r in rows[:50] for k in r} - allowed
        if extra:
            raise Refused(f"{label} properties {sorted(extra)} are not in the ontology")
    for rel, rows in rels.items():
        spec = ONTOLOGY["relations"].get(rel)
        if spec is None:
            raise Refused(f"relation {rel} is not in the ontology")
        extra = {k for r in rows[:50] for k in r} - {"a", "b", *spec["properties"]}
        if extra:
            raise Refused(f"{rel} properties {sorted(extra)} are not in the ontology")


def live(session) -> tuple[int, int]:
    rec = session.run(
        "MATCH (m:Meta {name: 'congress'}) RETURN m.gen AS gen, m.load_id AS load_id"
    ).single()
    return (rec["gen"], rec["load_id"]) if rec else (0, 0)


def _batches(rows: list[dict]) -> Iterable[list[dict]]:
    for i in range(0, len(rows), BATCH):
        yield rows[i : i + BATCH]


def _rel_query(rel: str) -> str:
    spec = ONTOLOGY["relations"][rel]
    props = "{" + ", ".join(f"{p}: row.{p}" for p in spec["properties"]) + "}"
    return (
        f"UNWIND $rows AS row MATCH (a:{spec['from']} {{id: row.a, gen: $gen}}) "
        f"MATCH (b:{spec['to']} {{id: row.b, gen: $gen}}) CREATE (a)-[x:{rel} {props}]->(b)"
    )


def write_batches(driver, rel: str, batches: Iterable[list[dict]], gen: int) -> int:
    """Write a relation batch by batch; the number of rows sent."""
    query, sent = _rel_query(rel), 0
    with driver.session() as s:
        for batch in batches:
            check_ontology({}, {rel: batch})
            for part in _batches(batch):
                s.execute_write(lambda tx, b=part: tx.run(query, rows=b, gen=gen).consume())
            sent += len(batch)
    return sent


def write(driver, nodes: dict[str, list[dict]], rels: dict[str, list[dict]], gen: int) -> None:
    with driver.session() as s:
        s.run("CREATE INDEX congress_meta IF NOT EXISTS FOR (m:Meta) ON (m.name)").consume()
        for label in ONTOLOGY["nodes"]:
            # The label is a key of ONTOLOGY (ontology.yaml in this repo); Cypher cannot bind a
            # label. Values are parameters.
            # nosemgrep: project.python.cypher-formatted-query
            s.run(
                f"CREATE INDEX congress_{label.lower()}_id IF NOT EXISTS FOR (n:{label}) ON (n.id, n.gen)"
            ).consume()
            # The label is a key of ONTOLOGY (ontology.yaml in this repo); Cypher cannot bind a
            # label. Values are parameters.
            # nosemgrep: project.python.cypher-formatted-query
            s.run(
                f"CREATE INDEX congress_{label.lower()}_gen IF NOT EXISTS FOR (n:{label}) ON (n.gen)"
            ).consume()
        s.run("CREATE FULLTEXT INDEX congress_names IF NOT EXISTS FOR (n:Member|Committee|Caucus|Bill|Subject) "
              "ON EACH [n.name, n.title]").consume()  # fmt: skip
        s.run(
            "CREATE INDEX congress_member_of IF NOT EXISTS FOR ()-[r:MEMBER_OF]-() ON (r.congress)"
        ).consume()
        s.run("CALL db.awaitIndexes(300)").consume()
        for label, rows in nodes.items():
            for batch in _batches(rows):
                # The label is a key of ONTOLOGY (ontology.yaml in this repo); Cypher cannot bind
                # a label. Values are parameters.
                # nosemgrep: project.python.cypher-formatted-query
                s.execute_write(lambda tx, b=batch, lb=label: tx.run(
                    f"UNWIND $rows AS row CREATE (n:{lb}) SET n = row, n.gen = $gen", rows=b, gen=gen).consume())  # fmt: skip
    for rel, rows in rels.items():
        write_batches(driver, rel, [rows], gen)


def counts(driver, gen: int) -> dict[str, int]:
    with driver.session() as s:
        out = {}
        for label in ONTOLOGY["nodes"]:
            # The label is a key of ONTOLOGY (ontology.yaml in this repo); Cypher cannot bind a
            # label. Values are parameters.
            # nosemgrep: project.python.cypher-formatted-query
            out[label] = s.run(
                f"MATCH (n:{label} {{gen: $gen}}) RETURN count(n) AS c", gen=gen
            ).single()["c"]
        for rel, spec in ONTOLOGY["relations"].items():
            # The labels and the relation name are keys of ONTOLOGY; values are parameters.
            # nosemgrep: project.python.cypher-formatted-query
            out[rel] = s.run(
                f"MATCH (:{spec['from']} {{gen: $gen}})-[r:{rel}]->() RETURN count(r) AS c", gen=gen
            ).single()["c"]
        return out


def drop(driver, keep: int) -> None:
    """Delete every generation but `keep`: relationships first, in fixed-size batches (a
    member has thousands of cosponsorships, so deleting nodes with their relationships blows
    the transaction memory limit), then the bare nodes."""
    with driver.session() as s:
        for rel, spec in ONTOLOGY["relations"].items():
            s.run(
                f"MATCH (a:{spec['from']})-[r:{rel}]->() WHERE a.gen <> $keep "
                "CALL { WITH r DELETE r } IN TRANSACTIONS OF 20000 ROWS",
                keep=keep,
            ).consume()
        for label in ONTOLOGY["nodes"]:
            # The label is a key of ONTOLOGY (ontology.yaml in this repo); Cypher cannot bind a
            # label. Values are parameters.
            # nosemgrep: project.python.cypher-formatted-query
            s.run(
                f"MATCH (n:{label}) WHERE n.gen <> $keep CALL {{ WITH n DETACH DELETE n }} IN TRANSACTIONS OF 10000 ROWS",
                keep=keep,
            ).consume()


def rebuild(conn, driver, load_id: int, gen: int) -> dict[str, Any]:
    """Build generation `gen` from the store as of `load_id`, check it, flip to it, drop the
    rest. Returns the counts."""
    nodes, rels = nodes_and_relations(conn)
    check_ontology(nodes, rels)
    with driver.session() as s:
        old, _ = live(s)
    drop(driver, old)  # leftovers of an abandoned rebuild
    write(driver, nodes, rels, gen)
    want = {**{k: len(v) for k, v in nodes.items()}, **{k: len(v) for k, v in rels.items()}}
    del rels
    for rel, query, row in STREAMS:
        want[rel] = write_batches(
            driver, rel, ([row(r) for r in b] for b in stream(conn, query)), gen
        )
    want["VOTED_WITH"] = write_batches(driver, "VOTED_WITH", voted_with(conn), gen)
    got = counts(driver, gen)
    short = {k: (got.get(k, 0), n) for k, n in want.items() if got.get(k, 0) != n}
    # A relation row whose end node is missing is not created; allow a sliver, refuse more.
    bad = {k: v for k, v in short.items() if v[0] < v[1] * 0.995 or k in nodes}
    if bad:
        drop(driver, old)
        raise Refused(f"graph counts differ from the store: {bad}")
    with driver.session() as s:
        s.execute_write(
            lambda tx: tx.run(
                "MERGE (m:Meta {name: 'congress'}) SET m.gen = $gen, m.load_id = $load_id, m.built = datetime()",
                gen=gen,
                load_id=load_id,
            ).consume()
        )
    try:
        drop(driver, gen)
    except Exception:  # noqa: BLE001 - the new generation is live; the next build clears what is left
        log.exception("dropping old generations failed; generation %d is live", gen)
    return got


def latest_change(conn) -> int:
    row = conn.execute(
        "SELECT coalesce(max(load_id), 0) FROM congress.loads WHERE status = 'ok' AND rows_changed > 0 "
        "AND job <> 'graph'"
    ).fetchone()
    conn.commit()
    return row[0]
