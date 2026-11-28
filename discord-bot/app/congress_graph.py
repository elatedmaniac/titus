"""The congress graph (congress-graph, rebuilt by congress-sync; congress/sync/ontology.yaml)
and the vote queries the congress store answers, behind named templates: the model picks a
template and its arguments, never writes Cypher or SQL.

Every graph template matches on the live generation, (:Meta {name: 'congress'}).gen, so a
rebuild in progress is never seen. Sessions are READ sessions with a timeout and a row cap.
Individual roll-call votes are not in the graph; the vote templates read congress-db.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from . import congress_store
from .config import settings

log = logging.getLogger("discord-bot.congress_graph")
TIMEOUT = 5.0
ROW_CAP = 200
_driver: Any = None
_GEN = "MATCH (meta:Meta {name: 'congress'}) WITH meta.gen AS g "

# name: (description for the tool schema, Cypher). Parameters: $member, $other, $committee,
# $caucus, $congress, $first, $last, $limit; ids are graph ids ('bioguide:X', 'committee:SSAS').
TEMPLATES: dict[str, tuple[str, str]] = {
    "member_profile": (
        "a member's party, seat, social accounts and caucuses",
        _GEN + "MATCH (m:Member {id: $member, gen: g}) "
        "OPTIONAL MATCH (m)-[:HAS_ACCOUNT]->(s:SocialAccount {gen: g}) "
        "WITH g, m, collect(s.platform + ': ' + s.handle) AS social "
        "OPTIONAL MATCH (m)-[r:IN_CAUCUS]->(c:Caucus {gen: g}) "
        "RETURN m {.*} AS member, social, collect(CASE WHEN c IS NULL THEN NULL ELSE "
        "{id: c.id, name: c.name, congress: r.congress, sources: r.sources, restricted: r.restricted} END) AS caucuses",
    ),
    "member_committees": (
        "a member's committee and subcommittee seats by Congress (first..last)",
        _GEN + "MATCH (m:Member {id: $member, gen: g})-[r:MEMBER_OF]->(c:Committee {gen: g}) "
        "WHERE r.congress >= $first AND r.congress <= $last "
        "OPTIONAL MATCH (c)-[:SUBCOMMITTEE_OF]->(p:Committee {gen: g}) "
        "RETURN r.congress AS congress, c.id AS committee, coalesce(p.name + ': ', '') + c.name AS name, "
        "r.title AS title, r.sources AS sources, r.confidence AS confidence "
        "ORDER BY congress DESC, p IS NOT NULL, name LIMIT $limit",
    ),
    "committee_roster": (
        "who sat on a committee in a Congress, by rank",
        _GEN + "MATCH (c:Committee {id: $committee, gen: g})<-[r:MEMBER_OF]-(m:Member {gen: g}) "
        "WHERE r.congress = $congress "
        "RETURN m.id AS member, m.name AS name, m.party AS party, m.state AS state, r.title AS title, "
        "r.rank AS rank, r.sources AS sources, r.confidence AS confidence "
        "ORDER BY r.title IS NULL, r.rank, name LIMIT $limit",
    ),
    "caucus_members": (
        "a caucus's members in a Congress",
        _GEN + "MATCH (c:Caucus {id: $caucus, gen: g})<-[r:IN_CAUCUS]-(m:Member {gen: g}) "
        "WHERE r.congress = $congress "
        "RETURN m.id AS member, m.name AS name, m.party AS party, m.state AS state, r.role AS role, "
        "r.sources AS sources, r.restricted AS restricted ORDER BY name LIMIT $limit",
    ),
    "voting_partners": (
        "the members a member voted with most in a Congress (agreement on yea/nay votes)",
        _GEN + "MATCH (m:Member {id: $member, gen: g})-[r:VOTED_WITH]->(o:Member {gen: g}) "
        "WHERE r.congress = $congress "
        "RETURN o.id AS member, o.name AS name, o.party AS party, o.state AS state, "
        "r.agreement AS agreement, r.shared AS shared ORDER BY r.agreement DESC LIMIT $limit",
    ),
    "shared_committees": (
        "committees two members sat on together, and in which Congresses",
        _GEN + "MATCH (a:Member {id: $member, gen: g})-[r1:MEMBER_OF]->(c:Committee {gen: g})"
        "<-[r2:MEMBER_OF]-(b:Member {id: $other, gen: g}) WHERE r1.congress = r2.congress "
        "RETURN c.id AS committee, c.name AS name, collect(DISTINCT r1.congress) AS congresses "
        "ORDER BY size(congresses) DESC LIMIT $limit",
    ),
    "path": (
        "the shortest chain of committees, caucuses, bills and districts linking two members",
        _GEN + "MATCH (a:Member {id: $member, gen: g}), (b:Member {id: $other, gen: g}) "
        "MATCH p = shortestPath((a)-[:MEMBER_OF|IN_CAUCUS|SPONSORED|COSPONSORED|REPRESENTED*..4]-(b)) "
        "WHERE all(n IN nodes(p) WHERE n.gen = g) "
        "RETURN [n IN nodes(p) | coalesce(n.name, n.title, n.id)] AS names, [n IN nodes(p) | n.id] AS ids, "
        "[r IN relationships(p) | type(r) + coalesce(' ' + toString(r.congress), '')] AS links",
    ),
}
VOTE_TEMPLATES = {
    "vote_record": "how a member voted on a bill's roll calls (or on bills with a subject)",
    "committee_vote": "how the members of a committee voted on a bill referred to it",
    "bill_record": "a bill's sponsor, cosponsors, committees, subjects and roll calls",
}
QUERIES = (*TEMPLATES, *VOTE_TEMPLATES)


def enabled() -> bool:
    return bool(
        settings.congress_store and settings.congress_graph_url and settings.congress_graph_password
    )


def _get_driver():
    global _driver
    if _driver is None:
        import neo4j

        _driver = neo4j.AsyncGraphDatabase.driver(
            settings.congress_graph_url,
            auth=("neo4j", settings.congress_graph_password),
            connection_timeout=3,
            max_connection_pool_size=4,
        )
    return _driver


async def run(template: str, **params: Any) -> list[dict] | None:
    """Rows of a graph template, or None when the graph is off or unreachable."""
    if not enabled() or template not in TEMPLATES:
        return None
    import neo4j

    query = TEMPLATES[template][1]
    params.setdefault("limit", 50)
    params["limit"] = max(1, min(int(params["limit"]), ROW_CAP))

    async def read(tx):
        result = await tx.run(query, **params)
        return [r.data() async for r in result]

    try:
        async with _get_driver().session(default_access_mode=neo4j.READ_ACCESS) as s:
            return await asyncio.wait_for(s.execute_read(read), TIMEOUT)
    except Exception as exc:  # noqa: BLE001 - the caller reports the graph as unavailable
        log.warning("congress graph %s failed kind=%s", template, type(exc).__name__)
        return None


async def built() -> str | None:
    """When the live generation was built."""
    if not enabled():
        return None
    try:
        async with _get_driver().session() as s:
            rec = await (
                await s.run("MATCH (m:Meta {name: 'congress'}) RETURN toString(m.built) AS b")
            ).single()
            return rec["b"] if rec else None
    except Exception:  # noqa: BLE001
        return None


# ---- the vote templates, from congress-db ----


async def bill_rollcalls(bill_id: str) -> list[tuple] | None:
    return await congress_store.query(
        "SELECT r.rollcall_id, r.chamber, r.date, r.question, r.result, r.yea, r.nay, r.session, r.clerk_number "
        "FROM congress.rollcall r WHERE r.bill_id = %s ORDER BY r.date, r.number",
        (bill_id,),
    )


async def rollcall_positions(
    chamber: str, congress: int, session: int, clerk_number: int
) -> tuple[str, list[dict]] | None:
    """Every member's position on one roll call, found by the numbers congress.gov uses
    (chamber, Congress, session, the clerk's roll number), as (rollcall_id, rows) in the
    shape of congress.gov's house-vote member results. ("", []) when the store has no such
    roll call (Voteview lags the floor); None when the store is down."""
    rows = await congress_store.query(
        "SELECT DISTINCT ON (v.bioguide) r.rollcall_id, v.bioguide, m.first, m.last, "
        "upper(left(coalesce(t.party, '?'), 1)), t.state, v.position "
        "FROM congress.rollcall r JOIN congress.vote v "
        "  ON v.congress = r.congress AND v.rollcall_id = r.rollcall_id "
        "JOIN congress.member m ON m.bioguide = v.bioguide "
        "LEFT JOIN congress.term t ON t.bioguide = v.bioguide AND t.chamber = r.chamber "
        "  AND r.date BETWEEN t.start_date AND t.end_date "
        "WHERE r.chamber = %s AND r.congress = %s AND r.session = %s AND r.clerk_number = %s "
        "ORDER BY v.bioguide, t.start_date DESC",
        (chamber.lower(), congress, session, clerk_number),
    )
    if rows is None:
        return None
    if not rows:
        return "", []
    keys = ("bioguideID", "firstName", "lastName", "voteParty", "voteState", "voteCast")
    return rows[0][0], [dict(zip(keys, r[1:], strict=True)) for r in rows]


async def member_votes(
    bioguide: str, bill_id: str | None, subject: str | None, limit: int
) -> list[tuple] | None:
    if bill_id:
        return await congress_store.query(
            "SELECT r.bill_id, r.rollcall_id, r.date, r.question, v.position FROM congress.vote v "
            "JOIN congress.rollcall r ON r.rollcall_id = v.rollcall_id AND r.congress = v.congress "
            "WHERE v.bioguide = %s AND r.bill_id = %s ORDER BY r.date LIMIT %s",
            (bioguide, bill_id, limit),
        )
    return await congress_store.query(
        "SELECT r.bill_id, r.rollcall_id, r.date, r.question, v.position FROM congress.vote v "
        "JOIN congress.rollcall r ON r.rollcall_id = v.rollcall_id AND r.congress = v.congress "
        "JOIN congress.bill_subject s ON s.bill_id = r.bill_id "
        "WHERE v.bioguide = %s AND lower(s.subject) = lower(%s) ORDER BY r.date DESC LIMIT %s",
        (bioguide, subject, limit),
    )


async def committee_votes(committee_id: str, bill_id: str, limit: int) -> list[tuple] | None:
    """Each member of the committee in the bill's Congress, and their position on each of
    the bill's roll calls in the committee's own chamber (both chambers for a joint one)."""
    return await congress_store.query(
        "SELECT DISTINCT a.bioguide, m.official_full, r.rollcall_id, r.question, v.position "
        "FROM congress.rollcall r JOIN congress.committee_assignment a "
        "  ON a.committee_id = %s AND a.congress = r.congress "
        "JOIN congress.committee c ON c.committee_id = a.committee_id "
        "  AND (c.chamber = 'joint' OR c.chamber = r.chamber) "
        "JOIN congress.member m ON m.bioguide = a.bioguide "
        "LEFT JOIN congress.vote v ON v.congress = r.congress AND v.rollcall_id = r.rollcall_id "
        "  AND v.bioguide = a.bioguide "
        "WHERE r.bill_id = %s ORDER BY r.rollcall_id, m.official_full LIMIT %s",
        (committee_id, bill_id, limit),
    )


async def bill_detail(bill_id: str) -> dict | None:
    rows = await congress_store.query(
        "SELECT b.bill_id, coalesce(b.short_title, b.title), b.sponsor_bioguide, b.introduced, b.latest_action, "
        "b.policy_area, b.status, (SELECT count(*) FROM congress.bill_cosponsor c WHERE c.bill_id = b.bill_id), "
        "(SELECT array_agg(committee_id) FROM congress.bill_committee c WHERE c.bill_id = b.bill_id), "
        "(SELECT array_agg(subject ORDER BY subject) FROM congress.bill_subject s WHERE s.bill_id = b.bill_id) "
        "FROM congress.bill b WHERE b.bill_id = %s",
        (bill_id,),
    )
    if rows is None:
        return None
    if not rows:
        return {}
    keys = ("bill_id", "title", "sponsor", "introduced", "latest_action", "policy_area", "status",
            "cosponsors", "committees", "subjects")  # fmt: skip
    return dict(zip(keys, rows[0], strict=True))


async def resolve_committee(text: str) -> list[tuple[str, str, bool]] | None:
    """(committee_id, name, current) for an id or the words of a name, full committees first."""
    t = (text or "").strip()
    if not t:
        return []
    words = [
        w
        for w in t.lower().replace(",", " ").split()
        if w not in ("committee", "on", "the", "of", "and")
    ]
    return await congress_store.query(
        "SELECT c.committee_id, c.name, c.last_congress IS NULL FROM congress.committee c "
        "WHERE upper(c.committee_id) = upper(%s) OR (%s::text[] <> '{}' AND NOT EXISTS ("
        "  SELECT 1 FROM unnest(%s::text[]) w WHERE NOT (lower(c.name) LIKE '%%' || w || '%%' OR EXISTS ("
        "    SELECT 1 FROM congress.committee_name n WHERE n.committee_id = c.committee_id "
        "    AND lower(n.name) LIKE '%%' || w || '%%')))) "
        "ORDER BY upper(c.committee_id) = upper(%s) DESC, c.parent_id IS NOT NULL, c.last_congress IS NOT NULL, "
        "length(c.name) LIMIT 8",
        (t, words, words, t),
    )


async def resolve_caucus(text: str) -> list[tuple[str, str]] | None:
    t = (text or "").strip().lower()
    if not t:
        return []
    words = [
        w
        for w in t.replace(",", " ").split()
        if w not in ("caucus", "the", "congressional", "house")
    ]
    return await congress_store.query(
        "SELECT c.caucus_id, c.name FROM congress.caucus c WHERE c.caucus_id = %s OR (%s::text[] <> '{}' AND "
        "NOT EXISTS (SELECT 1 FROM unnest(%s::text[]) w WHERE lower(c.name) NOT LIKE '%%' || w || '%%')) "
        "ORDER BY c.caucus_id = %s DESC, (SELECT count(*) FROM congress.caucus_membership m "
        "WHERE m.caucus_id = c.caucus_id) DESC LIMIT 8",
        (t, words, words, t),
    )
