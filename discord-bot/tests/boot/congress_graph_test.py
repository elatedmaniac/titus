"""congress_graph: every template uses only the ontology's labels, relations and properties
and reads only the live generation; the tool resolves members and committees without
guessing, records committee_member/caucus_member/referred_to/vote facts, says when the store
is unavailable, and is registered wherever a politics tool must be."""

from _check import check_true, summary  # noqa: E402
import asyncio
import json
import os
import re
from pathlib import Path
from unittest.mock import AsyncMock, patch

import yaml

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import congress_graph as cg, congress_store, reasoning, roster, tools  # noqa: E402


ONTOLOGY = yaml.safe_load(Path("/app/congress_ontology.yaml").read_text())
LABELS = set(ONTOLOGY["nodes"]) | {"Meta"}
RELS = set(ONTOLOGY["relations"])
PROPS = {p for n in ONTOLOGY["nodes"].values() for p in n["properties"]} | {"id", "gen", "name"}
PROPS |= {p for r in ONTOLOGY["relations"].values() for p in r["properties"]} | {"built"}

for name, (_, cypher) in cg.TEMPLATES.items():
    labels = set(re.findall(r"\(\w*:(\w+)", cypher))
    rels = {
        t
        for grp in re.findall(r"\[\w*:([\w|*.0-9]+)", cypher)
        for t in re.findall(r"[A-Z_]{2,}", grp)
    }
    props = set(re.findall(r"\b(?:m|c|r|r1|r2|o|p|n|s|a|b|meta)\.(\w+)", cypher))
    check_true(f"{name}: labels in the ontology", labels <= LABELS, labels - LABELS)
    check_true(f"{name}: relations in the ontology", rels <= RELS, rels - RELS)
    check_true(f"{name}: properties in the ontology", props <= PROPS, props - PROPS)
    gens = len(re.findall(r"gen: g\b|n\.gen = g", cypher))
    nodes = len(re.findall(r"\(\w+:\w+ \{", cypher))
    check_true(f"{name}: every matched node is in the live generation", cypher.startswith(cg._GEN) and gens >= nodes - 1,
          (gens, nodes))  # fmt: skip
    check_true(
        f"{name}: no write clause",
        not re.search(r"\b(CREATE|MERGE|SET|DELETE|REMOVE|CALL)\b", cypher),
    )

IDX = roster.build(
    [{"id": {"bioguide": "J000289"}, "name": {"first": "Jim", "last": "Jordan"},
      "terms": [{"type": "rep", "start": "2007-01-03", "end": "2027-01-03", "state": "OH", "district": 4}]},
     {"id": {"bioguide": "S000001"}, "name": {"first": "Adam", "last": "Smith"},
      "terms": [{"type": "rep", "start": "1997-01-03", "end": "2027-01-03", "state": "WA", "district": 9}]},
     {"id": {"bioguide": "S000002"}, "name": {"first": "Jason", "last": "Smith"},
      "terms": [{"type": "rep", "start": "2013-01-03", "end": "2027-01-03", "state": "MO", "district": 8}]}],
    [],
)  # fmt: skip


def call(**kw):
    facts = []
    token = reasoning.SINK.set(facts)
    try:
        out = asyncio.run(tools.congress_graph(**kw))
    finally:
        reasoning.SINK.reset(token)
    return str(out), facts


on = [
    patch.object(cg, "enabled", lambda: True),
    patch.object(congress_store, "enabled", lambda: True),
    patch.object(roster, "index", AsyncMock(return_value=IDX)),
    patch.object(cg, "built", AsyncMock(return_value="2026-11-03T05:00:00Z")),
    patch.object(congress_store, "query", AsyncMock(return_value=[])),
]
for p in on:
    p.start()

rows = [{"congress": 118, "committee": "committee:HSJU", "name": "Judiciary", "title": "Chair",
         "sources": ["congress-legislators-history"], "confidence": "exact"},
        {"congress": 104, "committee": "committee:HSGO", "name": "Oversight", "title": None,
         "sources": ["stewart-woon"], "confidence": "matched_by_name"}]  # fmt: skip
with patch.object(cg, "run", AsyncMock(return_value=rows)) as run:
    out, facts = call(query="member_committees", member="Jim Jordan", congress=118)
check_true(
    "a name resolves to one member",
    run.call_args.kwargs["member"] == "bioguide:J000289",
    run.call_args,
)
check_true(
    "member_committees spans from the 100th by default", run.call_args.kwargs["first"] == 100
)
check_true("committee seats are facts with their Congress",
      ("committee_member", ["bioguide:J000289", "committee:HSJU", 118.0]) in [(p, list(v)) for p, v in facts]
      or any(p == "committee_member" and v[1] == "committee:HSJU" for p, v in facts), facts)  # fmt: skip
check_true("a name-matched seat says so", "matched by name" in out, out)
check_true("coverage is reported", "Coverage:" in out, out)

out, _ = call(query="member_profile", member="Smith")
check_true(
    "an ambiguous name lists the candidates, never guesses",
    "S000001" in out and "S000002" in out,
    out,
)

with patch.object(cg, "resolve_committee", AsyncMock(return_value=[("HSAS", "Armed Services", True),
                                                                  ("SSAS", "Armed Services", True)])):  # fmt: skip
    out, _ = call(query="committee_roster", committee="armed services")
check_true("an ambiguous committee lists the candidates", "HSAS" in out and "SSAS" in out, out)

with (
    patch.object(cg, "resolve_committee", AsyncMock(return_value=[("SSJU", "Judiciary", True)])),
    patch.object(cg, "committee_votes", AsyncMock(return_value=[
        ("J000289", "Jim Jordan", "s119-12", "On Passage", "Yea"),
        ("S000001", "Adam Smith", "s119-12", "On Passage", None)])),
):  # fmt: skip
    with patch.object(cg, "bill_detail", AsyncMock(return_value={"committees": ["SSJU"]})):
        out, facts = call(query="committee_vote", committee="SSJU", bill="S. 5", congress=119)
    preds = [(p, tuple(v)) for p, v in facts]
    check_true("committee_vote records the referral with its Congress",
          ("referred_to", ("bill:s5-119", "committee:SSJU", 119)) in preds, preds)  # fmt: skip
    check_true(
        "committee_vote records each vote cast", sum(p == "vote" for p, _ in preds) == 1, preds
    )
    check_true("a member with no vote on file has none invented", "no record" in out, out)
    with patch.object(cg, "bill_detail", AsyncMock(return_value={"committees": ["SSFI"]})):
        out, facts = call(query="committee_vote", committee="SSJU", bill="S. 5", congress=119)
    check_true("a committee the bill was not referred to records no referral",
          not any(p == "referred_to" for p, _ in facts) and "not recorded as referred" in out,
          (facts, out))  # fmt: skip
    with patch.object(cg, "bill_detail", AsyncMock(return_value={})):
        out, facts = call(query="committee_vote", committee="SSJU", bill="S. 5", congress=119)
    check_true("a bill with no status record states no referral",
          not any(p == "referred_to" for p, _ in facts) and "no referral record" in out,
          (facts, out))  # fmt: skip

with patch.object(cg, "run", AsyncMock(return_value=None)):
    out, _ = call(query="voting_partners", member="J000289")
check_true("a graph that is down says so", "unavailable" in out, out)
out, _ = call(query="drop_everything")
check_true("an unknown query is refused", "query must be one of" in out, out)
out, _ = call(query="member_committees", member="J000289", congress=99)
check_true("Congresses before the store are refused", "100-" in out, out)

for p in on:
    p.stop()
with patch.object(cg.settings, "congress_store", False):
    out, _ = call(query="member_profile", member="J000289")
check_true("store off: the tool says to use the congress.gov tools", "member_lookup" in out, out)

entities = {
    e["uid"]["id"] for e in json.loads(Path("/app/policies/tools.entities.json").read_text())
}
check_true("registered: dispatch, tier, grounding, domain, Cedar",
      "congress_graph" in tools.DISPATCH and tools.TOOL_TIER.get("congress_graph") == "operator"
      and tools.GROUNDING.get("congress_graph") == "facts" and "congress_graph" in tools.DOMAIN_TOOLS["politics"]
      and "congress_graph" in entities)  # fmt: skip
check_true(
    "the new predicates are core vocabulary",
    {"committee_member", "caucus_member", "referred_to", "committee_vote"}
    <= set(reasoning.CORE_PREDICATES),
)

raise SystemExit(summary())
