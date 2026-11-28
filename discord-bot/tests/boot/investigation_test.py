"""Investigations: a larger turn budget, a research scratchpad, and compaction of old results."""

from _check import check, summary  # noqa: E402

import asyncio
import os

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from unittest.mock import patch  # noqa: E402

from _scripted import ScriptedModel, tool_turn as _tool_turn  # noqa: E402

from app import agent, reasoning, toolauthz, tools  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind, current  # noqa: E402
import fakes as bot_fakes  # noqa: E402

toolauthz.load_policy()


def ctx():
    async def never(_item):
        return False

    async def no_file(_n, _b):
        return None

    return RequestContext(
        google_email="max@x.io",
        discord_id="1",
        channel_id="1",
        thread_id="1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=never,
        emit_file=no_file,
        request_id="invest000000",
        tier="admin",
    )


BIG = tools._untrusted(
    "GLEIF Legal Entity Identifier records. Parent links are self-reported.\n"
    + "\n".join(
        f"- ACME {i} LTD · LEI 5493000000000000{i:04d} · VG · https://x.example/{i}"
        for i in range(40)
    )
)


MSFT, KING_MT = "lei:INR2EJN1ERAN0W5ZP974", "lei:KINGMALTA00000000001"


async def end_to_end():
    """5. Tool facts recorded per call by the harness, then the answer's claims checked."""

    async def fake_lei(**kw):
        reasoning.record("name", KING_MT, "King.com Limited")
        reasoning.record("created", KING_MT, "2007-03-14T00:00:00Z")
        reasoning.record("ultimate_parent", KING_MT, MSFT)
        reasoning.record("name", MSFT, "MICROSOFT CORPORATION")
        reasoning.record("bogus_predicate", "x")
        return "ok"

    real = dict(agent.DISPATCH)
    agent.DISPATCH["lei_lookup"] = fake_lei
    try:
        with bind(ctx()):
            await agent._run_tool("lei_lookup", {"lei": "KINGMALTA00000000001"})
            facts = list(current().loop.facts)
            check("5a. the harness files the call's facts", len(facts), 4)
            check(
                "5b. dates normalized, source is the ledger call",
                ("created", (KING_MT, "2007-03-14"), "S1 lei_lookup(…)") in facts
                or any(
                    f[0] == "created"
                    and f[1][1] == "2007-03-14"
                    and f[2].startswith("S1 lei_lookup")
                    for f in facts
                ),
            )
            brief = tools.unwrapped(await tools.research_brief())
            check("5c. research_brief sees them", "ultimate_parent(" in brief)
            claims = [
                reasoning.Claim(
                    sentence="Microsoft acquired King.com in 2007.",
                    predicate="acquired",
                    args=["Microsoft", "King.com", "2007"],
                ),
                reasoning.Claim(
                    sentence="King.com is ultimately owned by Microsoft.",
                    predicate="ultimate_parent",
                    args=["King.com", "Microsoft"],
                ),
            ]
            extractor = ScriptedModel(
                structured=lambda om: om(claims=[reasoning.typed(c) for c in claims])
            )
            result = agent.AgentResult(
                text="Microsoft acquired King.com in 2007.", stop_reason="end_turn", turns=1
            )
            with patch.object(agent, "_model", lambda: extractor):
                await agent._check_claims(result)
            check("5d. answer gets the footer", reasoning.MARK in result.text)
            check(
                "5e. ...flagging the acquisition", "unverified: “Microsoft acquired" in result.text
            )
            check("5f. ...and counting the proved claim", "1 proved" in result.text)
            check(
                "5g. the extractor is told never to judge",
                "do not judge" in extractor.structured_prompts[0][0],
            )
    finally:
        agent.DISPATCH.clear()
        agent.DISPATCH.update(real)

    with bind(ctx()):
        result = agent.AgentResult(text="Hello.", stop_reason="end_turn", turns=1)
        boom = ScriptedModel(structured=lambda om: om(claims=[]))
        with patch.object(agent, "_model", lambda: boom):
            await agent._check_claims(result)
        check(
            "5h. no facts, no check, no model call",
            (result.text, boom.structured_prompts),
            ("Hello.", []),
        )


async def empty_search_facts():
    """6. The agent keeps the facts of a search that came back empty (its no_match), and the
    open web waits for the record a question names."""

    async def fake_lei(**kw):
        reasoning.record("no_match", "gleif", kw.get("query"))
        return tools.Failure("GLEIF has no legal entity matching that.", "empty")

    async def fake_web(**kw):
        return "results"

    real = dict(agent.DISPATCH)
    agent.DISPATCH["lei_lookup"] = fake_lei
    agent.DISPATCH["web_search"] = fake_web
    try:
        with bind(ctx()):
            current().loop.question = "Is Dot Matrix Ltd a shell company?"
            refused = await agent._run_tool("web_search", {"query": "Dot Matrix Ltd"})
            check(
                "6a. the web waits for the record the question names",
                ("Consult the record before the web" in refused, "lei_lookup" in refused),
                (True, True),
            )
            await agent._run_tool("lei_lookup", {"query": "Dot Matrix Ltd"})
            check(
                "6b. an empty search's no_match fact is filed",
                [f[:2] for f in current().loop.facts],
                [("no_match", ("gleif", "Dot Matrix Ltd"))],
            )
            check(
                "6c. ...and the web is then allowed",
                await agent._run_tool("web_search", {"query": "Dot Matrix Ltd"}),
                "results",
            )
        with bind(ctx()):
            current().loop.question = "What is a mango?"
            check(
                "6d. a question that names no record goes straight to the web",
                await agent._run_tool("web_search", {"query": "mango"}),
                "results",
            )
    finally:
        agent.DISPATCH.clear()
        agent.DISPATCH.update(real)


async def lookup(**kw):
    return BIG


async def search(**kw):
    return "nothing much"


def drive(turns, dispatch, logged=None):
    model = ScriptedModel(turns, final="Here is what the records show.")

    async def fake_log(kind, text, evidence=None):
        if logged is not None:
            logged.append((kind, text))
        return "Logged note on TKT-1."

    async def go():
        real_model, real_dispatch = agent._model, dict(agent.DISPATCH)
        agent._model = lambda: model
        agent.DISPATCH.clear()
        agent.DISPATCH.update(dispatch)
        bot_fakes.declare_tools(**dict.fromkeys(dispatch, "operator"))
        try:
            with bind(ctx()), patch.object(tools, "ticket_log", fake_log):
                result = await agent.run([], "investigate")
                return result, list(current().loop.ledger)
        finally:
            agent._model = real_model
            agent.DISPATCH.clear()
            agent.DISPATCH.update(real_dispatch)

    (result, ledger) = asyncio.run(go())
    return result, ledger, model


def main():
    # 1. Helpers.
    lines = agent.key_lines(BIG, rows=3)
    check("1a. key lines keep the header", lines.startswith("GLEIF Legal Entity Identifier"))
    check("1b. ...and the first rows only", lines.count("\n- ACME") == 3 and "ACME 3 " not in lines)
    check("1c. without the untrusted envelope", "untrusted_content" in lines, False)
    check(
        "1d. integrity tools are investigation tools", "offshore_node" in agent.INVESTIGATION_TOOLS
    )

    msgs = [
        {"role": "user", "content": [{"text": "q"}]},
        {
            "role": "user",
            "content": [{"toolResult": {"toolUseId": "a", "content": [{"text": BIG}]}}],
        },
        {"role": "assistant", "content": [{"text": "thinking"}]},
        {
            "role": "user",
            "content": [{"toolResult": {"toolUseId": "b", "content": [{"text": BIG}]}}],
        },
    ]
    check("1e. compacts older long results", agent.compact(msgs), 1)
    old = msgs[1]["content"][0]["toolResult"]["content"][0]["text"]
    check(
        "1f. compacted text says so and keeps key lines",
        agent.COMPACTED in old and "ACME 0 LTD" in old and "ACME 30 " not in old,
    )
    check("1g. compacted text is still untrusted data", old.startswith("<untrusted_content>"))
    check(
        "1h. the latest result is kept whole",
        msgs[3]["content"][0]["toolResult"]["content"][0]["text"],
        BIG,
    )
    check("1i. compaction is idempotent", agent.compact(msgs), 0)
    check("1j. the question is never touched", msgs[0]["content"][0]["text"], "q")

    # 2. An ordinary message stops at max_iterations. Twenty paid searches under a user who
    # refuses the budget card: with the declined-retry stop off, the turn cap is what ends it.
    calls = [_tool_turn("web_search", {"query": f"q{i}"}, f"t{i}") for i in range(20)]
    with patch.object(settings, "max_declined_repeats", 0):
        result, ledger, _ = drive(calls, {"web_search": search})
    check("2a. ordinary run stops at max_iterations", len(ledger), settings.max_iterations)
    check("2b. ...and says it stopped", result.stop_reason, "max_iterations")
    # With the stop on (the default), the same model is stopped earlier: the budget allowance,
    # one refused card, then max_declined_repeats retries answered without a card.
    result, ledger, _ = drive(calls, {"web_search": search})
    expected = settings.metered_calls_per_run + 1 + settings.max_declined_repeats
    check("2c. a model retrying refused searches is stopped sooner", len(ledger), expected)
    check("2d. ...and the reason says so", result.stop_reason, "declined")

    # 3. An investigation gets the larger budget, records a scratchpad and logs it.
    logged = []
    calls = [_tool_turn("lei_lookup", {"query": f"acme {i}"}, f"t{i}") for i in range(16)]
    result, ledger, model = drive(calls, {"lei_lookup": lookup}, logged)
    check("3a. investigation runs past max_iterations", len(ledger), 16)
    check("3b. ...and finishes normally", result.stop_reason, "end_turn")
    check("3c. scratchpad logged to the ticket once", len(logged), 1)
    kind, text = logged[0] if logged else ("", "")
    check(
        "3d. as a note that fits the ticket's limit",
        kind == "note" and len(text) <= tools.NOTE_LIMIT,
    )
    check(
        "3e0. ...keeping the newest calls with their ids",
        "query=acme 15" in text and "LEI 5493000000000000" in text,
    )
    n = text.count("lei_lookup(")
    check(
        "3e1. ...and saying how many were omitted",
        n == 16 or f"({16 - n} earlier calls omitted)" in text,
    )
    check("3e. URLs are dropped from the note", "https://" in text, False)
    check(
        "3f. old results were compacted before later model calls",
        any(agent.COMPACTED in s for s in model.seen),
    )

    calls = [_tool_turn("lei_lookup", {"query": f"z {i}"}, f"t{i}") for i in range(40)]
    result, ledger, _ = drive(calls, {"lei_lookup": lookup}, [])
    check(
        "3g. an investigation still stops at its own limit",
        len(ledger),
        settings.investigation_max_iterations,
    )

    # 4. No investigation tool, no scratchpad note.
    logged = []
    drive([_tool_turn("web_search", {"query": "x"}, "t1")], {"web_search": search}, logged)
    check("4a. nothing logged without investigation tools", logged, [])

    asyncio.run(end_to_end())
    asyncio.run(empty_search_facts())

    raise SystemExit(summary())


main()
