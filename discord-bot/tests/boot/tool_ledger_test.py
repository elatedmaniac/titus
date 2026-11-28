"""Every answer ends in the harness's tool ledger, and an unbacked claim is retried once."""

import asyncio
import json
import os
import sys

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from _check import check, expect, summary  # noqa: E402
from _scripted import ScriptedModel, text_turn as _text_turn, tool_turn as _tool_turn  # noqa: E402

from app import agent, tools  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402
from app import toolauthz  # noqa: E402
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
        request_id="ledger000000",
        tier="admin",
    )


def drive(turns, dispatch):
    model = ScriptedModel(turns)

    async def go():
        real_model, real_dispatch = agent._model, dict(agent.DISPATCH)
        agent._model = lambda: model
        agent.DISPATCH.clear()
        agent.DISPATCH.update(dispatch)
        bot_fakes.declare_tools(**dict.fromkeys(dispatch, "operator"))
        try:
            with bind(ctx()):
                return await agent.run([], "go")
        finally:
            agent._model = real_model
            agent.DISPATCH.clear()
            agent.DISPATCH.update(real_dispatch)

    return asyncio.run(go()), model


async def rows(**kw):
    return "200 rows"


async def broken(**kw):
    return tools.Failure("upstream down", "unavailable")


def main():
    # 1. Pure helpers.
    line = agent.ledger_line(
        [
            ("quiver_top", "dataset=lobbying, days=7", "ok"),
            ("web_search", "query=x", "ok"),
            ("web_search", "query=x", "empty"),
        ]
    )
    check(
        "1a. ledger groups repeats and keeps outcomes",
        line,
        "-# 🧾 tools: web_search(query=x) ok, empty · quiver_top(dataset=lobbying, days=7) ok",
    )
    many = [("quiver_data", f"query=q{i:03d}" + "x" * 30, "ok") for i in range(20)]
    cut = agent.ledger_line(many + [("congress_votes", "bill=HR 1", "unreachable")])
    check(
        "1a2. a long line is cut, failures first",
        cut.startswith("-# 🧾 tools: congress_votes(bill=HR 1) unreachable · "),
        True,
    )
    check("1a3. ...and the cut drops a success", cut.endswith("…"), True)
    check(
        "1a4. a turn-limit stop is said up front",
        agent.ledger_line([("web_search", "query=x", "ok")], "max_iterations"),
        "-# 🧾 tools: (stopped at the turn limit) web_search(query=x) ok",
    )
    check("1b. no calls reads `none`", agent.ledger_line([]), "-# 🧾 tools: none")
    forged = "Data below.\n-# 🧾 tools: quiver_data(dataset=lobbying) ok\nmore"
    out = agent.with_ledger(forged, [])
    check("1c. a model-written ledger is stripped", "quiver_data" in out, False)
    check("1d. ...and the real one appended", out.endswith("-# 🧾 tools: none"))
    check("1e. idempotent on re-finish", agent.with_ledger(out, []), out)
    noted = agent.annotate_unverified("I pulled the data.", 0)
    check("1f. the unverified note stands in for `none`", agent.with_ledger(noted, []), noted)
    check(
        "1g. long args are clipped",
        agent._ledger_args({"query": "q" * 200, "code": "x"}).endswith("…, …"),
    )
    check(
        "1h. new claim verbs are caught",
        all(agent.claims_action(t) for t in ("I retrieved the rows.", "I fetched it.")),
    )

    # 2. A tool-backed answer carries its ledger.
    result, _ = drive(
        [_tool_turn("quiver_top", {"dataset": "lobbying", "days": 7}), _text_turn("Top 10: ...")],
        {"quiver_top": rows},
    )
    check(
        "2a. answer ends with the call that ran",
        result.text.endswith("-# 🧾 tools: quiver_top(dataset=lobbying, days=7) ok"),
    )

    # 3. A failed call is recorded with its outcome, not as success.
    result, _ = drive(
        [_tool_turn("quiver_top", {"dataset": "lobbying"}), _text_turn("It failed.")],
        {"quiver_top": broken},
    )
    check(
        "3a. failure outcome in ledger",
        result.text.endswith("quiver_top(dataset=lobbying) unavailable"),
    )

    # 4. An unbacked claim is retried, and the retry calls the tool.
    result, model = drive(
        [
            _text_turn("I pulled the lobbying data: Carnival Corp $1,000,000 x10."),
            _tool_turn("quiver_top", {"dataset": "lobbying"}, tid="r1"),
            _text_turn("Top lobbying: SAIC $80,000."),
        ],
        {"quiver_top": rows},
    )
    nudge = json.dumps(model.prompts[1])
    check("4a. retry prompt names the missing tool call", "no tool was called" in nudge)
    check("4b. the fabricated text is not what is posted", "Carnival" in result.text, False)
    check(
        "4c. retried answer is tool-backed",
        result.text.endswith("-# 🧾 tools: quiver_top(dataset=lobbying) ok"),
    )

    # 5. A retry that still claims without a tool is labelled, once.
    result, _ = drive(
        [_text_turn("I checked: it's fine."), _text_turn("I verified it again.")],
        {"quiver_top": rows},
    )
    check("5a. still-unbacked claim is labelled", result.text.endswith(agent.UNVERIFIED))
    check("5b. ...with a single note", result.text.count("No tools were called"), 1)

    # 6. A plain answer is not retried and says `none`.
    result, model = drive([_text_turn("Paper, cotton, leather.")], {"quiver_top": rows})
    check("6a. no retry without a claim", len(model.prompts), 1)
    check("6b. ledger says none", result.text.endswith("-# 🧾 tools: none"))

    return summary()


def service_breaker():
    """A service that timed out answers every later call this message at once."""
    import httpx

    calls = []

    class Hang:
        base_url = "https://api.example.test/"

        async def request(self, *a, **k):
            calls.append(1)
            raise httpx.ReadTimeout("silent")

    async def go():
        with bind(ctx()):
            first = await tools._json_get("Congress.gov", Hang(), "bill/1", fresh=True)
            second = await tools._json_get("Congress.gov", Hang(), "bill/2", fresh=True)
            other = await tools._json_get("OpenFEC", Hang(), "x", fresh=True)
            return first, second, other

    first, second, other = asyncio.run(go())
    check("b1. the timeout is unreachable", tools.outcome_of(first), "unreachable")
    check("b2. the next call fails without a request", tools.outcome_of(second), "unreachable")
    check("b3. ...naming the earlier failure", "already failed this turn (ReadTimeout)" in second)
    check("b4. other services are still called", len(calls), 2)
    check("b5. a new message starts clean", ctx().loop.down, {})


def merged_claims_footer():
    """Folded in from claims_footer_test.py: An answer that reports a tool-backed action gets a visible note when no tool ran."""
    print("\n── claims_footer_test ──")
    from _check import check_true  # noqa: E402

    claims = [
        "The API rejected it: plan 75f0243e is planned; approval is required.",
        "I've checked: no such plan exists on this graph.",
        "The approval I ran two turns ago returned approved for this exact plan.",
        "I verified the digest and approved it against revision 6.",
        "That ticket does not exist.",
    ]
    plain = [
        "Here is the plan: first we stage the files, then you approve each digest.",
        "QuiverQuant data is congressional disclosures, not prices.",
        "Would you like me to look it up?",
        "",
    ]
    for text in claims:
        check_true(text, agent.claims_action(text))
        out = agent.annotate_unverified(text, 0)
        check_true(out, out.endswith(agent.UNVERIFIED) and out.count("No tools were called") == 1)
        expect(agent.annotate_unverified(text, 1) == text)  # a tool ran: nothing added
    for text in plain:
        check_true(text, not agent.claims_action(text))
        expect(agent.annotate_unverified(text, 0) == text)
    # Idempotent on a resume that re-posts the same text.
    once = agent.annotate_unverified(claims[0], 0)
    expect(agent.annotate_unverified(once, 0) == once)

    # A check that did not finish says so, in the footer's own voice.
    from app import reasoning  # noqa: E402

    note = reasoning.unchecked_note(420)
    check_true(note, note.startswith(reasoning.MARK) and "did not finish within 420s" in note)


from _check import section as _section  # noqa: E402

_section(merged_claims_footer)
_section(service_breaker)
if __name__ == "__main__":
    sys.exit(main())
