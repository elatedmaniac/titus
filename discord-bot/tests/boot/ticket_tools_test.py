"""The six ticket tools: schemas, trimming, provenance, recall budget, closing, /ticket.

Covers both stores: the control-plane contract (docs/work-items-api.md, phase 3) through
the shared in-memory fake, and the legacy docling vault, where only log/handoff/close and
reading this thread's ticket are meaningful and the rest says what it needs.
"""

from _check import check, summary  # noqa: E402

import asyncio
import json
import os
import random
import time
from dataclasses import replace

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

import fake_tickets  # noqa: E402 — sibling module, see fake_tickets.py
from app import toolauthz, tools, ticket_client, ticket_commands  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import Approval, RequestContext, bind  # noqa: E402

OWNER = "eval@example.com"
TICKET_TOOLS = {
    "ticket_start",
    "ticket_log",
    "ticket_handoff",
    "ticket_recall",
    "ticket_update",
    "ticket_close",
}


def rendered(completed, state, nxt, evidence, questions=()):
    """The store's rendering, to prove the bot's trim always fits it."""
    lines = [f"- Completed: {completed}", f"- Current state: {state}", f"- Next step: {nxt}"]
    if evidence:
        lines.append(f"- Evidence: {'; '.join(evidence)}")
    if questions:
        lines.append(f"- Open questions: {'; '.join(questions)}")
    return "\n".join(lines)


def context(**overrides):
    async def approve(_item):
        return True

    async def emit(_name, _data):
        return None

    ctx = RequestContext(
        google_email=OWNER,  # an admin on the boot roster
        discord_id="1",
        channel_id="1",
        thread_id="thread-1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=approve,
        emit_file=emit,
        request_id="ticket-tools-test",
        tier="admin",
    )
    return replace(ctx, **overrides)


class FakeLink:
    async def task_bundle(self, discord_id, **kwargs):
        (op,) = kwargs["operations"]
        return {
            "grants": {"control-plane": f"grant-{op}"},
            "expires_at": time.time() + 300,
            "task_id": "task-1",
        }

    async def aclose(self):
        return None


async def workload_token(audience, _static):
    return f"workload-{audience}"


async def schemas():
    print("the tool surface")
    specs = {s["function"]["name"]: s["function"] for s in tools._TICKET}
    check(
        "1. exactly the six ticket tools, the two goal tools and report_publish are defined",
        set(specs),
        TICKET_TOOLS
        | {"goal_plan", "goal_milestone", "report_publish", "preference_note", "ticket_ask"},
    )
    check("1b. all are dispatchable", set(tools.DISPATCH) >= TICKET_TOOLS, True)
    check(
        "1c. no work_* tool is left anywhere",
        [n for n in (*tools.DISPATCH, *tools.TOOL_TIER) if n.startswith("work_")],
        [],
    )
    check("1d. recall is reader tier", tools.TOOL_TIER["ticket_recall"], "reader")
    check(
        "1e. the writers are operator tier",
        {n: tools.TOOL_TIER[n] for n in TICKET_TOOLS - {"ticket_recall"}},
        dict.fromkeys(TICKET_TOOLS - {"ticket_recall"}, "operator"),
    )
    check("1f. no ticket tool in private research", TICKET_TOOLS & tools.PRIVATE_TOOLS, set())
    check(
        "1g. ref is optional where offered",
        all(
            "ref" not in specs[n]["parameters"].get("required", [])
            for n in ("ticket_start", "ticket_recall")
        ),
    )
    check(
        "1h. ticket_log kinds",
        specs["ticket_log"]["parameters"]["properties"]["kind"]["enum"],
        ["note", "decision", "finding", "blocker"],
    )
    check(
        "1i. descriptions tell the model ids are optional",
        "Optional" in specs["ticket_recall"]["parameters"]["properties"]["ref"]["description"],
    )
    check("1j. close is approval-gated", "ticket_close" in tools.APPROVAL, True)
    check(
        "1k. the orchestrator role has all six",
        tools.ROLES["orchestrator"] >= TICKET_TOOLS,
        True,
    )
    check(
        "1l. research and datasci can log, hand off and recall, not start or close",
        all(
            {"ticket_log", "ticket_handoff", "ticket_recall"} <= tools.ROLES[r]
            and not {"ticket_start", "ticket_close"} & tools.ROLES[r]
            for r in ("research", "datasci")
        ),
    )
    entities = json.loads((toolauthz.POLICY_DIR / "tools.entities.json").read_text())
    groups = {
        e["uid"]["id"]: e["parents"][0]["id"]
        for e in entities
        if e["uid"]["type"] == "Tool" and e["uid"]["id"] in TICKET_TOOLS
    }
    check(
        "1m. Cedar groups match the tiers",
        groups,
        {n: tools.TOOL_TIER[n] for n in TICKET_TOOLS},
    )

    print("refs")
    check(
        "2. refs normalise to their own prefix",
        [tools.ticket_ref(v) for v in ("TKT-0013", "tkt-13", "WI-0012", "wi-12", " TKT-0100 ")],
        ["TKT-0013", "TKT-0013", "WI-0012", "WI-0012", "TKT-0100"],
    )
    check(
        "2b. anything else is not a ref",
        [tools.ticket_ref(v) for v in ("12", "../etc", "XX-0001", "TKT-", "")],
        [None] * 5,
    )

    print("handoff trimming always fits the store's block")
    rng = random.Random(7)
    worst = 0
    for _ in range(300):
        fields = ["x" * rng.randint(1, 900) for _ in range(3)]
        evidence = ["e" * rng.randint(1, 900) for _ in range(rng.randint(0, 12))]
        keep = rng.random() < 0.5
        if keep:
            evidence.append("UNVERIFIED: flag " + "u" * rng.randint(1, 300))
        questions, reserved = tools._open_questions(
            ["q" * rng.randint(1, 400) for _ in range(rng.randint(0, 5))]
        )
        c, s, n, e = tools.fit_checkpoint(
            *fields, evidence, keep_last=keep, block=tools.CHECKPOINT_BLOCK - reserved
        )
        worst = max(worst, len(rendered(c, s, n, e, questions)))
        if keep and not (e and e[-1].startswith("UNVERIFIED")):
            check("3b. the provenance flag survives trimming", False)
            break
    check("3. 300 random oversize handoffs (with questions) all fit 1400", worst <= 1400)
    c, s, n, e = tools.fit_checkpoint("done", "state", "next", ["a", "b"])
    check("3c. small handoffs pass untouched", (c, s, n, e), ("done", "state", "next", ["a", "b"]))
    check("3d. every cut is marked", tools.fit_checkpoint("y" * 900, "s", "n", [])[0].endswith("…"))

    print("refusals read as one line")
    listed = httpx.Response(
        422, json={"detail": [{"loc": ["body", "completed"], "msg": "Field required"}]}
    )
    check(
        "4. a pydantic error list becomes 'field: message'",
        tools.vault_detail(listed),
        "completed: Field required",
    )


async def control_plane():
    print("the six tools on the control-plane store")
    cp = fake_tickets.FakeTicketStore(acting={"email": OWNER, "admin": False})
    saved = (
        settings.ticket_backend,
        settings.graph_provisioner_url,
        ticket_client._transport,
        ticket_client.LinkClient,
        ticket_client.service_token,
    )
    settings.ticket_backend = "control-plane"
    settings.graph_provisioner_url = "http://cp.test"
    ticket_client._transport = httpx.MockTransport(cp.handle)
    ticket_client.LinkClient = FakeLink
    ticket_client.service_token = workload_token
    try:
        with bind(context()):
            refused = await tools.ticket_start("ok", "x")
            check(
                "5. a too-short start is a fix instruction",
                isinstance(refused, tools.Failure) and "3 characters" in refused,
            )
            opened = await tools.ticket_start(
                "Load the graph", "64 nodes loaded", ["no new container"]
            )
            check("5b. start opens TKT-0013", opened.startswith("Opened TKT-0013"))
            check("5c. constraints are sent", cp.seen[-1][2]["constraints"], ["no new container"])

            for kind in ("decision", "finding"):
                reply = await tools.ticket_log(kind, f"{kind}: use MERGE batches of 50")
                check(f"6. ticket_log records a {kind}", reply, f"Logged {kind} on TKT-0013.")
            reply = await tools.ticket_log("blocker", "Neo4j is down")
            check("6b. a blocker says the ticket is now blocked", "now blocked" in reply)
            check("6c. ...and the store agrees", cp.items["TKT-0013"]["status"], "blocked")
            bad = await tools.ticket_log("rumour", "x")
            check("6d. an unknown kind is refused", isinstance(bad, tools.Failure))
            long = "measured 42 rows (https://pypistats.org/packages/never-fetched) " + "z" * 3000
            await tools.ticket_log("finding", long)
            text = cp.seen[-1][2]["text"]
            check("6e. a max-length entry stays within the limit", len(text) <= tools.NOTE_LIMIT)
            check("6f. ...and still ends with its UNVERIFIED flag", text.rstrip().endswith("]"))

            nothing = await tools.ticket_update(reason="because")
            check("7. update with nothing to change is refused", "Nothing to change" in nothing)
            reply = await tools.ticket_update(reason="Neo4j restarted", status="open")
            check("7b. update reopens a blocked ticket", reply, "Updated TKT-0013: status open.")
            check("7c. ...through PATCH", cp.seen[-1][:2], ("PATCH", "/v1/tickets/TKT-0013"))
            reply = await tools.ticket_update(
                reason="user widened scope", done_when="80 nodes loaded"
            )
            check(
                "7d. amendments are sent under amend",
                cp.seen[-1][2]["amend"],
                {"exit_criteria": "80 nodes loaded"},
            )
            check("7e. ...and reported", "exit_criteria" in reply)
            bad = await tools.ticket_update(reason="x", status="done")
            check("7f. only open/blocked are statuses", isinstance(bad, tools.Failure))

            reply = await tools.ticket_handoff(
                "c" * 600, "s" * 600, "n" * 600, ["q" * 400] * 6, ["e" * 400] * 8
            )
            payload = cp.seen[-1][2]
            check(
                "8. an oversize handoff is pre-trimmed to fit, questions included",
                len(
                    rendered(
                        payload["completed"],
                        payload["current_state"],
                        payload["next_step"],
                        payload["evidence"],
                        payload.get("open_questions", []),
                    )
                )
                <= 1400,
            )
            check("8b. at most three open questions", len(payload["open_questions"]) <= 3)
            check("8c. a model handoff is not an auto trace", payload["auto"], False)
            check("8d. the reply says the next turn starts from it", "next turn starts" in reply)
            reply = await tools.ticket_handoff(
                "M3 verified H.R. 3633",
                "2 bills",
                "votes next",
                next_lookup={
                    "tool": "congress_votes",
                    "argument": "bill",
                    "value": "H.R. 3633",
                    "why": "lobbied",
                },
            )
            check(
                "8e. a next lookup is appended to the next step in the parsed form",
                cp.seen[-1][2]["next_step"],
                "votes next Next: congress_votes(bill=H.R. 3633) — lobbied",
            )
            bad = await tools.ticket_handoff(
                "c",
                "s",
                "n",
                next_lookup={"tool": "congress_votes", "argument": "roll_call", "value": "1"},
            )
            check(
                "8f. a next lookup with an argument the tool lacks is refused",
                isinstance(bad, tools.Failure) and "takes no argument" in str(bad),
            )

        print("recall: context, history, cursor, search")
        with bind(context(request_id="turn-2")):
            for i in range(40):
                await tools.ticket_log("note", f"progress note {i} " + "w" * 120)
            recalled = await tools.ticket_recall()
            check("9. recall stays within its budget", len(recalled) <= tools.RECALL_BUDGET + 200)
            check("9b. it leads with the context pack", "Last handoff" in recalled)
            check(
                "9c. history is newest first",
                recalled.index("progress note 39") < recalled.index("progress note 38"),
            )
            check("9d. it offers an older-entries cursor", "before=" in recalled)
            cursor = int(recalled.split("before=")[1].split(")")[0])
            older = await tools.ticket_recall(ref="TKT-0013", before=cursor)
            check(
                "9e. the cursor pages further back",
                "progress note 39" not in older and "#" in older,
            )
            check("9f. history is untrusted data", recalled.startswith("<untrusted_content"), True)
            hits = await tools.ticket_recall(query="MERGE batches")
            check("9g. query search finds the earlier decision", "use MERGE batches of 50" in hits)
            check("9h. ...naming its ticket", "TKT-0013" in hits)
            miss = await tools.ticket_recall(query="zebra")
            check(
                "9i. no match is an empty result, not an error",
                getattr(miss, "outcome", None),
                "empty",
            )
            unknown = await tools.ticket_recall(ref="TKT-0999")
            check("9j. an unknown ref says how to find it", "ticket_recall(query" in unknown)
            bad = await tools.ticket_recall(ref="12")
            check("9k. a bare number is not a ref", isinstance(bad, tools.Failure))

        print("attach: another thread continues the ticket")
        with bind(context(thread_id="thread-2", request_id="turn-3")):
            attached = await tools.ticket_start("unused", "unused", ref="tkt-13")
            check(
                "10. start(ref=...) attaches",
                attached.startswith("This thread now continues TKT-0013"),
            )
            check(
                "10b. ...through the attach route",
                cp.seen[-1][:2],
                ("POST", "/v1/tickets/TKT-0013/attach"),
            )
            check("10c. ...with this thread", cp.seen[-1][2], {"thread": "thread-2"})
            found = await tools._ticket_for_thread()
            check("10d. the thread now resolves to it", (found or {}).get("id"), "TKT-0013")
            check("10e. the reply carries the context pack", "Last handoff" in attached)
        with bind(context(thread_id="thread-3", request_id="turn-4")):
            await tools.ticket_start("Other work", "it is done")
            clash = await tools.ticket_start("x", "y", ref="TKT-0013")
            check(
                "10f. a thread with a different open ticket cannot attach",
                isinstance(clash, tools.Failure) and "TKT-0014" in clash,
            )
            missing = await tools.ticket_start("x", "y", ref="TKT-0999")
            check(
                "10g. attaching an unknown ticket is a fix instruction",
                "ticket_recall(query" in missing,
            )

        print("closing: approval, owner or admin, otherwise a proposal")
        with bind(context(thread_id="thread-1", request_id="turn-5")):
            short = await tools.ticket_close("x")
            check("11. close needs an outcome", isinstance(short, tools.Failure))
            reply = await tools.ticket_close(
                "80 nodes loaded", ["abc1234", "MATCH (n) RETURN count(n) = 80"]
            )
            check("11b. the owner closes", reply.startswith("Closed TKT-0013"))
            check(
                "11c. commit-like evidence becomes commits",
                cp.items["TKT-0013"]["commits"],
                ["abc1234"],
            )
            after = await tools.ticket_log("note", "late")
            check(
                "11d. a closed ticket is no longer this thread's",
                getattr(after, "outcome", None),
                "empty",
            )
        cp.acting = {"email": "someone@example.com", "admin": False}
        with bind(
            context(google_email="someone@example.com", thread_id="thread-3", request_id="turn-6")
        ):
            cp.acting = {"email": "boss@example.com", "admin": False}
            reply = await tools.ticket_close("it is done: 3 checks pass")
            check(
                "11e. a non-owner's close becomes a proposal",
                "Close proposed for TKT-0014" in reply,
            )
            check("11f. ...naming the Discord confirmation", "/ticket close TKT-0014" in reply)
        bridge = context(thread_id="thread-3", approvals_available=False, request_id="turn-7")
        with bind(bridge):
            sent_before = len(cp.seen)
            reply = await tools.ticket_close("done from the bridge")
            paths = [p for _m, p, _b, _h in cp.seen[sent_before:]]
            check("12. the bridge never calls close", "/v1/tickets/TKT-0014/close" not in paths)
            check("12b. ...it proposes", "Close proposed" in reply)
            check(
                "12c. the bridge skips the approval card",
                await tools.authorize("ticket_close", {"outcome": "x"}),
                None,
            )
        asked = []

        async def ask(approval: Approval):
            asked.append((approval.title, approval.detail))
            return True

        with bind(context(request_approval=ask)):
            await tools.authorize("ticket_close", {"outcome": "80 nodes", "evidence": ["abc1234"]})
            check("12d. in Discord the approval card is shown", len(asked), 1)
            check(
                "12e. ...with the outcome and evidence",
                "80 nodes" in asked[0][1] and "abc1234" in asked[0][1],
            )

        print("no open ticket")

        async def nothing():
            return None

        original = tools._ticket_for_thread
        tools._ticket_for_thread = nothing
        try:
            with bind(context(role="research")):
                reply = str(await tools.ticket_log("note", "x"))
                check(
                    "13. a role without ticket_start is not told to call it",
                    "ticket_start" in reply,
                    False,
                )
            with bind(context(role="orchestrator")):
                reply = str(await tools.ticket_log("note", "x"))
                check("13b. a role with ticket_start is pointed at it", "ticket_start" in reply)
        finally:
            tools._ticket_for_thread = original
    finally:
        (
            settings.ticket_backend,
            settings.graph_provisioner_url,
            ticket_client._transport,
            ticket_client.LinkClient,
            ticket_client.service_token,
        ) = saved


async def commands():
    print("/ticket commands")
    check(
        "15. refs normalise for both prefixes",
        [ticket_commands.ref(v) for v in ("WI-0012", "wi-12", "TKT-0013", "tkt-13")],
        ["WI-0012", "WI-0012", "TKT-0013", "TKT-0013"],
    )
    for bad in ("12", "../etc"):
        try:
            ticket_commands.ref(bad)
            check(f"15b. {bad!r} is refused", False)
        except ValueError:
            check(f"15b. {bad!r} is refused", True)
    shown = ticket_commands.show(
        {
            "id": "TKT-0013",
            "status": "blocked",
            "requester": "o@x",
            "summary": "Load",
            "exit_criteria": "64 nodes",
            "threads": ["thread-1", "local-abc"],
            "blockers": ["Neo4j down"],
            "context": "Last handoff (…):\n- Completed: loaded",
            "close_proposal": "_ts bot_\n- Outcome: 64 nodes",
        }
    )
    check("15c. show lists the attached threads", "local-abc" in shown)
    check("15d. show lists open blockers", "Neo4j down" in shown)
    check("15e. show includes what the agent sees", "What the agent sees" in shown)
    check("15f. show includes the proposal", "Close proposed" in shown)
    check(
        "15i. the group has list, show, search, history, attach, close and reopen",
        {c.name for c in ticket_commands.ticket_group.commands},
        {"list", "show", "search", "history", "attach", "close", "reopen"},
    )


async def main():
    toolauthz.load_policy()
    await schemas()
    await control_plane()
    await commands()
    return summary()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
