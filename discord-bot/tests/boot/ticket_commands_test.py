"""/ticket commands — history, reopen, search help, and the ticket lookup a tool depends on —
against fakes. The store's own semantics are the Rust suites'; these own path, grant op,
and rendering."""

from _check import check, check_true, run_cases, section, summary  # noqa: E402

import asyncio
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import httpx

from app import command_help, ticket_client, tool_catalog, tools
from app import ticket_commands as c
from app.context import RequestContext, bind


# --- history: what each goal save changed; repeats fold; paging ------------------------
def goal(state="active", statuses=("active", "pending"), lease=None, receipts=0):
    return {
        "state": state,
        "criteria": [
            {"description": f"Step {i + 1}: do thing {i + 1}", "kind": "task", "status": s}
            for i, s in enumerate(statuses)
        ],
        "lease": lease,
        "receipts": [{}] * receipts,
        "questions": [],
        "wakeups": [],
    }


def ev(seq, kind, payload=None, text=""):
    return {"seq": seq, "kind": kind, "at": f"2026-11-01T05:{seq:02d}:00Z",
            "actor": "agent@example.com", "payload": payload, "text": text}  # fmt: skip


class History(unittest.TestCase):
    def test_changes_are_named_and_repeats_fold(self):
        events = [
            ev(1, "goal_state", goal(lease={"x": 1})),
            ev(2, "goal_state", goal(lease={"x": 1}, receipts=3)),
            ev(3, "goal_state", goal(lease={"x": 1}, receipts=3)),
            ev(4, "goal_state", goal(lease={"x": 1}, receipts=3)),
            ev(5, "goal_state", goal(statuses=("done", "active"), receipts=3)),
        ]
        out = c.history_lines("TKT-0022", events, None)
        self.assertIn("goal active · 0/2 milestones settled · working on milestone", out)
        self.assertIn("+3 tool receipts", out)
        self.assertIn("(+2 unchanged saves)", out)
        self.assertIn("active → done", out)
        self.assertIn("run ended", out)
        self.assertIn("1/2 settled", out)
        self.assertNotIn('"criteria"', out)
        self.assertNotIn("#3`", out)
        lines = out.splitlines()
        self.assertTrue(lines[1].startswith("`#5`"), lines)  # newest first
        self.assertIn("· agent:", out)  # the actor's local part only

    def test_not_a_dict(self):
        self.assertEqual(c.goal_change(None), "goal saved")


class Pick(unittest.TestCase):
    def test_status_filter_and_owner(self):
        items = [
            {"id": "TKT-1", "status": "blocked", "requester": "me@example.com"},
            {"id": "TKT-2", "status": "open", "requester": "me@example.com"},
            {"id": "TKT-3", "status": "done", "requester": "other@example.com"},
            {"id": "TKT-4", "status": "done", "requester": "me@example.com"},
        ]
        seen = []

        async def vault(_ctx, method, path, params=None, **_):
            seen.append(params)
            want = params["status"]
            return NS(json=lambda: [i for i in items if want == "all" or i["status"] == want])

        ctx = NS(google_email="me@example.com", is_admin=False)
        with patch.object(c, "vault", vault):
            got = asyncio.run(c.owned_tickets(ctx, ("blocked", "done")))
            self.assertEqual([i["id"] for i in got], ["TKT-1", "TKT-4"])
            self.assertEqual(seen[-1]["status"], "all")
            got = asyncio.run(c.owned_tickets(ctx))
            self.assertEqual([i["id"] for i in got], ["TKT-2"])
            self.assertEqual(seen[-1]["status"], "open")


def history_paging():
    events = [
        {"seq": n, "at": "2026-10-05T00:00:00Z", "kind": "note", "actor": "a@x.io",
         "payload": {"text": f"entry {n} " + "z" * 150}}
        for n in range(1, 41)
    ]  # fmt: skip
    page = c.history_lines("TKT-0013", events, None)
    check_true("history fits one message", len(page) <= c.MESSAGE_LIMIT)
    check_true("it offers the next page", "before:" in page)
    cursor = int(page.rsplit("before:", 1)[1].split("`")[0])
    check_true("the cursor is the oldest event shown", f"#{cursor}`" in page)
    check_true("an empty ticket says so", "(no events)" in c.history_lines("TKT-0001", [], None))


# --- the subcommands exist and help lists them -----------------------------------------
def surface():
    names = {cmd.name for cmd in c.ticket_group.commands}
    check_true("search/history/attach subcommands exist", {"search", "history", "attach"} <= names)
    help_text = command_help.command_help("operator")
    check_true("help lists them", all(w in help_text for w in ("search", "history", "attach")))


# --- reopen: the owner-authorized endpoint, only for blocked/closed, only when confirmed --
async def reopen_cases():
    for status in ("blocked", "done", "open"):
        for confirmed in (True, False):
            ctx = NS(google_email="owner@example.com")
            found = {"id": "TKT-0001", "status": status, "summary": "research"}
            vault = AsyncMock(return_value=NS(json=lambda found=found: found))
            raised = None
            with (
                patch.object(c, "identity", AsyncMock(return_value=ctx)),
                patch.object(c, "confirm", AsyncMock(return_value=ctx if confirmed else None)),
                patch.object(c, "vault", vault),
                patch.object(c, "reply", AsyncMock()),
            ):
                try:
                    await c.reopen_cmd.callback(
                        NS(), item="TKT-0001", reason="Use alternate source"
                    )
                except ValueError as exc:
                    raised = exc
            tag = f"{status}/{'confirmed' if confirmed else 'declined'}"
            if status == "open":
                check_true(f"{tag}: an open ticket is refused as already open",
                           raised is not None and "already open" in str(raised))  # fmt: skip
                check(f"{tag}: ...after the lookup only", vault.await_count, 1)
            elif confirmed:
                check(f"{tag}: lookup then reopen", vault.await_count, 2)
                check(
                    f"{tag}: POST /work/<id>/reopen",
                    vault.call_args.args[1:],
                    ("POST", "/work/TKT-0001/reopen"),
                )
                check(
                    f"{tag}: the reason is sent",
                    vault.call_args.kwargs["json"],
                    {"reason": "Use alternate source"},
                )
            else:
                check(f"{tag}: declined confirmation writes nothing", vault.await_count, 1)
                check_true(f"{tag}: ...and raises nothing", raised is None)


# --- a failed ticket lookup is not a missing ticket ------------------------------------
def lookup_ctx():
    return RequestContext(
        "owner@example.com", "1", "1", "thread-9", False, False,
        AsyncMock(return_value=True), AsyncMock(), request_id="rid-lookup", tier="admin",
    )  # fmt: skip


async def lookup_cases():
    refused = httpx.Response(
        400, request=httpx.Request("POST", "https://discord-link:8110/task-bundles")
    )
    with bind(lookup_ctx()):
        token = tool_catalog.current_tool.set("report_publish")
        try:
            with (
                patch.object(ticket_client, "find_for_thread", AsyncMock(
                    side_effect=httpx.HTTPStatusError("400", request=refused.request, response=refused))),
                patch.object(tools.log, "warning") as warn,
            ):  # fmt: skip
                got = await tools.report_publish("A title", "x" * 500)
            check(
                "a refused lookup is an error, not a missing ticket", tools.outcome_of(got), "error"
            )
            check_true(
                "...that names the cause",
                "refused or failed the lookup (HTTPStatusError 400)" in str(got),
            )
            check_true("...and is logged with the running tool",
                       "tool=%s" in warn.call_args.args[0] and "report_publish" in warn.call_args.args)  # fmt: skip
            empty = httpx.Response(
                200, json=[], request=httpx.Request("GET", "http://x/v1/tickets")
            )
            with patch.object(ticket_client, "find_for_thread", AsyncMock(return_value=empty)):
                got = await tools.report_publish("A title", "x" * 500)
            check("a lookup that finds nothing still says there is no ticket",
                  (tools.outcome_of(got), "no open ticket" in str(got)), ("empty", True))  # fmt: skip
        finally:
            tool_catalog.current_tool.reset(token)
    check(
        "preference_note needs no catalog grant",
        "preference_note" in tool_catalog.CATALOG_TOOLS,
        False,
    )
    check("report_publish is catalogued", "report_publish" in tool_catalog.CATALOG_TOOLS, True)


section(lambda: run_cases(History, Pick))
section(history_paging)
section(surface)
section(lambda: asyncio.run(reopen_cases()))
section(lambda: asyncio.run(lookup_cases()))
raise SystemExit(summary())
