"""`/api/tickets` and `/api/inbox` (app/tickets_api, app/ticket_views): the signed-in person
reads tickets through their own grant; the control plane's refusals reach them as refusals;
the inbox holds only what waits on them; and every route renders the same body as markdown."""

from _check import run_unittest  # noqa: E402

import os
import time
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402
from fakes import setting  # noqa: E402

from app import (  # noqa: E402
    active_sessions,
    binary_analysis,
    file_vault,
    mcp_api,
    ticket_client,
    ticket_files,
    tickets_api,
)
from app.context import RequestContext, bind, current  # noqa: E402

OWNER = "owner@example.com"
SHA = "ab" * 32
QUESTION = {
    "id": "q1", "text": "Packed or unpacked?", "answer_type": "choice",
    "options": ["packed", "unpacked"], "milestone": "m2", "blocks": "the decompilation",
    "at": "2026-11-10T10:00:00+00:00", "by": "titus",
}  # fmt: skip


def item(num, requester=OWNER, **change):
    base = {
        "id": f"TKT-{num:04d}", "status": "open", "summary": f"Ticket {num}", "category": "bug",
        "opened": "2026-11-01T09:00:00+00:00", "requester": requester, "exit_criteria": "explained",
        "constraints": [], "close_proposed_at": "", "close_proposed_by": "", "goal_state": None,
        "last_event_seq": 9, "blockers": [], "context": "Next: read the strings.",
        "record": {"questions": [], "feedback": [], "files": [], "turns": 0, "last_turn": None},
    }  # fmt: skip
    base.update(change)
    return base


ITEMS = {
    "TKT-0001": item(
        1,
        goal_state="running",
        record={
            "questions": [QUESTION],
            "feedback": [{"id": "f1", "category": "wrong_fact", "by": OWNER, "text": "Not the loader.",
                          "target": {"rid": "7c1e9a02", "claim": 4}}],
            "files": [{"sha256": SHA, "name": "disk.img", "size": 15_000_000_000, "state": "triaged",
                       "expires": "2027-11-10T00:00:00+00:00"}],
            "turns": 3,
            "last_turn": {"rid": "7c1e9a02", "at": "2026-11-10T11:00:00+00:00"},
        },
    ),
    "TKT-0002": item(
        2,
        requester="other@example.com",
        record={"questions": [
            {**QUESTION, "id": "q4", "to": [OWNER], "answer_type": "yes_no", "options": []},
            {**QUESTION, "id": "q5", "to": ["someone@example.com"]},
            {**QUESTION, "id": "q6"},
        ], "feedback": [], "files": [], "turns": 0, "last_turn": None},
    ),
    "TKT-0003": item(3, status="blocked", blockers=["waiting on the vendor"],
                     close_proposed_at="2026-11-09T08:00:00+00:00", close_proposed_by="titus"),
}  # fmt: skip
EVENTS = [
    {"seq": 7, "kind": "turn", "at": "2026-11-10T11:00:00+00:00", "actor": OWNER,
     "payload": {"rid": "7c1e9a02", "surface": "discord", "stop": "end_turn", "tokens_in": 1200,
                 "tokens_out": 300, "tools": [{"name": "binary_inspect", "outcome": "ok", "ms": 812}],
                 "claims": {"claims": 4, "supported": 3}}},
    {"seq": 8, "kind": "question", "at": "2026-11-10T11:01:00+00:00", "actor": "titus", "payload": QUESTION},
    {"seq": 9, "kind": "approval", "at": "2026-11-10T11:02:00+00:00", "actor": OWNER,
     "payload": {"approval": "APR-0042", "tool": "binary_open", "decision": "declined", "reason": "wrong file"}},
]  # fmt: skip
TURN = {
    "rid": "7c1e9a02", "ticket": "TKT-0001", "at": "2026-11-10T11:00:00+00:00", "digest": "d" * 64,
    "body": {"surface": "discord", "asked_by": OWNER, "stop": "end_turn", "tokens_in": 1200,
             "tokens_out": 300, "question": "What does it do?", "answer": "It beacons over HTTP.",
             "system": "You are Titus.",
             "trace": {"tools": [{"seq": 1, "name": "binary_inspect", "args": "view=strings",
                                  "outcome": "ok", "ms": 812}],
                       "verdicts": [{"claim": "c0", "verdict": "supported", "sentence": "It beacons."}]}},
}  # fmt: skip
seen: list[tuple[str, str, dict, str]] = []
writes: list[tuple[str, dict]] = []
state = {"goal_status": 200, "down": False, "write_status": 200}
BROWSER = {
    "Origin": "https://agent.example.com",
    "Sec-Fetch-Site": "same-origin",
    "X-Requested-With": "titus-settings",
}


async def fake_request(method, path, *, json=None, params=None):  # noqa: A002 -- the client's name
    seen.append((method, path, dict(params or {}), current().google_email))
    if state["down"]:
        raise httpx.ConnectError("down")
    if method == "POST":
        if state["write_status"] != 200:
            detail = {409: "no open question q9", 403: "q1 is answered by someone it is addressed to",
                      422: "target: name a turn (rid), a milestone or an event (seq)"}  # fmt: skip
            return httpx.Response(
                state["write_status"], json={"detail": detail[state["write_status"]]}
            )
        writes.append((path, dict(json)))
        if path.endswith(("/close", "/reopen")):
            item = ITEMS[path.split("/")[2].upper()]
            status = "done" if path.endswith("/close") else "open"
            return httpx.Response(200, json={**item, "status": status})
        ids = {"feedback": "f9", "comment": "c9"}
        event = {**json, "id": ids[json["kind"]]} if json["kind"] in ids else dict(json)
        return httpx.Response(
            200, json={"kind": json["kind"], "event": event, "record": {"questions": []}}
        )
    parts = path.split("/")[2:]  # after /work
    if not parts:
        status = (params or {}).get("status")
        rows = [i for i in ITEMS.values() if status != "proposed" or i["close_proposed_at"]]
        return httpx.Response(200, json=rows, headers={"x-total-count": "41"})
    if parts == ["search"]:
        hit = {"ref": "TKT-0001", "summary": "Ticket 1", "status": "open", "kind": "file",
               "snippet": "disk.img"}  # fmt: skip
        return httpx.Response(200, json={"hits": [hit]})
    found = ITEMS.get(parts[0].upper())
    if found is None:
        return httpx.Response(404, json={"detail": f"no such item {parts[0]!r}"})
    if len(parts) == 1:
        return httpx.Response(200, json=found)
    if parts[1] == "goal":
        if state["goal_status"] != 200:
            return httpx.Response(403, json={"detail": "goal access requires its stable owner"})
        criteria = [
            {"description": "Triage the image", "kind": "agent", "status": "done", "note": "",
             "internal": "not for the page"},
            {"description": "Identify persistence", "kind": "human", "status": "blocked",
             "note": "Packed or unpacked?"},
        ]  # fmt: skip
        goal = {
            "state": "running",
            "unattended": True,
            "criteria": criteria,
            "lease": {"secret": 1},
        }
        return httpx.Response(200, json={"goal": goal})
    if parts[1] == "events":
        return httpx.Response(
            200, json={"events": EVENTS, "next": 6 if "before" in (params or {}) else None}
        )
    if parts[1] == "turns" and len(parts) == 2:
        return httpx.Response(
            200, json={"turns": [{"rid": "7c1e9a02", "at": TURN["at"], "size": 900}]}
        )
    if parts[1] == "turns":
        if parts[2] == "forbidden":
            return httpx.Response(403, json={"detail": "a stored turn is read by whoever asked"})
        return httpx.Response(200, json=TURN)
    return httpx.Response(404, json={})


def client_for(
    stack: ExitStack, email: str = OWNER
) -> tuple[httpx.AsyncClient, AsyncMock, AsyncMock]:
    approvals = [
        {"id": "APR-0042", "tool": "binary_open", "state": "pending", "origin": "discord",
         "title": "Send a.out to the sandbox?", "pinned": {"secret": "not for the page"}},
        {"id": "APR-0041", "tool": "web_fetch", "state": "approved", "origin": "discord"},
    ]  # fmt: skip
    person = AsyncMock(return_value={"discord_id": "100000000000001", "tier": "admin"})
    bot = SimpleNamespace(
        link=SimpleNamespace(approval_list=AsyncMock(return_value=approvals), person=person)
    )
    identity = AsyncMock(return_value="100000000000001")
    tickets_api._contexts.clear()
    for p in (
        setting("agent_api_enabled", True),
        setting("agent_api_proxy", "127.0.0.1"),
        setting("feed_owner_id", "123"),
        setting("public_corpus_owner", OWNER),
        patch("app.local_api._identity", new=identity),
        patch("app.revocations.require_current"),
        patch.object(ticket_client, "request", fake_request),
        patch.object(ticket_client, "backend", lambda: "control-plane"),
    ):
        stack.enter_context(p)
    transport = httpx.ASGITransport(app=mcp_api.create_app(bot), client=("127.0.0.1", 1234))
    headers = {
        "Host": "agent.example.com",
        "X-Auth-Email": email,
        "X-Access-Expires": str(int(time.time()) + 600),
    }
    client = httpx.AsyncClient(
        transport=transport, base_url="http://agent.example.com", headers=headers
    )
    return client, identity, person


class Tickets(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        seen.clear()
        writes.clear()
        state.update(goal_status=200, down=False, write_status=200)

    async def test_list_is_headers_and_counts_not_text(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            r = await c.get("/api/tickets")
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertEqual(body["total"], 41)
            first = body["tickets"][0]
            self.assertEqual(first["id"], "TKT-0001")
            self.assertEqual(
                first["counts"],
                {"questions": 1, "feedback": 1, "comments": 0, "files": 1, "turns": 3},
            )
            self.assertEqual(first["last_turn"], "2026-11-10T11:00:00+00:00")
            self.assertNotIn("context", first)
            self.assertNotIn("record", first)
            self.assertEqual(
                seen[-1][:3], ("GET", "/work", {"status": "open", "limit": 50, "offset": 0})
            )
            self.assertEqual(seen[-1][3], OWNER)  # the call ran as the signed-in person

            r = await c.get("/api/tickets", params={"status": "proposed", "limit": "5"})
            self.assertEqual([t["id"] for t in r.json()["tickets"]], ["TKT-0003"])
            for bad in ({"status": "done"}, {"limit": "0"}, {"limit": "x"}, {"offset": "-1"},
                        {"q": "x" * 301}):  # fmt: skip
                r = await c.get("/api/tickets", params=bad)
                self.assertEqual(r.status_code, 400, bad)

    async def test_search_returns_the_matching_line(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            r = await c.get("/api/tickets", params={"q": "disk.img", "status": "all"})
            self.assertEqual(r.status_code, 200, r.text)
            hit = r.json()["tickets"][0]
            self.assertEqual(
                (hit["id"], hit["matched"], hit["snippet"]), ("TKT-0001", "file", "disk.img")
            )
            self.assertEqual(seen[-1][2]["status"], "all")

    async def test_ticket_carries_its_record_and_the_owners_milestones(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            r = await c.get("/api/tickets/tkt-0001")
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertEqual(body["ticket"]["record"]["questions"][0]["id"], "q1")
            self.assertEqual(body["goal"]["state"], "running")
            self.assertEqual(
                body["goal"]["criteria"][1],
                {"description": "Identify persistence", "kind": "human", "status": "blocked",
                 "note": "Packed or unpacked?"},
            )  # fmt: skip
            self.assertNotIn("lease", body["goal"])
            self.assertNotIn("internal", body["goal"]["criteria"][0])

            # Someone who does not own the goal sees the ticket without its milestones.
            state["goal_status"] = 403
            r = await c.get("/api/tickets/TKT-0001")
            self.assertEqual(r.status_code, 200)
            self.assertIsNone(r.json()["goal"])

            # A ticket with no goal does not ask for one.
            seen.clear()
            r = await c.get("/api/tickets/TKT-0003")
            self.assertEqual([s[1] for s in seen], ["/work/TKT-0003"])

            r = await c.get("/api/tickets/TKT-0999")
            self.assertEqual(r.status_code, 404)
            self.assertIn("no such item", r.json()["error"])

    async def test_a_ticket_says_whether_the_agent_is_working_on_it_now(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            stack.enter_context(
                patch.dict(ITEMS["TKT-0001"], {"thread": "th-1", "threads": ["th-1", "th-2"]})
            )
            idle = {"running": False, "since": None, "reading": []}
            self.assertEqual((await c.get("/api/tickets/TKT-0001")).json()["activity"], idle)

            # A turn running in another ticket's thread says nothing about this one.
            def turn(thread, started, read):
                return SimpleNamespace(
                    thread_id=thread, admitted_ns=started, loop=SimpleNamespace(read_ids=read)
                )

            running = {object(): turn("th-9", 1_790_000_000_000_000_000, ["f9"])}
            stack.enter_context(patch.object(active_sessions, "_active", running))
            self.assertEqual((await c.get("/api/tickets/TKT-0001")).json()["activity"], idle)

            # Two turns in this ticket's threads: running since the earlier one began, and
            # reading what either prompt was shown.
            running[object()] = turn("th-2", 1_790_000_060_000_000_000, ["f1"])
            running[object()] = turn("th-1", 1_790_000_000_000_000_000, ["a2", "f1"])
            r = await c.get("/api/tickets/TKT-0001")
            self.assertEqual(
                r.json()["activity"],
                {"running": True, "since": "2026-09-21T14:13:20+00:00", "reading": ["a2", "f1"]},
            )
            md = await c.get("/api/tickets/TKT-0001", headers={"Accept": "text/markdown"})
            self.assertIn(
                "Agent: working on this ticket now (since 2026-09-21T14:13:20+00:00); "
                "reading a2, f1",
                md.text,
            )

    async def test_events_page_both_ways(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            r = await c.get("/api/tickets/TKT-0001/events", params={"after": "6"})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual([e["seq"] for e in r.json()["events"]], [7, 8, 9])
            self.assertEqual(seen[-1][2], {"limit": 50, "after": 6})
            r = await c.get("/api/tickets/TKT-0001/events", params={"before": "10", "limit": "3"})
            self.assertEqual(r.json()["next"], 6)
            self.assertEqual(seen[-1][2], {"limit": 3, "before": 10})
            r = await c.get("/api/tickets/TKT-0001/events", params={"limit": "500"})
            self.assertEqual(r.status_code, 400)

    async def test_a_stored_turn_keeps_the_control_planes_guard(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            r = await c.get("/api/tickets/TKT-0001/turns")
            self.assertEqual(r.json()["turns"][0]["rid"], "7c1e9a02")
            r = await c.get("/api/tickets/TKT-0001/turns/7c1e9a02")
            self.assertEqual(r.json()["body"]["answer"], "It beacons over HTTP.")
            r = await c.get("/api/tickets/TKT-0001/turns/forbidden")
            self.assertEqual(r.status_code, 403)
            self.assertIn("whoever asked", r.json()["error"])

    async def test_inbox_holds_only_what_waits_on_the_caller(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            r = await c.get("/api/inbox")
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            # q1: names nobody, on my ticket. q4: addressed to me on someone else's ticket.
            # q5 is addressed to another person; q6 names nobody on a ticket I do not own.
            self.assertEqual([(q["ticket"], q["id"]) for q in body["questions"]],
                             [("TKT-0001", "q1"), ("TKT-0002", "q4")])  # fmt: skip
            self.assertEqual(body["questions"][0]["summary"], "Ticket 1")
            self.assertEqual(body["approvals"],
                             [{"id": "APR-0042", "tool": "binary_open", "state": "pending",
                               "origin": "discord", "title": "Send a.out to the sandbox?"}])  # fmt: skip
            self.assertEqual([p["id"] for p in body["proposals"]], ["TKT-0003"])
            self.assertEqual(body["blocked"][0]["blockers"], ["waiting on the vendor"])

    async def test_inbox_lists_my_goals_with_their_status(self):
        more = {
            "TKT-0004": item(4, goal_state="ready", goal_status="working"),
            "TKT-0005": item(5, goal_state="completion_proposed", goal_status="review"),
            "TKT-0006": item(6, goal_state="planning", requester="other@example.com"),
            "TKT-0007": item(7, goal_state="planning", goal_status="draft"),
        }
        with ExitStack() as stack, patch.dict(ITEMS, more):
            c, _, _ = client_for(stack)
            stack.enter_context(patch("app.goal_worker.registered", return_value=[]))
            body = (await c.get("/api/inbox")).json()
            # TKT-0006 is someone else's. What waits on me comes first. TKT-0004 allows
            # unattended runs but the bot has none scheduled: stopped, with the reason.
            self.assertEqual(
                [(g["id"], g["goal_status"], g["waiting"]) for g in body["goals"]],
                [
                    ("TKT-0005", "review", True),
                    ("TKT-0007", "draft", True),
                    ("TKT-0001", None, False),
                    ("TKT-0004", "stopped", False),
                ],
            )
            self.assertEqual(
                body["goals"][3]["goal_note"], "The bot has no unattended run scheduled for it."
            )
            r = await c.get("/api/inbox", headers={"Accept": "text/markdown"})
            self.assertIn("## Goals (4, 2 waiting on you)", r.text)
            self.assertIn(
                "- **TKT-0007** [draft] Ticket 7 — the plan is a draft: approve it on the ticket "
                "page or in Discord",
                r.text,
            )
            self.assertIn(
                "- **TKT-0004** [stopped] Ticket 4 — The bot has no unattended run scheduled",
                r.text,
            )

    async def test_goal_status_follows_the_bots_run_schedule(self):
        def entry(ticket, runs):
            return {"ticket": ticket, "discord_id": "100000000000001", "runs": runs}

        more = {
            "TKT-0004": item(4, goal_state="ready", goal_status="working"),
            "TKT-0005": item(5, goal_state="ready", goal_status="working"),
            "TKT-0007": item(7, goal_state="running", goal_status="working"),
            "TKT-0008": item(8, goal_state="ready", goal_status="stuck"),
        }
        cap = tickets_api.settings.goal_unattended_max_runs
        with ExitStack() as stack, patch.dict(ITEMS, more):
            c, _, _ = client_for(stack)
            registered = stack.enter_context(
                patch(
                    "app.goal_worker.registered",
                    return_value=[entry("TKT-0004", 1), entry("TKT-0005", cap)],
                )
            )
            rows = {t["id"]: t for t in (await c.get("/api/tickets")).json()["tickets"]}
            # Scheduled and under the cap: working. At the cap: stopped. A live run is
            # working without asking the schedule; other statuses pass through.
            self.assertEqual(
                {k: rows[k]["goal_status"] for k in more},
                {"TKT-0004": "working", "TKT-0005": "stopped", "TKT-0007": "working",
                 "TKT-0008": "stuck"},
            )  # fmt: skip
            self.assertEqual(
                rows["TKT-0005"]["goal_note"], f"It reached its cap of {cap} unattended runs."
            )
            self.assertEqual(registered.call_count, 1)  # read once for the whole list
            r = await c.get("/api/tickets", headers={"Accept": "text/markdown"})
            self.assertIn("goal stopped", r.text)
            one = (await c.get("/api/tickets/TKT-0005")).json()["ticket"]
            self.assertEqual(one["goal_status"], "stopped")
            r = await c.get("/api/tickets/TKT-0005", headers={"Accept": "text/markdown"})
            self.assertIn(f"Goal: stopped (It reached its cap of {cap} unattended runs.)", r.text)

    async def test_the_owner_approves_a_drafted_plan_from_the_page(self):
        draft = {"state": "planning", "revision": 3, "criteria": []}

        def store(adopted):
            async def request(method, path, *, params=None, json=None, **_kw):
                if path.endswith("/goal") and method == "GET":
                    return httpx.Response(200, json={"goal": draft})
                if path.endswith("/goal"):
                    adopted.append(json)
                    return httpx.Response(
                        200, json={"state": "ready", "unattended": json["unattended"]}
                    )
                return await fake_request(method, path, params=params, json=json)

            return request

        more = {
            # 4343 was attached later, by anyone: it must never admit the owner's runs.
            "TKT-0004": item(4, goal_state="planning", thread="4242", threads=["4242", "4343"]),
            "TKT-0005": item(
                5, goal_state="planning", thread="local-abc", threads=["local-abc", "4343"]
            ),
            "TKT-0006": item(6, goal_state="planning", requester="other@example.com"),
        }
        adopted: list[dict] = []
        with ExitStack() as stack, patch.dict(ITEMS, more):
            c, _, _ = client_for(stack)
            stack.enter_context(patch.object(ticket_client, "request", store(adopted)))
            register = stack.enter_context(patch("app.goal_worker.register"))
            path = "/api/tickets/tkt-0004/goal/approve"
            forged = {k: v for k, v in BROWSER.items() if k != "X-Requested-With"}
            self.assertEqual((await c.post(path, json={}, headers=forged)).status_code, 403)
            self.assertEqual(adopted, [])

            # Opened in a Discord thread: unattended runs are admitted there, not in a later one.
            r = await c.post(path, json={}, headers=BROWSER)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(adopted, [{"action": "adopt", "revision": 3, "unattended": True}])
            register.assert_called_once_with("TKT-0004", "100000000000001", "4242")
            self.assertEqual(
                r.json(),
                {"goal": {"state": "ready", "unattended": True}, "unattended": True,
                 "thread": "4242"},
            )  # fmt: skip

            # Not opened in Discord (a thread attached later does not count): approved, with no
            # unattended runs and nothing registered.
            r = await c.post("/api/tickets/TKT-0005/goal/approve", json={}, headers=BROWSER)
            self.assertEqual(adopted[-1], {"action": "adopt", "revision": 3, "unattended": False})
            self.assertIs(r.json()["unattended"], False)
            self.assertEqual(register.call_count, 1)

            # Someone else's ticket, and a plan that is not a draft, change nothing.
            r = await c.post("/api/tickets/TKT-0006/goal/approve", json={}, headers=BROWSER)
            self.assertEqual(r.status_code, 403)
            draft["state"] = "ready"
            r = await c.post(path, json={}, headers=BROWSER)
            self.assertEqual(r.status_code, 409)
            self.assertEqual(len(adopted), 2)

    async def test_the_same_bodies_render_as_markdown(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            md = {"Accept": "text/markdown"}
            r = await c.get("/api/tickets/TKT-0001", headers=md)
            self.assertEqual(r.headers["content-type"], "text/markdown; charset=utf-8")
            text = r.text
            self.assertIn("# TKT-0001: Ticket 1", text)
            self.assertIn("## Milestones (goal running)", text)
            self.assertIn("2. [blocked] Identify persistence — Packed or unpacked?", text)
            self.assertIn("- **q1** (milestone m2) Packed or unpacked? Options: packed | unpacked. "
                          "Blocks: the decompilation.", text)  # fmt: skip
            self.assertIn("- **f1** [wrong_fact; turn 7c1e9a02, claim 4] Not the loader.", text)
            self.assertIn(
                "- `abababababab` · disk.img · 15.0 GB · triaged · kept until 2027-11-10", text
            )
            self.assertIn("Next: read the strings.", text)

            r = await c.get("/api/tickets", params={"format": "md"})
            self.assertIn("- **TKT-0001** [open] Ticket 1 (1 open question(s); 1 unread feedback; "
                          "1 file(s); goal running)", r.text)  # fmt: skip
            self.assertIn("- **TKT-0003** [blocked, close proposed] Ticket 3", r.text)

            r = await c.get("/api/tickets/TKT-0001/events", headers=md)
            self.assertIn("#7 2026-11-10 11:00 turn · owner@example.com: turn 7c1e9a02 on discord, "
                          "stop end_turn, 1200 in / 300 out; tools: binary_inspect (ok)", r.text)  # fmt: skip
            self.assertIn(
                "approval · owner@example.com: binary_open declined (APR-0042): wrong file", r.text
            )

            r = await c.get("/api/inbox", headers=md)
            self.assertIn("## Questions (2)", r.text)
            self.assertIn("**q4** (milestone m2) Packed or unpacked? Answer yes or no. "
                          "Asked of owner@example.com.", r.text)  # fmt: skip
            self.assertIn("- **APR-0042** binary_open: Send a.out to the sandbox?", r.text)

            r = await c.get("/api/tickets/TKT-0001/turns/7c1e9a02", headers=md)
            self.assertIn("## Question\n\nWhat does it do?", r.text)
            self.assertIn("1. binary_inspect view=strings → ok (812 ms)", r.text)
            self.assertIn("## Answer\n\nIt beacons over HTTP.", r.text)
            self.assertNotIn("You are Titus.", r.text)  # the system prompt stays in the JSON form

            # JSON wins when a client accepts both.
            r = await c.get("/api/tickets", headers={"Accept": "application/json, text/markdown"})
            self.assertEqual(r.headers["content-type"], "application/json")

    async def test_the_context_is_reused_briefly_and_refusals_are_refusals(self):
        with ExitStack() as stack:
            c, identity, person = client_for(stack)
            for _ in range(3):
                self.assertEqual((await c.get("/api/tickets")).status_code, 200)
            self.assertEqual(identity.await_count, 3)  # admission runs on every request
            self.assertEqual(person.await_count, 1)  # the link lookup and grant are reused

            state["down"] = True
            r = await c.get("/api/tickets")
            self.assertEqual(r.status_code, 503)
            state["down"] = False

            with patch("app.revocations.require_current", side_effect=ValueError("revoked")):
                r = await c.get("/api/tickets")
                self.assertEqual(r.status_code, 403)
                self.assertIn("revoked", r.json()["error"])
            self.assertEqual((await c.get("/api/tickets")).status_code, 200)
            self.assertEqual(person.await_count, 2)  # a revocation drops the reused context

    async def test_a_person_admission_refuses_reaches_nothing(self):
        from aiohttp import web

        with ExitStack() as stack:
            c, identity, person = client_for(stack)
            identity.side_effect = web.HTTPUnauthorized(text="Discord link required")
            r = await c.get("/api/inbox")
            self.assertEqual(r.status_code, 401)
            self.assertEqual(r.text, "Discord link required")
            self.assertEqual(seen, [])  # nothing reached the ticket store
            identity.side_effect = None
            person.return_value = {"discord_id": "", "tier": "admin"}
            r = await c.get("/api/inbox")
            self.assertEqual(r.status_code, 401)
            self.assertEqual(seen, [])

    async def test_only_answers_and_feedback_are_written_and_all_are_in_the_contract(self):
        from app import session_api

        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            r = await c.post("/api/tickets/TKT-0001", json={}, headers=BROWSER)
            self.assertEqual(r.status_code, 405)
            r = await c.post("/api/inbox", json={}, headers=BROWSER)
            self.assertEqual(r.status_code, 405)
        for path in tickets_api.PATHS:
            self.assertIn(path, session_api.OPENAPI["paths"])

    async def test_an_answer_is_recorded_and_resumes_the_owners_goal(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            resume = stack.enter_context(
                patch(
                    "app.goal_worker.answer_block",
                    AsyncMock(return_value=(2, "Identify persistence")),
                )
            )
            path = "/api/tickets/tkt-0001/answers"
            # A browser write without the page's own header (what a cross-site page could
            # send) is refused before anything runs.
            forged = {k: v for k, v in BROWSER.items() if k != "X-Requested-With"}
            r = await c.post(path, json={"question": "q1", "value": "unpacked"}, headers=forged)
            self.assertEqual(r.status_code, 403)
            self.assertEqual(writes, [])

            r = await c.post(path, json={"question": "q1", "value": "unpacked", "note": "known packer"},
                             headers=BROWSER)  # fmt: skip
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(writes[-1], ("/work/TKT-0001/record",
                                          {"kind": "answer", "question": "q1", "value": "unpacked",
                                           "note": "known packer"}))  # fmt: skip
            self.assertEqual(r.json()["answer"]["question"], "q1")
            self.assertTrue(r.json()["resumed"])
            # q1 blocks milestone m2: the goal hears the answer as the owner's decision.
            resume.assert_awaited_once_with("TKT-0001", "unpacked (known packer)", 2)

            # Own words, and a yes/no, read naturally in the goal's decision note.
            await c.post(path, json={"question": "q1", "other": "try both"}, headers=BROWSER)
            self.assertEqual(resume.await_args.args[1], "try both")
            await c.post(path, json={"question": "q1", "value": False}, headers=BROWSER)
            self.assertEqual(resume.await_args.args[1], "no")

            # Not the goal's owner: the answer stands, the run does not resume.
            resume.side_effect = httpx.HTTPStatusError(
                "403", request=httpx.Request("POST", "http://x"), response=httpx.Response(403)
            )
            r = await c.post(path, json={"question": "q1", "value": "packed"}, headers=BROWSER)
            self.assertEqual(r.status_code, 200)
            self.assertFalse(r.json()["resumed"])
            resume.side_effect = None

            # A question with no milestone, or on a ticket with no goal, resumes nothing.
            resume.reset_mock()
            r = await c.post("/api/tickets/TKT-0002/answers", json={"question": "q4", "value": True},
                             headers=BROWSER)  # fmt: skip
            self.assertEqual(r.status_code, 200)
            resume.assert_not_awaited()

            for bad in ({}, {"value": "x"}, {"question": "q1", "value": 1, "extra": 2}, [1]):
                r = await c.post(path, json=bad, headers=BROWSER)
                self.assertEqual(r.status_code, 400, bad)

            # The control plane's refusals reach the page as they are.
            state["write_status"] = 409
            r = await c.post(path, json={"question": "q9", "value": "x"}, headers=BROWSER)
            self.assertEqual(r.status_code, 409)
            self.assertIn("no open question", r.json()["error"])
            state["write_status"] = 403
            r = await c.post(path, json={"question": "q1", "value": "x"}, headers=BROWSER)
            self.assertEqual(r.status_code, 403)

    async def test_feedback_is_recorded_as_given(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            body = {"target": {"rid": "7c1e9a02", "claim": 4}, "category": "wrong_fact",
                    "text": "Not the loader."}  # fmt: skip
            r = await c.post("/api/tickets/TKT-0001/feedback", json=body, headers=BROWSER)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(writes[-1], ("/work/TKT-0001/record", {"kind": "feedback", **body}))
            self.assertEqual(r.json()["feedback"]["id"], "f9")
            r = await c.post(
                "/api/tickets/TKT-0001/feedback", json={"category": "good"}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 400)
            state["write_status"] = 422
            r = await c.post("/api/tickets/TKT-0001/feedback", json=body, headers=BROWSER)
            self.assertEqual(r.status_code, 400)
            self.assertIn("target", r.json()["error"])

    async def test_feedback_or_a_comment_starts_the_authors_goal_run_when_one_can_start(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            wake = stack.enter_context(patch("app.goal_worker.wake", AsyncMock(return_value=True)))
            fb = {"target": {"seq": 4}, "category": "missing", "text": "No scheduled task."}
            r = await c.post("/api/tickets/tkt-0001/feedback", json=fb, headers=BROWSER)
            self.assertIs(r.json()["resumed"], True)
            wake.assert_awaited_with("TKT-0001", "100000000000001")
            r = await c.post(
                "/api/tickets/tkt-0001/comments",
                json={"text": "Thirteen nights."},
                headers={**BROWSER, "Accept": "text/markdown"},
            )
            self.assertEqual(
                r.text, "Recorded comment c9; the goal's next run is starting and reads it.\n"
            )
            # No goal of theirs that can run, or the goal cannot be read: it is recorded all
            # the same and waits for the next turn.
            for outcome in ({"return_value": False}, {"side_effect": httpx.ConnectError("down")}):
                wake.reset_mock(return_value=True, side_effect=True)
                wake.configure_mock(**outcome)
                r = await c.post(
                    "/api/tickets/tkt-0001/comments", json={"text": "x"}, headers=BROWSER
                )
                self.assertEqual(r.status_code, 200, r.text)
                self.assertIs(r.json()["resumed"], False)
                self.assertEqual(r.json()["comment"]["id"], "c9")

    async def test_a_comment_is_recorded_on_the_ticket_or_a_step(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            for body in ({"text": "Scope looks right."},
                         {"target": {"seq": 4}, "text": "Why this order?"},
                         {"target": {"milestone": "m2"}, "text": "Blocked on access."}):  # fmt: skip
                r = await c.post("/api/tickets/TKT-0001/comments", json=body, headers=BROWSER)
                self.assertEqual(r.status_code, 200, r.text)
                self.assertEqual(writes[-1], ("/work/TKT-0001/record", {"kind": "comment", **body}))
                self.assertEqual(r.json()["comment"]["id"], "c9")
            for bad in ({}, {"text": "x", "category": "good"}):
                r = await c.post("/api/tickets/TKT-0001/comments", json=bad, headers=BROWSER)
                self.assertEqual(r.status_code, 400, bad)

    async def test_close_and_reopen_go_to_the_store_which_decides_who(self):
        with ExitStack() as stack:
            c, _, _ = client_for(stack)
            r = await c.post(
                "/api/tickets/tkt-0001/close", json={"reason": "Done."}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(
                writes[-1], ("/work/tkt-0001/close", {"commits": [], "reason": "Done."})
            )
            self.assertEqual(r.json()["ticket"]["status"], "done")
            r = await c.post("/api/tickets/TKT-0001/close", json={}, headers=BROWSER)
            self.assertEqual(writes[-1], ("/work/TKT-0001/close", {"commits": []}))
            r = await c.post("/api/tickets/TKT-0001/reopen", json={"reason": "More to do."},
                             headers=BROWSER)  # fmt: skip
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(writes[-1], ("/work/TKT-0001/reopen", {"reason": "More to do."}))
            self.assertEqual(r.json()["ticket"]["status"], "open")
            # Reopening needs a reason; neither takes other fields.
            before = len(writes)
            for path, bad in (("reopen", {}), ("reopen", {"reason": "x"}),
                              ("close", {"reason": "x" * 501}), ("close", {"commits": ["a"]})):  # fmt: skip
                r = await c.post(f"/api/tickets/TKT-0001/{path}", json=bad, headers=BROWSER)
                self.assertEqual(r.status_code, 400, (path, bad))
            self.assertEqual(len(writes), before)
            # Not the owner or an admin: the store's refusal reaches the page.
            state["write_status"] = 403
            r = await c.post("/api/tickets/TKT-0001/close", json={}, headers=BROWSER)
            self.assertEqual(r.status_code, 403)
            # A forged cross-site write is refused before anything runs.
            forged = {k: v for k, v in BROWSER.items() if k != "X-Requested-With"}
            r = await c.post("/api/tickets/TKT-0001/close", json={}, headers=forged)
            self.assertEqual(r.status_code, 403)
            self.assertEqual(len(writes), before)


UPLOAD = "ab" * 16
vault = {"uploads": {}, "calls": [], "refuse": None}
triage = {"state": "queued", "started": 0}


def vault_handler(request: httpx.Request) -> httpx.Response:
    import json as _json_mod

    body = _json_mod.loads(request.content) if request.content else {}
    vault["calls"].append((request.method, request.url.path, body))
    if vault["refuse"]:
        status, why = vault["refuse"]
        return httpx.Response(status, json={"error": why})
    path = request.url.path
    if request.method == "POST" and path == "/v1/uploads":
        made = {"id": UPLOAD, "owner": body["owner"], "ticket": body["ticket"], "name": body["name"],
                "size": body["size"], "offset": 0, "state": "uploading", "sha256": "",
                "declared": body["declared"], "chunk": 48 * 1024 * 1024}  # fmt: skip
        vault["uploads"][UPLOAD] = made
        return httpx.Response(201, json=made)
    found = vault["uploads"].get(path.split("/")[3]) if path.startswith("/v1/uploads/") else None
    if path.startswith("/v1/uploads/") and found is None:
        return httpx.Response(404, json={"error": "no such upload"})
    if path.endswith("/registered"):
        found["state"] = "registered"
        return httpx.Response(200, json={"sha256": SHA, "size": found["size"], "present": True,
                                         "name": found["name"], "expires": "2027-11-11T00:00:00+00:00"})  # fmt: skip
    if path.startswith("/v1/uploads/"):
        return httpx.Response(200, json=found)
    if path == "/v1/usage":
        return httpx.Response(200, json={"owner": request.url.params["owner"], "owner_bytes": 5,
                                         "owner_limit": 100, "total_bytes": 9, "total_limit": 400,
                                         "file_limit": 15})  # fmt: skip
    return httpx.Response(404, json={"error": "not found"})


async def fake_triage(sha, *, start=True):
    if triage["state"] == "absent" and start:
        triage["state"] = "queued"
        triage["started"] += 1
    out = {"state": triage["state"]}
    if triage["state"] == "done":
        out["result"] = {"sha256": sha, "state": "done", "size": 3, "type": "data"}
    return out


deep = {"state": "absent", "started": 0, "refuse": None}
extracted: list[tuple[str, str]] = []
MEMBER = "cd" * 32


async def fake_analysis(sha):
    return {"state": deep["state"]}


async def fake_analyze(sha):
    if deep["refuse"]:
        raise binary_analysis.Refused(*deep["refuse"])
    if deep["state"] in ("absent", "replaced", "failed"):
        deep["state"] = "running"
        deep["started"] += 1
    return {"state": deep["state"]}


async def fake_extract(sha, member):
    extracted.append((sha, member))
    if member == "missing":
        raise binary_analysis.Refused("no such member, or it is empty or a directory", 404)
    return {
        "sha256": MEMBER,
        "size": 2_412_544,
        "name": member,
        "parent": sha,
        "type": "ELF 64-bit",
    }


def owner_ctx() -> RequestContext:
    """The owner, as a background follow would run: for direct calls outside a route."""

    async def no(*_a, **_k):
        return False

    return RequestContext(OWNER, "1", "c", "t", False, False, no, no)


class Files(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        seen.clear()
        writes.clear()
        state.update(goal_status=200, down=False, write_status=200)
        vault.update(uploads={}, calls=[], refuse=None)
        triage.update(state="absent", started=0)
        ticket_files._watching.clear()
        deep.update(state="absent", started=0, refuse=None)
        extracted.clear()

    def client(self, stack, tier="admin"):
        c, _, _ = client_for(stack)
        for p in (
            patch.object(file_vault, "_transport", httpx.MockTransport(vault_handler)),
            patch.object(binary_analysis, "triage", fake_triage),
            patch("app.principals.tier_of", lambda _e: tier),
            patch.object(ticket_files, "POLL_SECONDS", 0.01),
            patch.object(binary_analysis, "analysis", fake_analysis),
            patch.object(binary_analysis, "analyze", fake_analyze),
            patch.object(binary_analysis, "extract", fake_extract),
        ):
            stack.enter_context(p)
        tickets_api._contexts.clear()
        return c

    async def test_an_upload_is_opened_for_the_caller_on_the_ticket(self):
        with ExitStack() as stack:
            c = self.client(stack)
            r = await c.post("/api/tickets/tkt-0001/uploads",
                             json={"name": "router-fw.bin", "size": 14_300_000_000, "declared": "firmware"},
                             headers=BROWSER)  # fmt: skip
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json(), {"upload": UPLOAD, "url": f"/uploads/{UPLOAD}", "chunk": 48 * 1024 * 1024,
                                        "size": 14_300_000_000, "name": "router-fw.bin"})  # fmt: skip
            # The vault is told who and which ticket by the bot, never by the browser.
            self.assertEqual(vault["calls"][-1][2], {"owner": OWNER, "ticket": "TKT-0001", "name": "router-fw.bin",
                                                     "size": 14_300_000_000, "declared": "firmware"})  # fmt: skip
            for bad in ({"name": "x"}, {"name": "x", "size": "12"}, {"name": 5, "size": 1},
                        {"name": "x", "size": 1, "declared": "malware"},
                        {"name": "x", "size": 1, "owner": "someone@example.com"}):  # fmt: skip
                r = await c.post("/api/tickets/TKT-0001/uploads", json=bad, headers=BROWSER)
                self.assertEqual(r.status_code, 400, bad)
            r = await c.post(
                "/api/tickets/TKT-0999/uploads", json={"name": "x", "size": 1}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 404)
            # The vault's refusals reach the page with their reason.
            for status, why in ((413, "a file is limited to 15 GiB"), (507, "the file store is full"),
                                (429, "4 uploads are already in progress")):  # fmt: skip
                vault["refuse"] = (status, why)
                r = await c.post(
                    "/api/tickets/TKT-0001/uploads", json={"name": "x", "size": 1}, headers=BROWSER
                )
                self.assertEqual((r.status_code, r.json()["error"]), (status, why))

    async def test_readers_cannot_upload(self):
        with ExitStack() as stack:
            c = self.client(stack, tier="reader")
            r = await c.post(
                "/api/tickets/TKT-0001/uploads", json={"name": "x", "size": 1}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 403)
            r = await c.post(
                "/api/tickets/TKT-0001/files", json={"upload": UPLOAD}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 403)
            self.assertEqual(vault["calls"], [])

    async def test_a_finished_upload_goes_on_the_ticket_and_triage_is_followed(self):
        with ExitStack() as stack:
            c = self.client(stack)
            await c.post("/api/tickets/TKT-0001/uploads", json={"name": "fw.bin", "size": 3, "declared": "firmware"},
                         headers=BROWSER)  # fmt: skip
            r = await c.post(
                "/api/tickets/TKT-0001/files", json={"upload": UPLOAD}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 409)  # not all bytes have arrived
            self.assertIn("0 of 3 bytes", r.json()["error"])
            self.assertEqual(writes, [])

            vault["uploads"][UPLOAD].update(state="complete", offset=3, sha256=SHA)
            # Someone else's upload, or one for another ticket, cannot be registered here.
            r = await c.post(
                "/api/tickets/TKT-0002/files", json={"upload": UPLOAD}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 403)
            vault["uploads"][UPLOAD]["owner"] = "other@example.com"
            r = await c.post(
                "/api/tickets/TKT-0001/files", json={"upload": UPLOAD}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 403)
            self.assertEqual(writes, [])
            vault["uploads"][UPLOAD]["owner"] = OWNER

            r = await c.post(
                "/api/tickets/TKT-0001/files", json={"upload": UPLOAD}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(writes[0], ("/work/TKT-0001/record",
                                         {"kind": "file", "sha256": SHA, "name": "fw.bin", "size": 3,
                                          "state": "registered", "expires": "2027-11-11T00:00:00+00:00",
                                          "declared": "firmware"}))  # fmt: skip
            self.assertEqual(r.json()["triage"], "queued")
            self.assertEqual(triage["started"], 1)

            # Triage finishes in the sandbox; the watcher records it on the ticket, once.
            ITEMS["TKT-0001"]["record"]["files"][0]["state"] = "registered"
            self.addCleanup(ITEMS["TKT-0001"]["record"]["files"][0].update, state="triaged")
            triage["state"] = "done"
            for _ in range(100):
                if len(writes) > 1:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(
                writes[1],
                ("/work/TKT-0001/record", {"kind": "file", "sha256": SHA, "state": "triaged"}),
            )
            await asyncio.sleep(0.05)
            self.assertEqual(len(writes), 2)
            self.assertEqual(ticket_files._watching, set())

    async def test_a_file_is_read_with_its_triage_and_settled_late(self):
        with ExitStack() as stack:
            c = self.client(stack)
            triage["state"] = "done"
            # The ticket's file is still `triaged` in the sample: nothing more to record.
            r = await c.get(f"/api/tickets/TKT-0001/files/{SHA}")
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["triage"]["result"]["type"], "data")
            self.assertEqual(writes, [])
            # A file left at `registered` (the bot restarted mid-triage): a GET, which a
            # cross-site link can make with the Access cookie, records and starts nothing.
            ITEMS["TKT-0001"]["record"]["files"][0]["state"] = "registered"
            r = await c.get(f"/api/tickets/TKT-0001/files/{SHA}")
            self.assertEqual((r.json()["file"]["state"], writes), ("registered", []))
            triage["state"] = "absent"
            r = await c.get(f"/api/tickets/TKT-0001/files/{SHA}")
            self.assertEqual((r.json()["triage"]["state"], triage["started"]), ("absent", 0))
            triage["state"] = "done"
            # The page's POST settles it.
            path = f"/api/tickets/TKT-0001/files/{SHA}/triage"
            forged = {k: v for k, v in BROWSER.items() if k != "X-Requested-With"}
            self.assertEqual((await c.post(path, json={}, headers=forged)).status_code, 403)
            self.assertEqual(writes, [])
            r = await c.post(path, json={}, headers=BROWSER)
            self.assertEqual(r.json()["file"]["state"], "triaged")
            self.assertEqual(
                writes,
                [("/work/TKT-0001/record", {"kind": "file", "sha256": SHA, "state": "triaged"})],
            )
            ITEMS["TKT-0001"]["record"]["files"][0]["state"] = "triaged"

            r = await c.get("/api/tickets/TKT-0001/files/" + "0" * 64)
            self.assertEqual(r.status_code, 404)
            r = await c.get(f"/api/tickets/TKT-0003/files/{SHA}")
            self.assertEqual(r.status_code, 404)  # on another ticket it is not this ticket's file

            r = await c.get(
                f"/api/tickets/TKT-0001/files/{SHA}", headers={"Accept": "text/markdown"}
            )
            self.assertIn("# disk.img (" + SHA + ")", r.text)
            self.assertIn('"type":"data"', r.text)

    async def test_a_reader_sees_a_file_but_starts_and_records_nothing(self):
        with ExitStack() as stack:
            c = self.client(stack, tier="reader")
            ITEMS["TKT-0001"]["record"]["files"][0]["state"] = "registered"
            r = await c.get(f"/api/tickets/TKT-0001/files/{SHA}")
            ITEMS["TKT-0001"]["record"]["files"][0]["state"] = "triaged"
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["triage"], {"state": "absent"})
            self.assertEqual((triage["started"], writes), (0, []))
            r = await c.post(f"/api/tickets/TKT-0001/files/{SHA}/triage", json={}, headers=BROWSER)
            self.assertEqual(r.status_code, 403)
            self.assertEqual((triage["started"], writes), (0, []))

    async def test_a_member_is_extracted_onto_the_ticket_and_triaged(self):
        with ExitStack() as stack:
            c = self.client(stack)
            path = f"/api/tickets/TKT-0001/files/{SHA}/members"
            r = await c.post(path, json={"member": "sbin/loader"}, headers=BROWSER)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(extracted, [(SHA, "sbin/loader")])
            self.assertEqual(writes[0], ("/work/TKT-0001/record",
                                         {"kind": "file", "sha256": MEMBER, "name": "sbin/loader",
                                          "size": 2_412_544, "state": "registered", "parent": SHA}))  # fmt: skip
            self.assertEqual(r.json()["triage"], "queued")
            # A file that is not on this ticket cannot be extracted from, whoever asks.
            r = await c.post(
                f"/api/tickets/TKT-0003/files/{SHA}/members", json={"member": "x"}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 404)
            self.assertEqual(len(extracted), 1)
            r = await c.post(path, json={"member": "missing"}, headers=BROWSER)
            self.assertEqual(
                (r.status_code, r.json()["error"]),
                (404, "no such member, or it is empty or a directory"),
            )
            for bad in ({}, {"member": ""}, {"member": 5}, {"member": "x" * 1001}):
                r = await c.post(path, json=bad, headers=BROWSER)
                self.assertEqual(r.status_code, 400, bad)

    async def test_code_analysis_is_started_followed_and_recorded(self):
        with ExitStack() as stack:
            c = self.client(stack)
            path = f"/api/tickets/TKT-0001/files/{SHA}/analysis"
            r = await c.post(path, json={}, headers=BROWSER)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json(), {"analysis": {"state": "running"}})
            self.assertEqual(
                writes[0],
                ("/work/TKT-0001/record", {"kind": "file", "sha256": SHA, "analysis": "analyzing"}),
            )
            # The ticket now says analyzing; when the sandbox is ready the watcher records it.
            ITEMS["TKT-0001"]["record"]["files"][0]["analysis"] = "analyzing"
            self.addCleanup(ITEMS["TKT-0001"]["record"]["files"][0].pop, "analysis", None)
            deep["state"] = "ready"
            for _ in range(100):
                if len(writes) > 1:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(
                writes[1],
                ("/work/TKT-0001/record", {"kind": "file", "sha256": SHA, "analysis": "analyzed"}),
            )

            # The read shows where analysis stands; a failure is recorded as the analysis's,
            # and the triage outcome stays as it was.
            ITEMS["TKT-0001"]["record"]["files"][0]["analysis"] = "analyzing"
            deep["state"] = "failed"
            writes.clear()
            r = await c.post(f"/api/tickets/TKT-0001/files/{SHA}/triage", json={}, headers=BROWSER)
            self.assertEqual(r.json()["analysis"], {"state": "failed"})
            self.assertEqual(
                (r.json()["file"]["state"], r.json()["file"]["analysis"]), ("triaged", "failed")
            )
            self.assertEqual(
                writes,
                [("/work/TKT-0001/record", {"kind": "file", "sha256": SHA, "analysis": "failed"})],
            )

            # The sandbox's refusals reach the page with their reason.
            for status, why in (
                (413, "code analysis is limited to 1024 MiB"),
                (429, "another file is being analysed"),
            ):
                deep["refuse"] = (why, status)
                r = await c.post(path, json={}, headers=BROWSER)
                self.assertEqual((r.status_code, r.json()["error"]), (status, why))
            r = await c.post(
                f"/api/tickets/TKT-0001/files/{'0' * 64}/analysis", json={}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 404)

    async def test_analysis_started_before_triage_ends_keeps_both_outcomes(self):
        entry = ITEMS["TKT-0001"]["record"]["files"][0]
        self.addCleanup(entry.update, state="triaged")
        self.addCleanup(entry.pop, "analysis", None)
        entry["state"] = "registered"
        triage["state"] = "running"
        with ExitStack() as stack:
            c = self.client(stack)
            r = await c.post(
                f"/api/tickets/TKT-0001/files/{SHA}/analysis", json={}, headers=BROWSER
            )
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(writes[0][1], {"kind": "file", "sha256": SHA, "analysis": "analyzing"})
            entry["analysis"] = "analyzing"
            ticket_files._watching.clear()  # the read below settles; no watcher races it
            # Triage fails, then analysis fails: the read records each in its own field.
            triage["state"], deep["state"] = "failed", "failed"
            writes.clear()
            r = await c.post(f"/api/tickets/TKT-0001/files/{SHA}/triage", json={}, headers=BROWSER)
            self.assertEqual(
                [w[1] for w in writes],
                [{"kind": "file", "sha256": SHA, "state": "failed"},
                 {"kind": "file", "sha256": SHA, "analysis": "failed"}],
            )  # fmt: skip
            self.assertEqual(
                (r.json()["file"]["state"], r.json()["file"]["analysis"]), ("failed", "failed")
            )

    async def test_an_old_form_entry_is_settled_into_both_fields(self):
        # Written before the split: analysis was in `state`.
        entry = ITEMS["TKT-0001"]["record"]["files"][0]
        self.addCleanup(entry.update, state="triaged")
        entry["state"] = "analyzing"
        deep["state"] = "ready"
        with ExitStack() as stack:
            self.client(stack)
            with bind(owner_ctx()):
                got = await ticket_files.settle("TKT-0001", SHA, "analysis", "ready")
        self.assertEqual(got, "analyzed")
        self.assertEqual(
            writes[-1][1],
            {"kind": "file", "sha256": SHA, "analysis": "analyzed", "state": "triaged"},
        )
        self.assertEqual(ticket_files.analysis_of({"state": "analyzed"}), "analyzed")
        self.assertEqual(
            ticket_files.analysis_of({"state": "triaged", "analysis": "replaced"}), "replaced"
        )
        self.assertIsNone(ticket_files.analysis_of({"state": "triaged"}))

    async def test_settle_uses_the_state_it_is_given(self):
        calls = []

        async def counting(sha, *, start=True):
            calls.append(sha)
            return {"state": "done"}

        with ExitStack() as stack:
            self.client(stack)
            stack.enter_context(patch.object(binary_analysis, "triage", counting))
            with bind(owner_ctx()):
                await ticket_files.settle("TKT-0001", SHA, "triage", "done")
                self.assertEqual(calls, [])  # no second fetch from the sandbox
                await ticket_files.settle("TKT-0001", SHA, "triage")
            self.assertEqual(calls, [SHA])

    async def test_the_same_file_on_two_tickets_is_followed_on_each(self):
        started = []

        async def fake_follow(ctx, ref, sha, kind):
            started.append(ref)

        with patch.object(ticket_files, "_follow", fake_follow):
            for ref in ("TKT-0001", "TKT-0003", "TKT-0001"):
                ticket_files.follow(None, ref, SHA, "analysis")
            await asyncio.sleep(0)
        self.assertEqual(sorted(started), ["TKT-0001", "TKT-0003"])

    async def test_a_refused_record_after_triage_still_reports_the_triage(self):
        async def refused(*_a, **_k):
            raise ticket_files.StoreRefused(409, "conflict")

        entry = ITEMS["TKT-0001"]["record"]["files"][0]
        self.addCleanup(entry.update, state="triaged")
        entry["state"] = "registered"
        triage["state"] = "done"
        with ExitStack() as stack:
            self.client(stack)
            stack.enter_context(patch.object(ticket_files, "settle", refused))
            got = await ticket_files.start_triage(None, "TKT-0001", SHA)
        self.assertEqual(got, "done")

    async def test_readers_start_nothing_in_the_sandbox(self):
        with ExitStack() as stack:
            c = self.client(stack, tier="reader")
            for path, body in ((f"/api/tickets/TKT-0001/files/{SHA}/members", {"member": "x"}),
                               (f"/api/tickets/TKT-0001/files/{SHA}/analysis", {})):  # fmt: skip
                r = await c.post(path, json=body, headers=BROWSER)
                self.assertEqual(r.status_code, 403)
            self.assertEqual((extracted, deep["started"]), ([], 0))

    async def test_usage_is_the_callers(self):
        with ExitStack() as stack:
            c = self.client(stack)
            r = await c.get("/api/uploads/usage")
            self.assertEqual(r.json()["owner"], OWNER)
            self.assertEqual(r.json()["owner_bytes"], 5)


import asyncio  # noqa: E402

raise SystemExit(run_unittest(Tickets, Files))
