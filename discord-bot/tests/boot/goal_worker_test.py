"""Unattended milestone runs: when one may start, that it drives one real turn as the
adopter, and that it stops on blocked, settled, idle and capped plans."""

from _check import run_unittest  # noqa: E402

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import goal_worker as w  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402


def context():
    return RequestContext(
        "owner@example.com",
        "7",
        "11",
        "11",
        False,
        False,
        AsyncMock(return_value=True),
        AsyncMock(),
        request_id="request",
        tier="operator",
    )


def goal(**over):
    base = {
        "revision": 5,
        "state": "ready",
        "unattended": True,
        "lease": None,
        "criteria": [
            {"kind": "human", "description": "Source data", "status": "done"},
            {"kind": "human", "description": "Build graph", "status": "pending"},
        ],
    }
    return {**base, **over}


REPLAYED = (
    [{"role": "assistant", "content": f"tool talk {i}"} for i in range(30)]
    + [{"role": "user", "content": "old guidance"}]
    + [{"role": "assistant", "content": "▶️ Unattended run 1 starting"}]
    + [{"role": "user", "content": "use DAFF for Australia"}]
    + [{"role": "assistant", "content": "status"}]
)


class Store:
    def __init__(self, goal, status="open"):
        self.goal, self.status, self.commands = goal, status, []
        self.checkpoint = "before"

    async def request(self, method, path, **kwargs):
        req = httpx.Request(method, "http://fixture" + path)
        if method == "GET" and path.endswith("/goal"):
            return httpx.Response(
                200, json={"goal": self.goal, "ticket_status": self.status}, request=req
            )
        if method == "GET":
            return httpx.Response(
                200, json={"id": "TKT-0001", "checkpoint": self.checkpoint}, request=req
            )
        body = kwargs["json"]
        self.commands.append(body)
        if body["action"] == "unattended":
            self.goal = {
                **self.goal,
                "revision": self.goal["revision"] + 1,
                "unattended": body["enabled"],
            }
        elif body["action"] == "propose_completion":
            self.goal = {
                **self.goal,
                "revision": self.goal["revision"] + 1,
                "state": "completion_proposed",
            }
        elif body["action"] == "milestone":
            criteria = [dict(c) for c in self.goal["criteria"]]
            criteria[body["index"]].update(status=body["status"], note=body["note"])
            self.goal = {**self.goal, "revision": self.goal["revision"] + 1, "criteria": criteria}
        return httpx.Response(200, json=self.goal, request=req)

    async def log(self, ref, kind, text, evidence=None):
        self.commands.append({"action": "log", "kind": kind, "text": text})
        return httpx.Response(200, json={}, request=httpx.Request("POST", "http://fixture/log"))


class Worker(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        setting = patch.object(
            settings, "feed_db_path", str(Path(self.directory.name) / "feeds.db")
        )
        setting.start()
        self.addCleanup(setting.stop)
        w.register("TKT-0001", "7", "11")

    def test_runnable_states(self):
        now = time.time()
        self.assertIsNone(w.runnable(goal(), "open", now))
        # An observation criterion settles by evidence, never by a note: every human milestone
        # done still leaves the goal open until the report's evidence is on the goal.
        from app import goal_planning

        humans = [{**c, "status": "done"} for c in goal()["criteria"]]
        criterion = goal_planning.report_criterion("TKT-0001")
        with_obs = goal(criteria=[*humans, criterion], evidence=[])
        self.assertIsNone(w.runnable(with_obs, "open", now))
        proof = {
            "observation_id": "o1",
            "provider": "harness",
            "predicate": "report_published",
            "subject": "TKT-0001",
            "arguments": ["TKT-0001", "pdf"],
            "contract_sha256": criterion["contract_sha256"],
            "observed_at": int(now) - 5,
        }
        self.assertEqual(w.runnable({**with_obs, "evidence": [proof]}, "open", now), "settled")
        self.assertEqual(w.runnable(goal(criteria=humans), "open", now), "settled")
        self.assertNotEqual(
            w.fingerprint(with_obs, {}), w.fingerprint({**with_obs, "evidence": [proof]}, {})
        )
        self.assertIsNone(w.runnable(goal(), "blocked", now), "a ticket blocker is not a stop")
        self.assertEqual(w.runnable(None, "open", now), "no-goal")
        self.assertEqual(w.runnable(goal(), "done", now), "ticket-closed")
        self.assertEqual(w.runnable(goal(state="planning"), "open", now), "state-planning")
        self.assertEqual(w.runnable(goal(unattended=False), "open", now), "paused")
        self.assertEqual(w.runnable(goal(lease={"expires_at": now + 60}), "open", now), "leased")
        self.assertIsNone(w.runnable(goal(lease={"expires_at": now - 1}), "open", now))
        # `running` with a live lease is "leased" (never a reason to forget the ticket);
        # `running` with an expired lease may be re-acquired.
        self.assertEqual(
            w.runnable(goal(state="running", lease={"expires_at": now + 60}), "open", now), "leased"
        )
        self.assertIsNone(
            w.runnable(goal(state="running", lease={"expires_at": now - 1}), "open", now)
        )
        blocked = goal(
            criteria=[
                {"kind": "human", "description": "x", "status": "blocked"},
                {"kind": "human", "description": "y", "status": "pending"},
            ]
        )
        self.assertEqual(w.runnable(blocked, "open", now), "blocked")
        settled = goal(
            criteria=[
                {"kind": "human", "description": "x", "status": "done"},
                {"kind": "human", "description": "y", "status": "skipped"},
            ]
        )
        self.assertEqual(w.runnable(settled, "open", now), "settled")

    def test_a_dm_from_the_owner_is_guidance_for_the_next_run(self):
        w._update("TKT-0001", next_at=time.time() + 3000)
        self.assertIsNone(w.nudge("8", "hello"), "not an owner")
        self.assertEqual(w.nudge("7", "note the cross-check as a limitation"), "TKT-0001")
        self.assertEqual(w.registered()[0]["next_at"], 0, "the next run starts now")
        w.register("TKT-0002", "7", "12")
        self.assertEqual(w.nudge("7", "more"), "?", "two goals and no ticket named")
        self.assertEqual(w.nudge("7", "tkt-0002: use DAFF"), "TKT-0002")
        w.forget("TKT-0002")

    async def test_feedback_from_the_owner_starts_the_next_run_only_when_one_can_start(self):
        async def woken(store, discord_id="7"):
            w._update("TKT-0001", next_at=time.time() + 3000)
            with patch.object(w, "ticket_client", store), bind(context()):
                done = await w.wake("TKT-0001", discord_id)
            return done, w.registered()[0]["next_at"] == 0

        self.assertEqual(await woken(Store(goal())), (True, True), "the next run starts now")
        self.assertEqual(await woken(Store(goal()), "8"), (False, False), "not the owner")
        self.assertEqual(await woken(Store(goal(state="planning"))), (False, False))
        self.assertEqual(await woken(Store(goal(unattended=False))), (False, False), "paused")
        blocked = [{"kind": "human", "description": "Pick one", "status": "blocked"}]
        self.assertEqual(await woken(Store(goal(criteria=blocked))), (False, False))
        live = goal(lease={"expires_at": time.time() + 60})
        self.assertEqual(await woken(Store(live)), (False, False), "a run is in progress")
        w._update("TKT-0001", runs=settings.goal_unattended_max_runs)
        self.assertEqual(await woken(Store(goal())), (False, False), "at the run cap")

    async def test_a_dropped_goal_tells_its_owner_why(self):
        """member-gone and thread-gone forget the goal; the owner hears it in their DM."""
        from unittest.mock import AsyncMock
        from types import SimpleNamespace as NS

        dm = NS(send=AsyncMock())
        bot = NS(fetch_user=AsyncMock(return_value=NS(create_dm=AsyncMock(return_value=dm))))
        entry = {"ticket": "TKT-0020", "discord_id": "7"}
        await w._warn_owner(bot, entry, "you are not a member of the channel")
        text = dm.send.call_args.args[0]
        self.assertIn("TKT-0020", text)
        self.assertIn("not a member", text)
        self.assertIn("/goal plan item:TKT-0020", text)
        # DMs closed: a log line, never an error out of the worker.
        closed = NS(fetch_user=AsyncMock(side_effect=RuntimeError("no")))
        await w._warn_owner(closed, entry, "its thread is gone")

    def test_start_and_summary_lines_name_the_milestone_and_the_recorded_state(self):
        """The ▶️ post names the milestone the run takes; the ⏹️ post is built from recorded
        state (stop reason, milestone moves, handoff, claims), never from the model's prose."""
        g = goal(
            criteria=[
                {"kind": "human", "description": "Source the lobbying data", "status": "done"},
                {"kind": "human", "description": "Map donors to members", "status": "pending"},
                {"kind": "human", "description": "Write it up", "status": "pending"},
            ]
        )
        line = w.start_line(2, "TKT-0020", g)
        self.assertIn("run 2", line)
        self.assertIn("milestone 2 of 3: Map donors to members", line)
        g["criteria"][1]["status"] = "active"
        self.assertIn("milestone 2 of 3 (continuing)", w.start_line(3, "TKT-0020", g))
        self.assertIn("no open milestone", w.start_line(4, "T", goal(criteria=[])))
        # A long description is cut at a word and marked, never mid-word.
        long = goal(criteria=[{"kind": "human", "description": "word " * 60, "status": "pending"}])
        line = w.start_line(5, "T", long)
        self.assertTrue(line.endswith("word…"), line[-30:])
        self.assertLess(len(line), 240)

        after_goal = {**g, "criteria": [dict(c) for c in g["criteria"]]}
        after_goal["criteria"][1]["note"] = "47 members matched"
        after_goal["criteria"][2]["status"] = "active"
        result = NS(text="x", stop_reason="throttled", turns=15)
        review = {"claims": 6, "failed": [{"sentence": "s"}], "timed_out": False}
        text = w.run_summary(
            2,
            "TKT-0020",
            result,
            (g, {"checkpoint": "a"}),
            (after_goal, {"checkpoint": "b"}),
            review,
        )
        self.assertIn(
            "Run 2 on `TKT-0020` stopped after repeating the same search after 15 turns", text
        )
        self.assertIn("milestone 2: note updated", text)
        self.assertIn("milestone 3: pending → active", text)
        self.assertIn("handoff recorded", text)
        self.assertIn("6 claims checked, 1 not established", text)
        quiet = w.run_summary(3, "T", None, (g, {}), (g, {}), None)
        self.assertIn("ended without an answer", quiet)
        self.assertIn("no milestone change · no new handoff · no checkable claims", quiet)

    def test_registry_round_trip(self):
        self.assertEqual([e["ticket"] for e in w.registered()], ["TKT-0001"])
        w._update("TKT-0001", runs=3, idle=1)
        self.assertEqual(w.registered()[0]["runs"], 3)
        # A column name reaches the SQL text, so only the named columns are accepted.
        for bad in ("adopted_at", "discord_id", "runs=9, idle"):
            with self.subTest(column=bad), self.assertRaises(ValueError):
                w._update("TKT-0001", **{bad: 1})
        self.assertEqual(w.registered()[0]["runs"], 3)
        w.register("TKT-0001", "7", "11")
        self.assertEqual(w.registered()[0]["runs"], 0, "re-registering resets the counters")
        w.forget("TKT-0001")
        self.assertEqual(w.registered(), [])

    async def drive_once(self, store, *, after=None, runs=0, idle=0, review=None):
        """One run_once with the gateway and the store faked; `after` mutates the store
        when the turn 'runs'; `review` is what the claim check left on the loop state."""
        w._update("TKT-0001", runs=runs, idle=idle, next_at=0)
        entry = w.registered()[0]
        dm = NS(send=AsyncMock(), id=990)
        member = NS(id=7, create_dm=AsyncMock(return_value=dm))
        origin = NS(send=AsyncMock(), guild=NS(fetch_member=AsyncMock(return_value=member)))
        bot = NS(get_channel=lambda _id: origin, fetch_channel=AsyncMock())
        self.origin = origin
        ctx = context()
        drives = []

        async def drive(message, got_ctx, thread, history, prompt, rid, started):
            drives.append((message.author.id, prompt, history, got_ctx.loop.unattended))
            self.assertIs(thread, dm, "the run talks in the owner's DM")
            self.assertIs(message.channel, origin, "admission stays with the adoption channel")
            if after:
                after(store)
            got_ctx.loop.review = review
            return NS(text="done")

        with (
            patch("app.bot.gate", AsyncMock(return_value=ctx)),
            patch("app.bot.replay", AsyncMock(return_value=REPLAYED)),
            patch("app.bot.drive", side_effect=drive),
            patch.object(w.ticket_client, "request", side_effect=store.request),
        ):
            outcome = await w.run_once(bot, entry)
        self.origin.send.assert_not_called()
        return outcome, drives, dm

    def test_run_evidence_counts_own_facts_and_repeats(self):
        from app.context import LoopState

        loop = LoopState()
        loop.facts = [("name", ("a", "b"), "S1 t()"), ("name", ("c", "d"), "r1/S1 t()")]
        loop.ledger = [
            ("quiver_data", "dataset=x", "ok"),
            ("quiver_data", "dataset=x", "throttled"),
            ("web_search", "query=y", "ok"),
            ("congress_votes", "bill=H.R. 1", "ok"),
            ("goal_milestone", "…", "ok"),
            ("goal_milestone", "…", "ok"),
            ("ticket_handoff", "…", "ok"),
        ]
        ev = w.run_evidence(loop, [("congress_votes", "bill=H.R. 1", "ok", 1)], -1)
        self.assertEqual(
            ev,
            {"facts_recorded": 1, "facts_before": 1, "lookups": 4, "repeat_share": 50},
            "bookkeeping calls are neither lookups nor repeats",
        )
        # Repetition that still moved a milestone (idle 0) is work; with nothing moved it stops.
        self.assertIsNone(
            w.decide(
                w.loop_facts(n=2, goal=goal(), idle=0, review=None, previous=None, evidence=ev)
            )[0]
        )
        reason, rule, facts = w.decide(
            w.loop_facts(n=2, goal=goal(), idle=1, review=None, previous=None, evidence=ev)
        )
        self.assertEqual(reason, "repetition")
        self.assertIn("repeated", rule)
        ev = {"facts_recorded": 0, "facts_before": 0, "lookups": 6, "repeat_share": 0}
        reason, rule, _ = w.decide(
            w.loop_facts(n=2, goal=goal(), idle=0, review=None, previous=None, evidence=ev)
        )
        self.assertEqual(reason, "no_evidence")
        self.assertIsNone(
            w.decide(w.loop_facts(n=2, goal=goal(), idle=0, review=None, previous=None))[0]
        )

    async def test_a_repetitive_run_pauses_the_goal_with_the_rule(self):
        store = Store(goal())

        async def drive(message, got_ctx, thread, history, prompt, rid, started):
            got_ctx.loop.ledger = [("web_search", "query=x", "ok")] * 4
            return NS(text="done")

        w._update("TKT-0001", runs=1, idle=0, next_at=0)
        entry = w.registered()[0]
        dm = NS(send=AsyncMock(), id=990)
        member = NS(id=7, create_dm=AsyncMock(return_value=dm))
        origin = NS(send=AsyncMock(), guild=NS(fetch_member=AsyncMock(return_value=member)))
        bot = NS(get_channel=lambda _id: origin, fetch_channel=AsyncMock())
        with (
            patch("app.bot.gate", AsyncMock(return_value=context())),
            patch("app.bot.replay", AsyncMock(return_value=REPLAYED)),
            patch("app.bot.drive", side_effect=drive),
            patch.object(w.ticket_client, "request", side_effect=store.request),
        ):
            outcome = await w.run_once(bot, entry)
        self.assertEqual(outcome, "repetition")
        self.assertIn("repeated ones already made", dm.send.call_args.args[0])
        self.assertEqual(w.registered(), [], "paused and forgotten")

    async def test_the_prompt_resumes_the_committed_step_and_lists_what_the_facts_call_for(self):
        from app import goal_facts
        from app.context import LoopState

        earlier = LoopState()
        earlier.facts = [
            (
                "campaign_committee",
                ("bioguide:W000832", "fec:C00900001"),
                "S1 member_lookup(name=Wahab)",
            )
        ]
        earlier.ledger = [("member_lookup", "name=Wahab", "ok")]
        goal_facts.remember("TKT-0001", "c83b9bae66964ef2", earlier)
        store = Store(goal())
        store.checkpoint = "- Next step: finish M3. Next: congress_votes(bill=H.R. 3633)"
        outcome, drives, _ = await self.drive_once(store)
        prompt = drives[0][1]
        self.assertIn(
            "Resume with the step the last handoff committed to: congress_votes(bill=H.R. 3633)",
            prompt,
        )
        self.assertIn(
            "- fec_contributions(committee=C00900001) — a member's campaign committee has no receipts on file",
            prompt,
        )

    async def test_the_prompt_lists_earlier_lookups_from_the_fact_store(self):
        from app import goal_facts
        from app.context import LoopState

        earlier = LoopState()
        earlier.facts = [
            (
                "name",
                ("bill:hr1-119", "One Big Beautiful Bill Act"),
                "S1 congress_votes(bill=H.R. 1)",
            )
        ]
        earlier.ledger = [("congress_votes", "bill=H.R. 1, congress=119", "ok")]
        goal_facts.remember("TKT-0001", "c83b9bae66964ef2", earlier)
        outcome, drives, _ = await self.drive_once(Store(goal()))
        self.assertEqual(outcome, "ran")
        self.assertIn("Already on file from earlier runs", drives[0][1])
        self.assertIn("- congress_votes(bill=H.R. 1, congress=119) → ok", drives[0][1])
        self.assertIn("1 recorded facts", drives[0][1])
        store = Store(goal())
        outcome, drives, _ = await self.drive_once(store, runs=1)
        self.assertIn("Already on file", drives[0][1])
        # A ticket with nothing on file gets no such block.
        w.register("TKT-0002", "7", "11")
        self.assertEqual(goal_facts.note(goal_facts.recall("TKT-0002")), "")

    async def test_a_run_is_driven_as_the_adopter_and_progress_resets_idle(self):
        store = Store(goal())

        def progress(s):
            s.goal["criteria"][1]["status"] = "active"
            s.checkpoint = "after"

        outcome, drives, channel = await self.drive_once(store, after=progress, idle=1)
        self.assertEqual(outcome, "ran")
        self.assertEqual(drives[0][0], 7)
        self.assertIn("Unattended run 1", drives[0][1])
        self.assertIn("goal_milestone", drives[0][1])
        self.assertIn("ticket_handoff", drives[0][1])
        # Only the owner's recent words are replayed; the plan and handoff carry the rest.
        self.assertEqual(
            [m["content"] for m in drives[0][2]], ["old guidance", "use DAFF for Australia"]
        )
        self.assertTrue(drives[0][3], "the loop knows this run is unattended")
        entry = w.registered()[0]
        self.assertEqual((entry["runs"], entry["idle"]), (1, 0))
        self.assertGreater(entry["next_at"], time.time())
        self.assertIn("starting", channel.send.call_args_list[0].args[0])

    async def test_no_progress_counts_idle_and_then_pauses(self):
        store = Store(goal())
        outcome, drives, _ = await self.drive_once(store, idle=0)
        self.assertEqual(outcome, "ran")
        self.assertEqual(w.registered()[0]["idle"], 1)

        def noted(s):  # a milestone that spans runs shows progress through its note
            s.goal["criteria"][1]["note"] = "found the MLA series"

        outcome, _, _ = await self.drive_once(store, after=noted, idle=1)
        self.assertEqual((outcome, w.registered()[0]["idle"]), ("ran", 0))
        with patch.object(settings, "goal_unattended_max_idle", 2):
            outcome, drives, channel = await self.drive_once(store, idle=2)
        self.assertEqual(outcome, "idle-paused")
        self.assertEqual(drives, [])
        self.assertEqual(
            store.commands[-1], {"action": "unattended", "revision": 5, "enabled": False}
        )
        self.assertEqual(w.registered(), [])
        self.assertIn("Paused", channel.send.call_args.args[0])

    async def test_blocked_pings_owner_and_settled_proposes_completion(self):
        store = Store(goal())

        def block(s):
            s.goal["criteria"][1]["status"] = "blocked"

        store.goal["criteria"][1]["note"] = "need the owner to pick the roll calls"
        outcome, _, channel = await self.drive_once(store, after=block)
        self.assertEqual(outcome, "blocked")
        from app import ticket_commands as tc

        sent = channel.send.call_args
        self.assertIn("<@7>", sent.args[0])
        self.assertIn("pick the roll calls", sent.args[0])
        self.assertIsInstance(sent.kwargs["view"], tc.BlockedView, "the owner can answer")
        self.assertEqual(w.registered()[0]["ticket"], "TKT-0001", "stays registered for resumption")
        channel.send.reset_mock()
        outcome, drives, _ = await self.drive_once(store)
        self.assertEqual((outcome, drives), ("blocked", []))
        channel.send.assert_not_called()  # the same block is asked about once
        # The owner's answer: a decision on the ticket, the milestone active, the run due now.
        with (
            bind(context()),
            patch.object(w.ticket_client, "request", side_effect=store.request),
            patch.object(w.ticket_client, "log", side_effect=store.log),
        ):
            reopened = await w.answer_block("TKT-0001", "pull every House Nay on roll 199")
        self.assertEqual(reopened, (2, "Build graph"))
        self.assertEqual(store.goal["criteria"][1]["status"], "active")
        self.assertIn("Owner decided: pull every House Nay", store.goal["criteria"][1]["note"])
        decision = [c for c in store.commands if c.get("action") == "log"][-1]
        self.assertEqual(decision["kind"], "decision")
        self.assertIn("Owner decided: pull every House Nay", decision["text"])
        self.assertEqual(w.registered()[0]["next_at"], 0)
        with bind(context()), patch.object(w.ticket_client, "request", side_effect=store.request):
            self.assertIsNone(await w.answer_block("TKT-0001", "again"), "nothing blocked now")

        store = Store(goal())

        def finish(s):
            s.goal["criteria"][1]["status"] = "done"

        outcome, _, channel = await self.drive_once(store, after=finish)
        self.assertEqual(outcome, "settled")
        self.assertEqual(
            [c["action"] for c in store.commands], ["unattended", "propose_completion"]
        )
        self.assertEqual(w.registered(), [])
        self.assertIn("Every milestone", channel.send.call_args.args[0])

    async def test_failed_claims_become_the_next_runs_observation(self):
        store = Store(goal())
        review = {
            "claims": 3,
            "failed": [
                {
                    "sentence": "Pelosi made 9 NVDA trades in 2024.",
                    "verdict": "unsupported",
                    "because": "no recorded fact gives this",
                }
            ],
        }
        outcome, drives, _ = await self.drive_once(store, review=review)
        self.assertEqual(outcome, "ran")
        self.assertNotIn("Observation from run", drives[0][1])
        self.assertEqual(json.loads(w.registered()[0]["last_review"])["failed"], review["failed"])

        def noted(s):
            s.goal["criteria"][1]["note"] = "re-checked the trades"

        outcome, drives, _ = await self.drive_once(
            store, after=noted, runs=1, review={"claims": 3, "failed": []}
        )
        self.assertEqual(outcome, "ran")
        self.assertIn("Observation from run 1", drives[0][1])
        self.assertIn('unsupported: "Pelosi made 9 NVDA trades in 2024."', drives[0][1])
        outcome, drives, _ = await self.drive_once(
            store, runs=2, review={"claims": 3, "failed": []}
        )
        self.assertNotIn("Observation from run", drives[0][1], "a clean run adds no observation")

    async def test_the_loop_stops_when_claims_stop_improving(self):
        store = Store(goal())
        stuck = {
            "claims": 2,
            "failed": [{"sentence": "X", "verdict": "unsupported", "because": "no fact"}],
        }
        outcome, _, _ = await self.drive_once(store, review=stuck)
        self.assertEqual(outcome, "ran")  # first run: nothing to compare with
        outcome, _, channel = await self.drive_once(store, runs=1, idle=0, review=stuck)
        self.assertEqual(outcome, "no-progress")
        self.assertIn("as many claims failed as last run", channel.send.call_args.args[0])
        self.assertEqual(store.commands[-1]["action"], "unattended")
        self.assertEqual(w.registered(), [])

    async def test_the_loop_stops_before_a_run_the_budget_cannot_admit(self):
        store = Store(goal(budgeted=True, max_seconds=600, reserved_seconds=570))
        outcome, _, channel = await self.drive_once(store)
        self.assertEqual(outcome, "budget")
        self.assertIn("too little goal time", channel.send.call_args.args[0])
        self.assertIn("remaining_seconds(30)", channel.send.call_args.args[0])
        self.assertEqual(w.registered(), [])

    async def test_settled_names_the_rule_and_lists_unverified_claims(self):
        store = Store(goal())

        def finish(s):
            s.goal["criteria"][1]["status"] = "done"

        outcome, _, channel = await self.drive_once(
            store, after=finish, review={"claims": 2, "failed": []}
        )
        self.assertEqual(outcome, "settled")
        self.assertIn("claims all held", channel.send.call_args.args[0])
        store = Store(goal())
        w.register("TKT-0001", "7", "1")
        left = {
            "claims": 2,
            "failed": [{"sentence": "Y", "verdict": "contradicted", "because": "source says 3"}],
        }
        outcome, _, channel = await self.drive_once(store, after=finish, review=left)
        self.assertEqual(outcome, "settled")
        self.assertIn("still has 1 statement", channel.send.call_args.args[0])
        self.assertIn('contradicted: "Y"', channel.send.call_args.args[0])
        self.assertEqual(
            [c["action"] for c in store.commands], ["unattended", "propose_completion"]
        )

    def test_decide_reads_the_loop_program(self):
        healthy = {
            "n": 2,
            "goal": goal(),
            "idle": 0,
            "review": {"failed": [1, 2]},
            "previous": {"failed": [1, 2, 3]},
        }
        self.assertEqual(w.decide(w.loop_facts(**healthy)), (None, "", []))
        reason, rule, facts = w.decide(
            w.loop_facts(**{**healthy, "n": settings.goal_unattended_max_runs})
        )
        self.assertEqual((reason, rule), ("run_cap", "the adoption's run cap is reached"))
        self.assertIn(f"max_runs({settings.goal_unattended_max_runs})", facts)
        settled = goal(criteria=[{"kind": "human", "status": "done"}])
        self.assertEqual(
            w.decide(w.loop_facts(**{**healthy, "goal": settled, "review": None}))[0], "settled"
        )
        self.assertEqual(
            w.decide(w.loop_facts(**{**healthy, "goal": settled, "review": {"failed": []}}))[0],
            "grounded",
        )
        # No goal reads as nothing open; the worker's pre-run gate ("no-goal") runs first.
        self.assertEqual(
            w.decide(w.loop_facts(**{**healthy, "goal": None, "review": None}))[0], "settled"
        )

    async def test_a_dead_lease_of_ours_is_recovered_before_the_run(self):
        now = time.time()
        store = Store(goal(lease={"run_id": "dead", "fence": 2, "expires_at": now + 80000}))
        released = goal(lease=None)

        async def recover(ticket, state):
            store.goal = released
            return released

        with patch.object(w.goal_runtime, "recover", AsyncMock(side_effect=recover)) as rec:
            outcome, drives, _ = await self.drive_once(store)
        self.assertEqual(outcome, "ran")
        self.assertEqual(len(drives), 1)
        rec.assert_awaited_once()
        # A lease that recovery leaves alone still waits.
        store = Store(goal(lease={"run_id": "live", "fence": 2, "expires_at": now + 80000}))
        with patch.object(w.goal_runtime, "recover", AsyncMock(side_effect=lambda t, s: s)):
            outcome, drives, _ = await self.drive_once(store)
        self.assertEqual((outcome, drives), ("leased", []))

    async def test_waiting_paused_and_capped_never_drive(self):
        store = Store(goal())
        w._update("TKT-0001", next_at=time.time() + 100)
        entry = w.registered()[0]
        self.assertEqual(await w.run_once(NS(), entry), "waiting")
        outcome, drives, _ = await self.drive_once(store, runs=settings.goal_unattended_max_runs)
        self.assertEqual((outcome, drives), ("run-cap", []))
        store = Store(goal(unattended=False))
        outcome, drives, _ = await self.drive_once(store)
        self.assertEqual((outcome, drives), ("paused", []))
        self.assertEqual(w.registered()[0]["ticket"], "TKT-0001")
        store = Store(goal(), status="done")
        outcome, drives, _ = await self.drive_once(store)
        self.assertEqual((outcome, drives), ("ticket-closed", []))
        self.assertEqual(w.registered(), [])


if __name__ == "__main__":
    raise SystemExit(run_unittest(Worker))
