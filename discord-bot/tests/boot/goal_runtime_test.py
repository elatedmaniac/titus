"""Execution order, evidence identity, fail-closed receipts and fresh manual admission."""

from _check import run_unittest  # noqa: E402

import copy
import json
import asyncio
from types import SimpleNamespace
import time
import tempfile
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from app import agent, evidence, goal_runtime, local_api, tools
from app.config import settings
from app.context import RequestContext, bind
from app.lookup_evidence import cve_observation


def context():
    return RequestContext(
        "owner@example.com",
        "1",
        "1",
        "1",
        False,
        False,
        AsyncMock(return_value=True),
        AsyncMock(),
        request_id="request",
        tier="operator",
    )


def state():
    return {
        "revision": 2,
        "lease": {"run_id": "run", "fence": 2, "calls_left": 3},
        "wakeups": [],
        "max_calls": 4,
        "reserved_calls": 0,
        "max_seconds": 60,
        "reserved_seconds": 0,
    }


class Goals(unittest.IsolatedAsyncioTestCase):
    async def test_unmetered_goal_ignores_exhausted_counter_but_records(self):
        self.run.state.update(budgeted=False, reserved_calls=4, reserved_seconds=60)
        self.run.state["lease"]["calls_left"] = 0
        fn = AsyncMock(return_value="actual result")
        self.assertEqual(await self.invoke(fn), "actual result")
        with bind(self.ctx):
            self.assertIsNone(goal_runtime.stop_reason())
        self.assertEqual([c["action"] for c in self.commands], ["prepare_call", "record_receipt"])

    async def test_bridge_deadline_is_the_setting_alone(self):
        # Credential expiry no longer bounds a running turn; revocation does (deauth_test).
        with patch.object(settings, "agent_api_timeout_seconds", 0):
            self.assertIsNone(local_api.deadline_seconds())
        with patch.object(settings, "agent_api_timeout_seconds", 600):
            self.assertEqual(local_api.deadline_seconds(), 600)
        with (
            patch.object(settings, "request_timeout", 0),
            patch.object(agent, "OpenAIModel") as model,
        ):
            agent._model()
            self.assertIsNone(model.call_args.kwargs["client_args"]["timeout"])
            self.assertEqual(agent._finalize_timeout(), float("inf"))

    async def test_begin_preloads_the_tickets_recorded_facts_into_the_research(self):
        from app import goal_facts
        from app.context import LoopState

        earlier = LoopState()
        earlier.facts = [
            (
                "vote",
                ("bioguide:W000832", "bill:hr1-119", "not_voting"),
                "S2 congress_votes(bill=hr1)",
            )
        ]
        earlier.observed = {"S2 congress_votes(bill=hr1)": "2026-10-31T03:00:00Z"}
        goal_facts.remember("TKT-0001", "c83b9bae66964ef2", earlier)
        self.ctx.loop.goal_run = None
        with (
            bind(self.ctx),
            patch.object(settings, "goals_enabled", True),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(
                goal_runtime.ticket_client,
                "find_for_thread",
                AsyncMock(
                    return_value=httpx.Response(
                        200,
                        json=[{"id": "TKT-0001"}],
                        request=httpx.Request("GET", "http://fixture"),
                    )
                ),
            ),
            patch.object(goal_runtime.ticket_client, "request", side_effect=self.request),
        ):
            await goal_runtime.begin()
        self.assertEqual(
            self.ctx.loop.facts,
            [
                (
                    "vote",
                    ("bioguide:W000832", "bill:hr1-119", "not_voting"),
                    "c83b9bae/S2 congress_votes(bill=hr1)",
                )
            ],
        )
        self.assertEqual(
            self.ctx.loop.observed["c83b9bae/S2 congress_votes(bill=hr1)"], "2026-10-31T03:00:00Z"
        )

    async def test_end_remembers_the_runs_facts_for_the_tickets_later_runs(self):
        from app import goal_facts

        self.ctx.loop.goal_run = None
        with (
            bind(self.ctx),
            patch.object(settings, "goals_enabled", True),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(
                goal_runtime.ticket_client,
                "find_for_thread",
                AsyncMock(
                    return_value=httpx.Response(
                        200,
                        json=[{"id": "TKT-0001"}],
                        request=httpx.Request("GET", "http://fixture"),
                    )
                ),
            ),
            patch.object(goal_runtime.ticket_client, "request", side_effect=self.request),
        ):
            await goal_runtime.begin()
            self.ctx.loop.facts.append(
                (
                    "lobbied_on",
                    ("KALSHI, INC", "bill:hr1-119"),
                    "S1 lobbying_filings(client=Kalshi)",
                )
            )
            self.ctx.loop.ledger.append(("lobbying_filings", "client=Kalshi", "ok"))
            await goal_runtime.end()
        got = goal_facts.recall("TKT-0001")
        self.assertEqual(
            [f[:2] for f in got.facts], [("lobbied_on", ("KALSHI, INC", "bill:hr1-119"))]
        )
        self.assertEqual(got.lookups, [("lobbying_filings", "client=Kalshi", "ok", 1)])

    async def test_begin_uses_explicit_remaining_budget_without_fixed_slice(self):
        for cap, expected in [(0, 900), (450, 450)]:
            self.run.state.update(max_seconds=1200, reserved_seconds=300)
            self.ctx.loop.goal_run = None
            self.commands.clear()
            with (
                bind(self.ctx),
                patch.object(settings, "goals_enabled", True),
                patch.object(settings, "ticket_backend", "control-plane"),
                patch.object(settings, "goal_run_seconds", cap),
                patch.object(
                    goal_runtime.ticket_client,
                    "find_for_thread",
                    AsyncMock(
                        return_value=httpx.Response(
                            200,
                            json=[{"id": "TKT-0001"}],
                            request=httpx.Request("GET", "http://fixture"),
                        )
                    ),
                ),
                patch.object(goal_runtime.ticket_client, "request", side_effect=self.request),
            ):
                await goal_runtime.begin()
            self.assertEqual(self.commands[0]["seconds"], expected)
            self.assertEqual(self.commands[0]["calls"], 4)

    async def test_begin_unmetered_with_exhausted_historical_budget(self):
        self.run.state.update(budgeted=False, reserved_calls=4, reserved_seconds=60)
        self.ctx.loop.goal_run = None
        with (
            bind(self.ctx),
            patch.object(settings, "goals_enabled", True),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(settings, "goal_run_seconds", 10),
            patch.object(
                goal_runtime.ticket_client,
                "find_for_thread",
                AsyncMock(
                    return_value=httpx.Response(
                        200,
                        json=[{"id": "TKT-0001"}],
                        request=httpx.Request("GET", "http://fixture"),
                    )
                ),
            ),
            patch.object(goal_runtime.ticket_client, "request", side_effect=self.request),
        ):
            await goal_runtime.begin()
        self.assertEqual(self.commands[0]["seconds"], 86400)
        self.assertEqual(self.commands[0]["calls"], 0)
        self.assertIsNotNone(self.ctx.loop.goal_run)
        admission = self.ctx.loop.admission
        self.assertEqual(admission.ticket, "TKT-0001")
        self.assertEqual(admission.request, self.ctx.request_id)
        self.assertEqual(admission.run, self.ctx.loop.goal_run.state["lease"]["run_id"])
        self.assertEqual(admission.revision, self.ctx.loop.goal_run.state["revision"])
        self.assertEqual(admission.decision, "granted")

    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        setting = patch.object(
            settings, "feed_db_path", str(Path(self.directory.name) / "feeds.db")
        )
        setting.start()
        self.addCleanup(setting.stop)
        self.ctx = context()
        self.run = goal_runtime.Run("TKT-0001", state(), time.monotonic() + 30)
        self.ctx.loop.goal_run = self.run
        self.commands = []

    async def request(self, method, path, **kwargs):
        body = kwargs.get("json")
        if body:
            self.commands.append(body)
            value = copy.deepcopy(self.run.state)
            value["revision"] += 1
            if body["action"] == "prepare_call":
                value["lease"]["calls_left"] -= 1
        else:
            value = {"goal": self.run.state, "ticket_status": "open"}
        return httpx.Response(
            200, json=value, request=httpx.Request(method, "http://fixture" + path)
        )

    async def invoke(self, fn, authorize=None):
        with (
            bind(self.ctx),
            patch.dict(agent.DISPATCH, {"fixture": fn}),
            patch.object(tools, "authorize", authorize or AsyncMock(return_value=None)),
            patch.object(tools, "access_denial", return_value=None),
            patch.object(agent, "record_first", return_value=None),
            patch.object(goal_runtime.ticket_client, "request", side_effect=self.request),
        ):
            return await agent._run_tool("fixture", {}, "call-a")

    async def test_charge_before_execution_receipt_before_result(self):
        async def fn():
            self.assertEqual(self.commands[-1]["action"], "prepare_call")
            cve_observation(
                {
                    "subject": "CVE-2024-1234",
                    "payload": {
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2024-1234",
                                    "published": "2024-01-02T00:00:00.000",
                                    "metrics": {},
                                }
                            }
                        ],
                        "totalResults": 1,
                    },
                }
            )
            return "observed"

        self.assertEqual(await self.invoke(fn), "observed")
        self.assertEqual([c["action"] for c in self.commands], ["prepare_call", "record_receipt"])
        receipt = self.commands[-1]["receipt"]
        self.assertEqual(receipt["call_id"], evidence.digest(["run", "call-a"]))
        self.assertEqual(receipt["evidence"][0]["arguments"], ["CVE-2024-1234", "2024-01-02"])
        self.assertTrue(receipt["evidence"][0]["observation_id"].endswith(":published"))

    async def test_refused_approval_never_charges_or_executes(self):
        fn = AsyncMock()
        await self.invoke(fn, AsyncMock(return_value=tools.Failure("declined", "declined")))
        fn.assert_not_awaited()
        self.assertEqual(self.commands, [])

    async def test_end_closes_the_ticket_a_run_asked_to_close_after_its_receipts(self):
        """ticket_close inside a run only asks; end() releases the lease, then closes."""
        closes = []

        async def close(ref, commits=None, reason=""):
            closes.append((ref, commits, reason))
            return SimpleNamespace(status_code=200)

        self.run.close_after = {"commits": ["abc1234"], "reason": "done when sourced"}
        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=self.request),
            patch.object(goal_runtime.ticket_client, "close", side_effect=close),
        ):
            await goal_runtime.end()
        self.assertEqual([c["action"] for c in self.commands], ["release"])
        self.assertEqual(closes, [("TKT-0001", ["abc1234"], "done when sourced")])

    async def test_concurrent_last_call_stops_without_halt_and_releases(self):
        self.run.state["lease"]["calls_left"] = 1
        fn = AsyncMock(return_value="result")
        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=self.request),
        ):
            results = await asyncio.gather(
                goal_runtime.execute("fixture", {}, "a", fn, []),
                goal_runtime.execute("fixture", {}, "b", fn, []),
                return_exceptions=True,
            )
            self.assertEqual(fn.await_count, 1)
            self.assertEqual(
                sum(isinstance(r, goal_runtime.GoalBudgetExhausted) for r in results), 1
            )
            self.assertFalse(self.run.halted)
            self.assertEqual(goal_runtime.stop_reason(), "goal_calls")
            guard = agent._LoopGuard()
            event = SimpleNamespace(cancel=None)
            guard._before_model(event)
            self.assertEqual(guard.stopped, "goal_calls")
            self.assertIsNotNone(event.cancel)
            await goal_runtime.end()
        self.assertEqual(
            [c["action"] for c in self.commands], ["prepare_call", "record_receipt", "release"]
        )

    async def test_reconciliation_is_not_reported_as_time_exhaustion(self):
        self.run.halted = True
        with bind(self.ctx):
            result = await agent._finalize(None, 1, "budget")
        self.assertIn("reconciliation", result.text)
        self.assertNotIn("time budget exhausted", result.text)

    async def test_explicit_reconciliation_posts_only_receipt_and_is_restart_safe(self):
        receipt = {
            "call_id": "a",
            "run_id": "run",
            "fence": 2,
            "tool": "fixture",
            "input_sha256": "a" * 64,
            "output_sha256": "b" * 64,
            "outcome": "ok",
            "observation_count": 0,
            "evidence": [],
        }
        goal_runtime.journal("TKT-0001", receipt)
        server = {**receipt, "output_sha256": None, "outcome": "pending"}
        posts = []

        async def request(method, path, **kwargs):
            nonlocal server
            if method == "POST":
                posts.append(kwargs["json"])
                server = kwargs["json"]["receipt"]
            return httpx.Response(
                200,
                json={"goal": {"revision": 3, "receipts": [server]}},
                request=httpx.Request(method, "http://fixture" + path),
            )

        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=request),
        ):
            for _ in range(2):
                self.assertEqual(await goal_runtime.reconcile_receipts("TKT-0001", ["a"]), ["a"])
            server = {**server, "input_sha256": "c" * 64}
            with self.assertRaises(goal_runtime.GoalError):
                await goal_runtime.reconcile_receipts("TKT-0001", ["a"])
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0]["action"], "record_receipt")
        with sqlite3.connect(Path(self.directory.name) / "goal-receipts.sqlite") as conn:
            self.assertEqual(conn.execute("SELECT committed FROM receipts").fetchone()[0], 1)

    async def test_receipt_reports_at_most_the_servers_observation_cap(self):
        # One quiver_data page recorded 400 observations on 2026-10-29; the control plane
        # refused the receipt (> 128), the run halted, and the journaled receipt could never
        # be replayed. The count is capped on the way out and on replay.
        fn = AsyncMock(return_value="actual result")
        observations = [SimpleNamespace(status="invalid", complete=False)] * 400
        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=self.request),
        ):
            await goal_runtime.execute("fixture", {}, "cap", fn, observations)
        receipt = self.commands[-1]["receipt"]
        self.assertEqual(receipt["observation_count"], goal_runtime.RECEIPT_OBSERVATIONS_CAP)
        self.assertEqual(receipt["evidence"], [])
        with sqlite3.connect(Path(self.directory.name) / "goal-receipts.sqlite") as conn:
            body = json.loads(conn.execute("SELECT body FROM receipts").fetchone()[0])
        self.assertEqual(body["observation_count"], 128)

    async def test_reconcile_replays_a_pre_cap_journal_with_the_capped_count(self):
        receipt = {
            "call_id": "raw",
            "run_id": "run",
            "fence": 2,
            "tool": "fixture",
            "input_sha256": "a" * 64,
            "output_sha256": "b" * 64,
            "outcome": "ok",
            "observation_count": 400,
            "evidence": [],
        }
        goal_runtime.journal("TKT-0001", receipt)  # as an older bot journaled it
        server = {**receipt, "output_sha256": None, "outcome": "pending"}
        posts = []

        async def request(method, path, **kwargs):
            nonlocal server
            if method == "POST":
                posts.append(kwargs["json"])
                server = kwargs["json"]["receipt"]
            return httpx.Response(
                200,
                json={"goal": {"revision": 3, "receipts": [server]}},
                request=httpx.Request(method, "http://fixture" + path),
            )

        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=request),
        ):
            self.assertEqual(await goal_runtime.reconcile_receipts("TKT-0001", ["raw"]), ["raw"])
            self.assertEqual(await goal_runtime.reconcile_receipts("TKT-0001", ["raw"]), ["raw"])
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0]["receipt"]["observation_count"], 128)

    async def test_execution_exception_records_unknown_without_facts(self):
        fn = AsyncMock(side_effect=RuntimeError("ambiguous"))
        await self.invoke(fn)
        self.assertEqual(self.commands[-1]["receipt"]["outcome"], "unknown")
        self.assertEqual(self.commands[-1]["receipt"]["evidence"], [])

    async def test_receipt_failure_halts_next_call(self):
        async def request(method, path, **kwargs):
            if kwargs["json"]["action"] == "record_receipt":
                raise httpx.ConnectError("lost receipt acknowledgement")
            return await self.request(method, path, **kwargs)

        fn = AsyncMock(return_value="actual result")
        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=request),
        ):
            with self.assertRaises(goal_runtime.GoalError):
                await goal_runtime.execute("fixture", {}, "a", fn, [])
            with self.assertRaises(goal_runtime.GoalError):
                await goal_runtime.execute("fixture", {}, "b", fn, [])
        self.assertEqual(fn.await_count, 1)
        with sqlite3.connect(Path(self.directory.name) / "goal-receipts.sqlite") as conn:
            self.assertEqual(conn.execute("SELECT committed FROM receipts").fetchone()[0], 0)

    async def test_halted_run_settles_its_receipt_and_releases_at_end(self):
        """The TKT-0017 wedge: a receipt commit refused (stale revision) halts the run; end()
        must commit the journaled receipt with the current revision and release the lease,
        never re-running the tool."""
        server = {
            **state(),
            "state": "running",
            "receipts": [],
            "lease": {**state()["lease"], "expires_at": time.time() + 3600},
        }
        posts = []

        async def request(method, path, **kwargs):
            nonlocal server
            body = kwargs.get("json")
            if not body:
                return httpx.Response(
                    200,
                    json={"goal": server, "ticket_status": "open"},
                    request=httpx.Request(method, "http://fixture"),
                )
            posts.append(body)
            if body["action"] == "prepare_call":
                server = {
                    **server,
                    "revision": server["revision"] + 1,
                    "receipts": [{**body, "outcome": "pending"}],
                }
                server["receipts"][0].pop("action")
                server["receipts"][0].pop("revision")
            elif body["action"] == "record_receipt":
                if (
                    posts.count(body) == 1
                    and len([p for p in posts if p["action"] == "record_receipt"]) == 1
                ):
                    return httpx.Response(
                        409,
                        json={"detail": "stale goal revision"},
                        request=httpx.Request(method, "http://fixture"),
                    )
                self.assertEqual(body["revision"], server["revision"])
                server = {
                    **server,
                    "revision": server["revision"] + 1,
                    "receipts": [body["receipt"]],
                }
            elif body["action"] == "release":
                self.assertEqual((body["run_id"], body["fence"]), ("run", 2))
                server = {
                    **server,
                    "revision": server["revision"] + 1,
                    "lease": None,
                    "state": "ready",
                }
            return httpx.Response(200, json=server, request=httpx.Request(method, "http://fixture"))

        fn = AsyncMock(return_value="actual result")
        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=request),
        ):
            with self.assertRaises(goal_runtime.GoalError):
                await goal_runtime.execute("fixture", {}, "a", fn, [])
            self.assertTrue(self.run.halted)
            await goal_runtime.end()
        self.assertEqual(
            [p["action"] for p in posts],
            ["prepare_call", "record_receipt", "record_receipt", "release"],
        )
        self.assertEqual(fn.await_count, 1)
        self.assertEqual(server["state"], "ready")
        self.assertIsNone(server["lease"])
        with sqlite3.connect(Path(self.directory.name) / "goal-receipts.sqlite") as conn:
            self.assertEqual(conn.execute("SELECT committed FROM receipts").fetchone()[0], 1)

    async def test_begin_recovers_a_wedged_goal_from_the_journal_then_acquires(self):
        receipt = {
            "call_id": "a",
            "run_id": "dead",
            "fence": 2,
            "tool": "fixture",
            "input_sha256": "a" * 64,
            "output_sha256": "b" * 64,
            "outcome": "ok",
            "observation_count": 0,
            "evidence": [],
        }
        goal_runtime.journal("TKT-0001", receipt)
        server = {
            **state(),
            "state": "running",
            "budgeted": False,
            "lease": {
                "run_id": "dead",
                "fence": 2,
                "calls_left": 0,
                "expires_at": time.time() + 80000,
            },
            "receipts": [{**receipt, "output_sha256": None, "outcome": "pending"}],
        }
        posts = []

        async def request(method, path, **kwargs):
            nonlocal server
            body = kwargs.get("json")
            if not body:
                return httpx.Response(
                    200,
                    json={"goal": server, "ticket_status": "open"},
                    request=httpx.Request(method, "http://fixture"),
                )
            posts.append(body)
            self.assertEqual(body["revision"], server["revision"])
            if body["action"] == "record_receipt":
                server = {
                    **server,
                    "revision": server["revision"] + 1,
                    "receipts": [body["receipt"]],
                }
            elif body["action"] == "release":
                server = {
                    **server,
                    "revision": server["revision"] + 1,
                    "lease": None,
                    "state": "ready",
                }
            elif body["action"] == "acquire":
                self.assertIsNone(server["lease"])
                server = {
                    **server,
                    "revision": server["revision"] + 1,
                    "state": "running",
                    "receipts": [],
                    "lease": {
                        "run_id": body["run_id"],
                        "fence": server["revision"] + 1,
                        "calls_left": 0,
                    },
                }
            return httpx.Response(200, json=server, request=httpx.Request(method, "http://fixture"))

        self.ctx.loop.goal_run = None
        with (
            bind(self.ctx),
            patch.object(settings, "goals_enabled", True),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(
                goal_runtime.ticket_client,
                "find_for_thread",
                AsyncMock(
                    return_value=httpx.Response(
                        200,
                        json=[{"id": "TKT-0001"}],
                        request=httpx.Request("GET", "http://fixture"),
                    )
                ),
            ),
            patch.object(goal_runtime.ticket_client, "request", side_effect=request),
        ):
            await goal_runtime.begin()
        self.assertEqual([p["action"] for p in posts], ["record_receipt", "release", "acquire"])
        self.assertIsNotNone(self.ctx.loop.goal_run)
        live = self.ctx.loop.goal_run.state["lease"]["run_id"]
        self.assertIn(live, goal_runtime.LIVE, "the acquired run is known to be live")
        goal_runtime.journal("TKT-0001", {**receipt, "call_id": "z", "run_id": live})
        posts.clear()
        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=request),
        ):
            await goal_runtime.recover("TKT-0001")
        self.assertEqual(posts, [], "a lease owned by a live turn is never released")
        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=request),
        ):
            await goal_runtime.end()
        self.assertNotIn(live, goal_runtime.LIVE)
        # A lease this bot does not know is not ours to release: begin fails closed.
        server = {
            **server,
            "lease": {
                "run_id": "theirs",
                "fence": 9,
                "calls_left": 0,
                "expires_at": time.time() + 80000,
            },
        }
        posts.clear()
        self.ctx.loop.goal_run = None

        async def refuse(method, path, **kwargs):
            if kwargs.get("json"):
                return httpx.Response(
                    409,
                    json={"detail": "run already leased"},
                    request=httpx.Request(method, "http://fixture"),
                )
            return await request(method, path, **kwargs)

        with (
            bind(self.ctx),
            patch.object(settings, "goals_enabled", True),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(
                goal_runtime.ticket_client,
                "find_for_thread",
                AsyncMock(
                    return_value=httpx.Response(
                        200,
                        json=[{"id": "TKT-0001"}],
                        request=httpx.Request("GET", "http://fixture"),
                    )
                ),
            ),
            patch.object(goal_runtime.ticket_client, "request", side_effect=refuse),
            self.assertRaises(goal_runtime.GoalError),
        ):
            await goal_runtime.begin()

    async def test_expired_lease_never_executes(self):
        self.run.deadline = time.monotonic() - 1
        fn = AsyncMock()
        with bind(self.ctx), self.assertRaises(goal_runtime.GoalError):
            await goal_runtime.execute("fixture", {}, "a", fn, [])
        fn.assert_not_awaited()

    async def test_resume_clears_cached_grants_and_rechecks_remote(self):
        self.ctx.task_grants["old"] = "old-grant"
        with (
            bind(self.ctx),
            patch.object(goal_runtime.ticket_client, "request", side_effect=self.request),
        ):
            await goal_runtime.resume()
        self.assertEqual(self.ctx.task_grants, {})

    async def test_admission_failure_does_not_fall_back_to_unbudgeted_execution(self):
        self.ctx.loop.goal_run = None
        with (
            bind(self.ctx),
            patch.object(settings, "goals_enabled", True),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(
                goal_runtime.ticket_client,
                "find_for_thread",
                side_effect=httpx.ConnectError("offline"),
            ),
            patch.object(agent, "_run", AsyncMock()) as run,
        ):
            result = await agent.run([], "resume")
        self.assertEqual(result.stop_reason, "error")
        run.assert_not_awaited()


if __name__ == "__main__":
    raise SystemExit(run_unittest(Goals))
