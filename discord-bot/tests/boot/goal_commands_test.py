"""Goal setup confirms consent, preserves revisions, and reports partial setup."""

from _check import run_unittest  # noqa: E402

import asyncio
from contextlib import ExitStack
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

from app import ticket_commands as c
from app.config import settings


class Goals(unittest.IsolatedAsyncioTestCase):
    async def invoke(
        self,
        *,
        confirmed=True,
        unmetered=True,
        existing=None,
        status="open",
        fail=False,
        criterion="",
    ):
        ctx = NS(thread_id="thread-1", google_email="owner@example.com", private_research=False)
        calls = []
        goal = existing

        async def vault(_ctx, method, path, **kwargs):
            nonlocal goal
            calls.append((method, path, kwargs.get("json")))
            if path.endswith("/goal"):
                if method == "POST":
                    body = kwargs["json"]
                    if body["action"] == "create":
                        self.assertEqual(body["ticket_revision"], 9)
                        goal = {
                            "revision": 1,
                            "state": "ready",
                            "budgeted": True,
                            "criteria": body["criteria"],
                            "reserved_calls": 0,
                            "reserved_seconds": 0,
                            "max_calls": 128,
                            "max_seconds": 2400,
                        }
                    else:
                        self.assertEqual(body["revision"], goal["revision"])
                        if fail:
                            raise ValueError("fixture refusal")
                        goal["budgeted"] = False
                    return NS(json=lambda: goal)
                return NS(json=lambda: {"goal": goal, "ticket_status": status})
            return NS(
                json=lambda: {
                    "id": "TKT-0001",
                    "status": status,
                    "revision": 9,
                    "summary": "Research",
                    "exit_criteria": "Review the sourced report",
                    "threads": ["thread-1"],
                }
            )

        with (
            patch.object(c, "identity", AsyncMock(return_value=ctx)),
            patch.object(c, "confirm", AsyncMock(return_value=ctx if confirmed else None)),
            patch.object(c, "vault", side_effect=vault),
            patch.object(c, "reply", AsyncMock()) as reply,
            patch.object(c.goal_worker, "register") as register,
            patch.object(c.goal_worker, "forget"),
            patch.object(settings, "goals_enabled", True),
            patch.object(c.ticket_client, "backend", return_value="control-plane"),
        ):
            self.register = register
            try:
                await c.goal_start_cmd.callback(
                    NS(user=NS(id=7), channel_id=11), "TKT-0001", criterion, unmetered
                )
                error = None
            except ValueError as exc:
                error = str(exc)
        return calls, reply, error

    async def test_new_unmetered_and_budgeted_goals(self):
        for unmetered in (True, False):
            calls, reply, error = await self.invoke(unmetered=unmetered)
            self.assertIsNone(error)
            self.assertEqual(
                [body["action"] for method, _, body in calls if method == "POST"],
                ["create", "remove_budget"] if unmetered else ["create"],
            )
            self.assertIn("completion is a human decision", reply.call_args.args[1])

    async def test_declined_or_closed_never_write(self):
        for changes in (
            {"confirmed": False},
            {"status": "done"},
            {"status": "blocked"},
            {"criterion": "x" * 501},
        ):
            calls, _, _ = await self.invoke(**changes)
            self.assertFalse(any(method == "POST" for method, _, _ in calls))

    async def test_partial_setup_is_explicit(self):
        _, _, error = await self.invoke(fail=True)
        self.assertIn("Goal created", error)
        self.assertIn("/goal status", error)

    async def test_existing_unmetered_never_resets(self):
        calls, _, error = await self.invoke(existing={"budgeted": False})
        self.assertIn("already has a goal", error)
        self.assertFalse(any(method == "POST" for method, _, _ in calls))

    async def test_status_without_goal(self):
        self.assertIn("/goal plan", c.goal_status("TKT-0001", {"goal": None}))

    async def test_start_never_adopts_a_drafted_plan(self):
        """Adoption is the Approve button under the plan, not a command."""
        planning = {
            "revision": 3,
            "state": "planning",
            "budgeted": False,
            "criteria": [{"kind": "human", "description": "Source data", "status": "pending"}],
            "questions": ["Which years?"],
        }
        calls, _, error = await self.invoke(existing=dict(planning))
        self.assertIn("buttons under the plan", error)
        self.assertFalse(any(method == "POST" for method, _, _ in calls))
        self.register.assert_not_called()

    async def plan_fixture(self):
        """A planning goal behind `vault`, with the posted-plan channel and a recorder."""
        ctx = NS(thread_id="thread-1", google_email="owner@example.com", private_research=False)
        calls = []
        goal = {
            "revision": 3,
            "state": "planning",
            "criteria": [
                {"kind": "human", "description": "Source data", "status": "pending"},
                {"kind": "human", "description": "Build graph", "status": "pending"},
            ],
            "questions": ["Which years?"],
        }
        found = {"id": "TKT-0001", "status": "open", "revision": 9, "threads": ["thread-1"]}

        async def vault(_ctx, method, path, **kwargs):
            nonlocal goal
            calls.append((method, path, kwargs.get("json")))
            if path.endswith("/goal"):
                if method == "POST":
                    body = kwargs["json"]
                    self.assertEqual(body["revision"], goal["revision"])
                    if body["action"] == "adopt":
                        goal = {**goal, "revision": 4, "state": "ready", "unattended": True}
                    else:
                        self.assertEqual(body["action"], "replan")
                        goal = {**goal, "revision": 4, "criteria": body["criteria"]}
                    return NS(json=lambda: goal)
                return NS(json=lambda: {"goal": goal, "ticket_status": "open"})
            return NS(json=lambda: found)

        channel = NS(send=AsyncMock(return_value=NS(edit=AsyncMock())))
        return ctx, calls, vault, channel

    def patches(self, ctx, vault):
        stack = ExitStack()
        for p in (
            patch.object(c, "identity", AsyncMock(return_value=ctx)),
            patch.object(c, "vault", side_effect=vault),
            patch.object(c, "reply", AsyncMock()),
            patch.object(c.goal_worker, "register"),
            patch("app.agent._model", return_value=object()),
            patch.object(settings, "goals_enabled", True),
            patch.object(c.ticket_client, "backend", return_value="control-plane"),
        ):
            stack.enter_context(p)
        return stack

    async def test_approve_button_adopts_only_for_the_asker(self):
        ctx, calls, vault, channel = await self.plan_fixture()
        view = c.PlanView(7, "TKT-0001", home="thread-1")
        view.message = NS(edit=AsyncMock())
        self.assertEqual([b.label for b in view.children], ["Approve plan", "Revise plan"])
        stranger = NS(user=NS(id=8), response=NS(send_message=AsyncMock()))
        self.assertFalse(await view.interaction_check(stranger))
        stranger.response.send_message.assert_awaited_once()
        interaction = NS(user=NS(id=7), channel_id=11, channel=channel)
        with (
            patch.object(c, "identity", AsyncMock(return_value=ctx)),
            patch.object(c, "vault", side_effect=vault),
            patch.object(c, "reply", AsyncMock()) as reply,
            patch.object(c.goal_worker, "register") as register,
            patch.object(settings, "goals_enabled", True),
        ):
            await view.approve.callback(interaction)
        self.assertEqual(
            [b for m, _, b in calls if m == "POST"],
            [{"action": "adopt", "revision": 3, "unattended": True}],
        )
        register.assert_called_once_with("TKT-0001", "7", "thread-1", "")
        self.assertIn("Approved", reply.call_args.args[1])
        self.assertIn("on its own", channel.send.call_args.args[0])
        self.assertTrue(view.is_finished())
        view.message.edit.assert_awaited_once_with(view=None)

    async def test_revise_button_takes_feedback_and_reposts_with_buttons(self):
        ctx, calls, vault, channel = await self.plan_fixture()
        view = c.PlanView(7, "TKT-0001", home="thread-1")
        view.message = NS(edit=AsyncMock())
        modal = c.ReviseModal(view)
        self.assertEqual(modal.title, "Revise the plan")
        revised = c.goal_planning.Plan(
            milestones=["Source data", "Map plants by state"], questions=[], assumptions=["2019+"]
        )
        interaction = NS(user=NS(id=7), channel_id=11, channel=channel)
        draft = AsyncMock(return_value=revised)
        with (
            self.patches(ctx, vault),
            patch.object(c.goal_planning, "draft", draft),
            patch.object(type(modal.feedback), "value", "drop the graph, map plants by state"),
        ):
            await modal.on_submit(interaction)
        self.assertEqual(draft.call_args.args[1], "drop the graph, map plants by state")
        self.assertEqual(draft.call_args.kwargs["current"]["revision"], 3)
        self.assertEqual([b["action"] for m, _, b in calls if m == "POST"], ["replan"])
        posted = channel.send.call_args
        self.assertIn("2. ▫️ Map plants by state", posted.args[0])
        self.assertIn("- 2019+", posted.args[0])
        self.assertIsInstance(posted.kwargs["view"], c.PlanView)
        self.assertTrue(view.is_finished(), "the old pair is retired")
        # The modal's own errors use the group handler (a refusal reads as a message).
        reported = AsyncMock()
        with patch.object(c, "on_error", reported):
            await modal.on_error(interaction, ValueError("no"))
        reported.assert_awaited_once()

    async def plan_cmd(self, item, brief, *, has_ticket, channel_name="lmt pac donors"):
        """`/goal plan` in a thread that has (or lacks) a ticket; the store calls and the reply."""
        ctx = NS(thread_id="thread-1", google_email="owner@example.com", private_research=False)
        calls = []
        existing = {"id": "TKT-0001", "status": "open", "revision": 9, "threads": ["thread-1"]}

        async def vault(_ctx, method, path, **kwargs):
            calls.append((method, path, kwargs.get("json"), kwargs.get("params")))
            if path == "/work" and method == "GET":
                return NS(json=lambda: [existing] if has_ticket else [])
            if path == "/work" and method == "POST":
                body = kwargs["json"]
                return NS(
                    json=lambda: {
                        **body,
                        "id": "TKT-0042",
                        "status": "open",
                        "revision": 1,
                        "threads": [body["thread"]],
                    }
                )
            if path.endswith("/goal"):
                if method == "POST":
                    return NS(
                        json=lambda: {
                            "revision": 1,
                            "state": "planning",
                            "criteria": [],
                            "questions": [],
                        }
                    )
                return NS(json=lambda: {"goal": None})
            return NS(json=lambda: existing)

        channel = NS(id=11, name=channel_name, send=AsyncMock(return_value=NS(edit=AsyncMock())))
        interaction = NS(user=NS(id=7), channel_id=11, channel=channel)
        plan = c.goal_planning.Plan(milestones=["Source data"], questions=[], assumptions=[])
        with (
            self.patches(ctx, vault),
            patch.object(c.goal_planning, "draft", AsyncMock(return_value=plan)),
        ):
            await c.goal_plan_cmd.callback(interaction, item, brief)
            reply = c.reply.call_args.args[1]
        return calls, reply

    async def test_plan_drafts_under_the_callers_context(self):
        """The inference credential reads the bound request context (inference_auth), so the
        draft must run inside bind(ctx); outside it, every plan fails with RuntimeError."""
        from app.context import current

        seen = []

        async def draft(*_a, **_k):
            seen.append(current().google_email)
            return c.goal_planning.Plan(milestones=["Source data"], questions=[], assumptions=[])

        ctx = NS(thread_id="thread-1", google_email="owner@example.com", private_research=False)
        found = {"id": "TKT-0001", "status": "open", "revision": 9, "threads": ["thread-1"]}

        async def vault(_ctx, method, path, **kwargs):
            if path.endswith("/goal"):
                return NS(json=lambda: {"revision": 1, "state": "planning", "criteria": []})
            return NS(json=lambda: [found] if method == "GET" and path == "/work" else found)

        channel = NS(id=11, name="t", send=AsyncMock(return_value=NS(edit=AsyncMock())))
        with self.patches(ctx, vault), patch.object(c.goal_planning, "draft", draft):
            await c.goal_plan_cmd.callback(
                NS(user=NS(id=7), channel_id=11, channel=channel), "", ""
            )
        self.assertEqual(seen, ["owner@example.com"])

    async def test_a_runaway_draft_is_capped_and_named(self):
        """The planner gets its own small output budget, and a draft that hits it says so
        instead of the generic failure (TKT-0021: 16,384 tokens, seven minutes)."""

        class LengthFinishReasonError(Exception):
            pass

        ctx = NS(thread_id="thread-1", google_email="owner@example.com", private_research=False)
        found = {"id": "TKT-0001", "status": "open", "revision": 9, "threads": ["thread-1"]}

        async def vault(_ctx, method, path, **kwargs):
            if path.endswith("/goal"):
                return NS(json=lambda: {"revision": 1, "state": "planning", "criteria": []})
            return NS(json=lambda: [found] if method == "GET" and path == "/work" else found)

        channel = NS(id=11, name="t", send=AsyncMock(return_value=NS(edit=AsyncMock())))
        runaway = AsyncMock(side_effect=LengthFinishReasonError("length limit"))
        with (
            self.patches(ctx, vault),
            patch("app.agent._model", return_value=object()) as model,
            patch.object(c.goal_planning, "draft", runaway),
            self.assertRaises(ValueError) as raised,
        ):
            await c.goal_plan_cmd.callback(
                NS(user=NS(id=7), channel_id=11, channel=channel), "", ""
            )
        caps = sorted(k.kwargs["max_tokens"] for k in model.call_args_list)
        self.assertEqual(
            caps, sorted([settings.goal_plan_max_tokens, settings.goal_plan_outline_max_tokens])
        )
        self.assertTrue(
            all(k.kwargs["thinking"] == settings.goal_plan_thinking for k in model.call_args_list)
        )
        self.assertIn("length limit", str(raised.exception))

    async def test_a_slow_draft_stops_at_its_budget_and_the_dm_hears(self):
        """A draft past goal_plan_timeout is stopped, and the owner's DM is told even when
        the 15-minute interaction has expired by then."""
        ctx = NS(thread_id="thread-1", google_email="owner@example.com", private_research=False)
        found = {"id": "TKT-0001", "status": "open", "revision": 9, "threads": ["thread-1"]}

        async def vault(_ctx, method, path, **kwargs):
            if path.endswith("/goal"):
                return NS(json=lambda: {"revision": 1, "state": "planning", "criteria": []})
            return NS(json=lambda: [found] if method == "GET" and path == "/work" else found)

        async def slow(*_a, **_k):
            await asyncio.sleep(5)

        dm = NS(send=AsyncMock())
        user = NS(id=7, create_dm=AsyncMock(return_value=dm))
        channel = NS(id=11, name="t", send=AsyncMock(return_value=NS(edit=AsyncMock())))
        with (
            self.patches(ctx, vault),
            patch.object(c.goal_planning, "draft", slow),
            patch.object(settings, "goal_plan_timeout", 0.05),
            self.assertRaises(ValueError) as raised,
        ):
            self.replies = []
            c.reply.side_effect = lambda _i, text, **_k: self.replies.append(text)
            await c.goal_plan_cmd.callback(NS(user=user, channel_id=11, channel=channel), "", "")
        self.assertIn("not finished within", str(raised.exception))
        self.assertIn("not finished within", dm.send.call_args.args[0])
        self.assertIn("Drafting a plan for TKT-0001", self.replies[0])

    def real_ctx(self):
        from app.context import RequestContext

        return RequestContext(
            google_email="owner@example.com",
            discord_id="7",
            channel_id="11",
            thread_id="11",
            is_admin=True,
            exec_preapproved=False,
            request_approval=AsyncMock(return_value=True),
            emit_file=AsyncMock(),
        )

    async def test_plan_in_a_channel_makes_a_thread_and_moves_the_ticket_there(self):
        """A text channel is not a place for a goal: a thread is created, the ticket attached
        to it, the plan (with its questions) posted in it, and the buttons go to the DM."""
        import discord

        calls = []
        tickets = {}

        async def vault(_ctx, method, path, **kwargs):
            calls.append((method, path, kwargs.get("json")))
            if path == "/work" and method == "GET":
                return NS(json=lambda: [])
            if path == "/work" and method == "POST":
                body = kwargs["json"]
                tickets["t"] = {
                    **body,
                    "id": "TKT-0042",
                    "status": "open",
                    "revision": 1,
                    "threads": [body["thread"]],
                }
                return NS(json=lambda: tickets["t"])
            if path.endswith("/attach"):
                tickets["t"] = {
                    **tickets["t"],
                    "thread": kwargs["json"]["thread"],
                    "threads": ["11", kwargs["json"]["thread"]],
                }
                return NS(json=lambda: tickets["t"])
            if path.endswith("/goal"):
                if method == "POST":
                    return NS(
                        json=lambda: {
                            "revision": 1,
                            "state": "planning",
                            "criteria": kwargs["json"]["criteria"],
                            "questions": kwargs["json"]["questions"],
                        }
                    )
                return NS(json=lambda: {"goal": None})
            return NS(json=lambda: tickets["t"])

        thread = NS(id=555, name="", send=AsyncMock(), edit=AsyncMock())
        channel = NS(
            id=11,
            name="research",
            type=discord.ChannelType.text,
            create_thread=AsyncMock(return_value=thread),
            send=AsyncMock(),
        )
        dm = NS(id=990, send=AsyncMock(return_value=NS(edit=AsyncMock())))
        interaction = NS(
            user=NS(id=7, create_dm=AsyncMock(return_value=dm)),
            channel_id=11,
            channel=channel,
            guild=NS(id=1),
        )
        plan = c.goal_planning.Plan(
            milestones=["Source data"], questions=["Which years?"], assumptions=[]
        )
        with (
            self.patches(self.real_ctx(), vault),
            patch.object(c.goal_planning, "draft", AsyncMock(return_value=plan)),
        ):
            await c.goal_plan_cmd.callback(interaction, "", "Who funds LMT's PAC?")
            replied_to, reply = c.reply.call_args.args
        channel.create_thread.assert_awaited_once()
        self.assertTrue(
            channel.create_thread.call_args.kwargs["name"].startswith("TKT-0042 · Who funds")
        )
        self.assertIn(("POST", "/work/TKT-0042/attach", {"thread": "555"}), calls)
        self.assertIsInstance(dm.send.call_args.kwargs["view"], c.PlanView, "buttons in the DM")
        posted = thread.send.call_args.args[0]
        self.assertIn("Which years?", posted)
        self.assertIn("**Answer questions** button", posted)
        channel.send.assert_not_called()
        self.assertIn("<#555>", reply)
        self.assertIs(replied_to, interaction, "the reply edits the real response")

    async def test_plan_in_a_dm_is_refused_before_anything_is_opened(self):
        import discord

        calls = []

        async def vault(_ctx, method, path, **kwargs):
            calls.append((method, path))
            return NS(json=lambda: [])

        channel = NS(id=990, type=discord.ChannelType.private)
        interaction = NS(user=NS(id=7), channel_id=990, channel=channel)
        with self.patches(self.real_ctx(), vault), self.assertRaises(ValueError) as caught:
            await c.goal_plan_cmd.callback(interaction, "", "anything")
        self.assertIn("server channel or thread", str(caught.exception))
        self.assertEqual(calls, [])

    async def test_plan_opens_a_ticket_for_a_thread_without_one(self):
        calls, reply = await self.plan_cmd("", "Who funds LMT's PAC?", has_ticket=False)
        opened = [b for m, p, b, _ in calls if (m, p) == ("POST", "/work")]
        self.assertEqual(len(opened), 1)
        self.assertEqual(opened[0]["summary"], "Who funds LMT's PAC?")
        self.assertEqual(opened[0]["thread"], "thread-1")
        self.assertEqual(opened[0]["exit_criteria"], c.PLAN_EXIT_CRITERIA)
        planned = [b for m, p, b, _ in calls if m == "POST" and p.endswith("/goal")]
        self.assertEqual(planned[0]["action"], "plan")
        self.assertEqual(planned[0]["ticket_revision"], 1)
        self.assertIn("Opened TKT-0042 and posted", reply)

    async def test_plan_without_a_brief_names_the_ticket_after_the_thread(self):
        calls, reply = await self.plan_cmd("", "", has_ticket=False)
        opened = [b for m, p, b, _ in calls if (m, p) == ("POST", "/work")]
        self.assertEqual(opened[0]["summary"], "lmt pac donors")

    async def test_plan_on_a_ticketed_thread_opens_nothing(self):
        calls, reply = await self.plan_cmd("", "more scope", has_ticket=True)
        self.assertFalse(any((m, p) == ("POST", "/work") for m, p, _, _ in calls))
        self.assertIn("Posted a proposed plan for TKT-0001", reply)
        self.assertNotIn("Opened", reply)

    async def test_adoption_refuses_a_thread_no_longer_attached(self):
        """The plan's thread is checked against the store at adoption: a detached thread, or a
        button with no thread, refuses rather than registering the button's own channel."""
        ctx, calls, vault, channel = await self.plan_fixture()
        interaction = NS(user=NS(id=7), channel_id=990, channel=channel)
        with (
            patch.object(c, "identity", AsyncMock(return_value=ctx)),
            patch.object(c, "vault", side_effect=vault),
            patch.object(c.goal_worker, "register") as register,
        ):
            with self.assertRaises(ValueError):
                await c.adopt_plan(ctx, "TKT-0001", interaction, home="thread-9")
            ctx.thread_id = "elsewhere"
            with self.assertRaises(ValueError):
                await c.adopt_plan(ctx, "TKT-0001", interaction)
        register.assert_not_called()
        self.assertFalse(any(m == "POST" for m, _, _ in calls), "nothing adopted")

    def test_plan_view_buttons_follow_the_state(self):
        draft = c.PlanView(7, "TKT-0001", home="t", questions=["Which years?"])
        self.assertEqual(
            [b.label for b in draft.children], ["Approve plan", "Revise plan", "Answer questions"]
        )
        quiet = c.PlanView(7, "TKT-0001", home="t")
        self.assertEqual([b.label for b in quiet.children], ["Approve plan", "Revise plan"])
        adopted = c.PlanView(7, "TKT-0001", home="t", questions=["Which years?"], planning=False)
        self.assertEqual([b.label for b in adopted.children], ["Answer questions"])

    async def test_answer_modal_prefills_recommendations_and_revises_a_draft(self):
        ctx, calls, vault, channel = await self.plan_fixture()
        view = c.PlanView(
            7,
            "TKT-0001",
            home="thread-1",
            questions=["Which years? — recommended: 2019-2024", "Which chambers?"],
        )
        view.message = NS(edit=AsyncMock())
        modal = c.AnswerModal(view)
        self.assertEqual([f.label for _, f in modal.fields], ["Which years?", "Which chambers?"])
        self.assertEqual(modal.fields[0][1].default, "2019-2024")
        self.assertIsNone(modal.fields[1][1].default)
        revised = c.goal_planning.Plan(milestones=["Source data"], questions=[], assumptions=[])
        interaction = NS(user=NS(id=7), channel_id=990, channel=channel)
        logged = AsyncMock(return_value=NS(status_code=200))
        ctx.thread_id = "dm-990"  # answered from the DM: the plan's home is the check
        with (
            self.patches(ctx, vault),
            patch.object(c.goal_planning, "draft", AsyncMock(return_value=revised)) as draft,
            patch.object(c.ticket_client, "log", logged),
        ):
            modal.fields[0][1]._value = "2019-2024"
            modal.fields[1][1]._value = "   "
            await modal.on_submit(interaction)
            reply = c.reply.call_args.args[1]
        logged.assert_awaited_once_with(
            "TKT-0001", "decision", "Plan question: Which years?\nAnswer: 2019-2024"
        )
        self.assertIn("Which years?: 2019-2024.", draft.call_args.args[1])
        self.assertEqual([b["action"] for m, _, b in calls if m == "POST"], ["replan"])
        self.assertIn("Recorded 1 answer on TKT-0001 and posted a revised plan", reply)
        self.assertTrue(view.is_finished())

    async def test_answer_modal_on_an_adopted_plan_records_decisions_and_wakes_the_worker(self):
        ctx, calls, vault, channel = await self.plan_fixture()
        view = c.PlanView(
            7, "TKT-0001", home="thread-1", questions=["Which years?"], planning=False
        )
        modal = c.AnswerModal(view)
        interaction = NS(user=NS(id=7), channel_id=990, channel=channel)
        logged = AsyncMock(return_value=NS(status_code=200))

        async def adopted_vault(_ctx, method, path, **kwargs):
            if path.endswith("/goal") and method == "GET":
                return NS(json=lambda: {"goal": {"state": "ready", "revision": 4}})
            return await vault(_ctx, method, path, **kwargs)

        with (
            self.patches(ctx, adopted_vault),
            patch.object(c.ticket_client, "log", logged),
            patch.object(c.goal_worker, "nudge") as nudge,
        ):
            modal.fields[0][1]._value = "2019 to 2024"
            await modal.on_submit(interaction)
            reply = c.reply.call_args.args[1]
        logged.assert_awaited_once()
        nudge.assert_called_once_with("7", "TKT-0001: answered the plan's questions")
        self.assertFalse(any(m == "POST" for m, _, _ in calls), "no replan of an adopted plan")
        self.assertIn("the next unattended run reads them", reply)

    async def test_revise_works_from_the_dm(self):
        ctx, calls, vault, channel = await self.plan_fixture()
        view = c.PlanView(7, "TKT-0001", home="thread-1")
        view.message = NS(edit=AsyncMock())
        modal = c.ReviseModal(view)
        ctx.thread_id = "dm-990"
        revised = c.goal_planning.Plan(milestones=["Source data"], questions=[], assumptions=[])
        interaction = NS(user=NS(id=7), channel_id=990, channel=channel)
        with (
            self.patches(ctx, vault),
            patch.object(c.goal_planning, "draft", AsyncMock(return_value=revised)),
            patch.object(type(modal.feedback), "value", "narrow to the Senate"),
        ):
            await modal.on_submit(interaction)
        self.assertEqual([b["action"] for m, _, b in calls if m == "POST"], ["replan"])

    async def test_status_reposts_the_buttons_while_planning(self):
        ctx, calls, vault, channel = await self.plan_fixture()
        interaction = NS(user=NS(id=7), channel_id=11, channel=channel)
        with self.patches(ctx, vault):
            await c.goal_status_cmd.callback(interaction, "TKT-0001")
            self.assertIsInstance(channel.send.call_args.kwargs["view"], c.PlanView)
            ctx.thread_id = "elsewhere"
            await c.goal_status_cmd.callback(interaction, "TKT-0001")
            self.assertEqual(channel.send.await_count, 1, "no buttons outside an attached thread")
            self.assertIn("1. ▫️ Source data", c.reply.call_args.args[1])

    async def test_status_from_a_dm_reposts_the_buttons_for_someone_who_can_see_the_thread(self):
        ctx, calls, vault, channel = await self.plan_fixture()
        ctx.thread_id, ctx.private_research = "dm-abc", True
        dm = NS(id=990, send=AsyncMock())
        interaction = NS(
            user=NS(id=7, create_dm=AsyncMock(return_value=dm)), channel_id=990, channel=dm
        )
        with (
            self.patches(ctx, vault),
            patch.object(c, "can_see", AsyncMock(return_value=True)) as see,
        ):
            await c.goal_status_cmd.callback(interaction, "TKT-0001")
            see.assert_awaited_once_with(7, "thread-1")
            view = dm.send.call_args.kwargs["view"]
            self.assertIsInstance(view, c.PlanView)
            self.assertEqual(view.home, "thread-1", "the plan's home is the ticket's thread")
        dm.send.reset_mock()
        with self.patches(ctx, vault), patch.object(c, "can_see", AsyncMock(return_value=False)):
            await c.goal_status_cmd.callback(interaction, "TKT-0001")
            dm.send.assert_not_called()
            self.assertIn("1. ▫️ Source data", c.reply.call_args.args[1])
        with self.patches(ctx, vault):
            with self.assertRaises(ValueError) as refused:
                await c.goal_start_cmd.callback(interaction, "TKT-0001")
            self.assertIn("ticket's thread", str(refused.exception))
            with self.assertRaises(ValueError):
                await c.attach_cmd.callback(interaction, "TKT-0001")

    async def test_plans_and_adoption_go_to_the_owners_dm(self):
        ctx, calls, vault, channel = await self.plan_fixture()
        dm = NS(id=990, send=AsyncMock())
        interaction = NS(
            user=NS(id=7, create_dm=AsyncMock(return_value=dm)), channel_id=11, channel=channel
        )
        with self.patches(ctx, vault), patch.object(c.goal_worker, "register") as register:
            await c.goal_status_cmd.callback(interaction, "TKT-0001")
            self.assertIsInstance(dm.send.call_args.kwargs["view"], c.PlanView)
            channel.send.assert_not_called()
            await c.adopt_plan(ctx, "TKT-0001", interaction)
        register.assert_called_once_with("TKT-0001", "7", "thread-1", "990")

    async def test_start_resumes_a_paused_plan_and_pause_stops_it(self):
        adopted = {
            "revision": 5,
            "state": "ready",
            "budgeted": False,
            "unattended": False,
            "criteria": [{"kind": "human", "description": "Source data", "status": "pending"}],
            "questions": [],
        }
        calls, _, error = await self.invoke(existing=dict(adopted))
        self.assertIsNone(error)
        posted = [body for method, _, body in calls if method == "POST"]
        self.assertEqual(posted, [{"action": "unattended", "revision": 5, "enabled": True}])
        self.register.assert_called_once()
        # Already unattended and no done_when: nothing to do, and no reset.
        calls, _, error = await self.invoke(existing={**adopted, "unattended": True})
        self.assertIn("already has a goal", error)
        self.assertFalse(any(method == "POST" for method, _, _ in calls))
        # /goal pause
        ctx = NS(thread_id="thread-1", google_email="owner@example.com", private_research=False)
        calls = []

        async def vault(_ctx, method, path, **kwargs):
            calls.append((method, path, kwargs.get("json")))
            if method == "GET":
                return NS(json=lambda: {"goal": {**adopted, "unattended": True}})
            return NS(json=lambda: {**adopted, "unattended": False})

        with (
            patch.object(c, "identity", AsyncMock(return_value=ctx)),
            patch.object(c, "vault", side_effect=vault),
            patch.object(c, "reply", AsyncMock()) as reply,
            patch.object(c.goal_worker, "forget") as forget,
            patch.object(settings, "goals_enabled", True),
            patch.object(c.ticket_client, "backend", return_value="control-plane"),
        ):
            await c.goal_pause_cmd.callback(NS(user=NS(id=7), channel_id=11), "TKT-0001")
        self.assertEqual(
            [b for m, _, b in calls if m == "POST"],
            [{"action": "unattended", "revision": 5, "enabled": False}],
        )
        forget.assert_called_once_with("TKT-0001")
        self.assertIn("Paused", reply.call_args.args[1])

    async def test_no_ticket_offers_a_menu_of_the_callers_open_tickets(self):
        """`/goal status|start|pause` with no item: a select of the tickets the caller opened
        (an admin sees every open ticket); picking one runs the command for that id."""
        mine = {
            "id": "TKT-0002",
            "status": "open",
            "summary": "Mine\u200b  two",
            "requester": "owner@example.com",
        }
        theirs = {
            "id": "TKT-0001",
            "status": "open",
            "summary": "Theirs",
            "requester": "other@example.com",
        }
        adopted = {
            "revision": 5,
            "state": "ready",
            "unattended": True,
            "budgeted": False,
            "criteria": [],
        }
        calls = []

        async def vault(_ctx, method, path, **kwargs):
            calls.append((method, path, kwargs.get("params") or kwargs.get("json")))
            if path == "/work":
                return NS(json=lambda: [mine, theirs])
            if method == "GET":
                return NS(json=lambda: {"goal": dict(adopted)})
            return NS(json=lambda: {**adopted, "unattended": False})

        def ctx(admin=False):
            return NS(
                thread_id="t",
                google_email="owner@example.com",
                private_research=False,
                is_admin=admin,
            )

        with (
            patch.object(c, "identity", AsyncMock(return_value=ctx())),
            patch.object(c, "vault", side_effect=vault),
            patch.object(c, "reply", AsyncMock()) as reply,
            patch.object(c.goal_worker, "forget") as forget,
            patch.object(settings, "goals_enabled", True),
            patch.object(c.ticket_client, "backend", return_value="control-plane"),
        ):
            await c.goal_pause_cmd.callback(NS(user=NS(id=7), channel_id=11), "")
            self.assertEqual(calls, [("GET", "/work", {"status": "open", "limit": 200})])
            view = reply.call_args.kwargs["view"]
            self.assertIsInstance(view, c.TicketPick)
            options = [(o.label, o.value, o.description) for o in view.pick.options]
            self.assertEqual(options, [("TKT-0002", "TKT-0002", "Mine two")])
            self.assertEqual(view.pick.placeholder, "Choose the ticket to pause")
            # Someone else cannot use the menu.
            other = NS(user=NS(id=8), response=NS(send_message=AsyncMock()))
            self.assertFalse(await view.interaction_check(other))
            # The pick pauses that ticket, with a fresh identity check, no re-acknowledgement.
            picked = NS(
                user=NS(id=7), channel_id=11, response=NS(defer=AsyncMock(), is_done=lambda: True)
            )
            view.pick._values = ["TKT-0002"]
            await view.pick.callback(picked)
            c.identity.assert_called_with(picked, acknowledge=False)
            self.assertEqual(
                [b for m, _, b in calls if m == "POST"],
                [{"action": "unattended", "revision": 5, "enabled": False}],
            )
            forget.assert_called_once_with("TKT-0002")
            self.assertIn("Paused unattended runs on TKT-0002", reply.call_args.args[1])
            self.assertTrue(view.is_finished())

            # An admin's menu holds every open ticket; status for a pick renders the goal.
            c.identity.return_value = ctx(admin=True)
            calls.clear()
            await c.goal_status_cmd.callback(NS(user=NS(id=7), channel_id=11), "")
            view = reply.call_args.kwargs["view"]
            self.assertEqual([o.value for o in view.pick.options], ["TKT-0002", "TKT-0001"])
            view.pick._values = ["TKT-0002"]
            await view.pick.callback(picked)
            self.assertIn("TKT-0002", reply.call_args.args[1])
            self.assertIn("goal ready", reply.call_args.args[1])

            # A failing pick reports through the group's error path, in the same message.
            view = c.TicketPick(7, [mine], "pause", AsyncMock(side_effect=ValueError("nope")))
            await view.on_error(picked, ValueError("nope"), view.pick)
            self.assertEqual(reply.call_args.args[1], "nope")

            # Nobody's tickets: the menu is not offered and the reply says what to do.
            c.identity.return_value = NS(
                thread_id="t",
                google_email="new@example.com",
                private_research=False,
                is_admin=False,
            )
            await c.goal_status_cmd.callback(NS(user=NS(id=7), channel_id=11), "")
            self.assertIn("no open tickets to status", reply.call_args.args[1])
            self.assertNotIn("view", reply.call_args.kwargs)
            # done_when needs the ticket named: a menu cannot carry it.
            with self.assertRaises(ValueError) as caught:
                await c.goal_start_cmd.callback(
                    NS(user=NS(id=7), channel_id=11), "", "finished when sourced"
                )
            self.assertIn("Name the ticket", str(caught.exception))

    async def test_status_paginates_a_long_plan(self):
        """A plan past one message comes as the reply plus ephemeral follow-ups, whole lines."""
        criteria = [
            {
                "kind": "human",
                "description": f"M{i} " + "work " * 40,
                "status": "done",
                "note": "n" * 490,
            }
            for i in range(1, 8)
        ]
        goal = {
            "state": "ready",
            "revision": 5,
            "budgeted": False,
            "unattended": True,
            "criteria": criteria,
            "receipts": [],
        }
        ctx = NS(thread_id="t", google_email="owner@example.com", private_research=False)

        async def vault(_ctx, method, path, **kwargs):
            return NS(json=lambda: {"goal": goal, "ticket_status": "open"})

        followup = NS(send=AsyncMock())
        with (
            patch.object(c, "identity", AsyncMock(return_value=ctx)),
            patch.object(c, "vault", side_effect=vault),
            patch.object(c, "reply", AsyncMock()) as reply,
            patch.object(c.ticket_client, "backend", return_value="control-plane"),
        ):
            await c.goal_status_cmd.callback(
                NS(user=NS(id=7), channel_id=11, followup=followup), "TKT-0020"
            )
        first = reply.call_args.args[1]
        rest = [call.args[0] for call in followup.send.call_args_list]
        self.assertGreaterEqual(len(rest), 1)
        self.assertTrue(all(len(p) <= 1900 for p in [first, *rest]))
        self.assertTrue(all(call.kwargs["ephemeral"] for call in followup.send.call_args_list))
        whole = "\n".join([first, *rest])
        self.assertIn("7. ✅ M7", whole)
        self.assertIn("Milestones done: 7/7", whole)
        self.assertNotIn("…", whole)

    async def test_plan_command_drafts_posts_in_thread_and_revises(self):
        ctx = NS(thread_id="thread-1", google_email="owner@example.com", private_research=False)
        calls = []
        goal = None
        found = {
            "id": "TKT-0001",
            "status": "open",
            "revision": 9,
            "summary": "Research",
            "exit_criteria": "Review the sourced report",
            "threads": ["thread-1"],
        }

        async def vault(_ctx, method, path, **kwargs):
            nonlocal goal
            calls.append((method, path, kwargs.get("json")))
            if path == "/work":
                return NS(json=lambda: [found])
            if path.endswith("/goal"):
                if method == "POST":
                    body = kwargs["json"]
                    if body["action"] == "plan":
                        self.assertEqual(body["ticket_revision"], 9)
                        goal = {
                            "revision": 1,
                            "state": "planning",
                            "criteria": body["criteria"],
                            "questions": body["questions"],
                        }
                    else:
                        self.assertEqual(body["action"], "replan")
                        self.assertEqual(body["revision"], goal["revision"])
                        goal = {**goal, "revision": 2, "criteria": body["criteria"]}
                    return NS(json=lambda: goal)
                return NS(json=lambda: {"goal": goal, "ticket_status": "open"})
            return NS(json=lambda: found)

        plan = c.goal_planning.Plan(
            milestones=["Source data", "Build graph"],
            questions=["Which years?"],
            assumptions=["Chilled only"],
        )
        channel = NS(send=AsyncMock(return_value=NS(edit=AsyncMock())))
        interaction = NS(channel=channel, user=NS(id=1))
        with (
            patch.object(c, "identity", AsyncMock(return_value=ctx)),
            patch.object(c, "vault", side_effect=vault),
            patch.object(c, "reply", AsyncMock()) as reply,
            patch.object(c.goal_planning, "draft", AsyncMock(return_value=plan)) as draft,
            patch("app.agent._model", return_value=object()),
            patch.object(settings, "goals_enabled", True),
            patch.object(c.ticket_client, "backend", return_value="control-plane"),
        ):
            await c.goal_plan_cmd.callback(interaction, "", "focus on 2024")
            self.assertEqual(draft.call_args.args[1], "focus on 2024")
            self.assertEqual([b["action"] for m, _, b in calls if m == "POST"], ["plan"])
            posted = channel.send.call_args.args[0]
            self.assertIn("1. ▫️ Source data", posted)
            self.assertIn("- Which years?", posted)
            self.assertIn("- Chilled only", posted)
            self.assertIsInstance(channel.send.call_args.kwargs["view"], c.PlanView)
            self.assertIn("Posted a proposed plan", reply.call_args.args[1])
            # A second /goal plan revises the draft instead of failing on "already has a goal".
            await c.goal_plan_cmd.callback(interaction, "TKT-0001", "")
            self.assertEqual([b["action"] for m, _, b in calls if m == "POST"], ["plan", "replan"])
            self.assertIsNone(draft.call_args.kwargs["current"], "no brief: a fresh draft")
            await c.goal_plan_cmd.callback(interaction, "TKT-0001", "shorter")
            self.assertEqual(draft.call_args.kwargs["current"]["revision"], 2, "a brief revises")
            # Elsewhere than an attached thread it refuses, so discussion stays with the ticket.
            ctx.thread_id = "other"
            with self.assertRaises(ValueError):
                await c.goal_plan_cmd.callback(interaction, "TKT-0001", "")


if __name__ == "__main__":
    raise SystemExit(run_unittest(Goals))
