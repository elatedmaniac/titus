"""Plan drafting, rendering, and the goal_plan / goal_milestone tools: the owner discusses a
plan before anything runs, and progress bookkeeping never completes a goal."""

from _check import run_unittest  # noqa: E402

import os
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import agent, goal_planning, goal_runtime, tools  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402


def context():
    return RequestContext(
        "owner@example.com",
        "1",
        "1",
        "thread-1",
        False,
        False,
        AsyncMock(return_value=True),
        AsyncMock(),
        request_id="request",
        tier="operator",
    )


TICKET = {
    "id": "TKT-0001",
    "status": "open",
    "revision": 4,
    "summary": "Beef supply chains",
    "exit_criteria": "Sourced datasets and a graph",
    "constraints": ["Public sources only"],
    "context": "Ticket TKT-0001 [open]: Beef supply chains",
    "threads": ["thread-1"],
}


class FakeModel:
    def __init__(self, output):
        self.output = output
        self.calls = []

    async def structured_output(self, cls, messages, system_prompt=""):
        self.calls.append((cls, messages, system_prompt))
        text = messages[0]["content"][0]["text"]
        if cls is goal_planning.Milestone:
            # Each milestone call writes out exactly the title it was given.
            yield {"output": cls(text=text.rsplit("Milestone to write: ", 1)[1])}
        elif cls is goal_planning.Brief:
            yield {"output": cls(summary="SUMMARY of " + text[:20])}
        else:
            yield {"output": self.output}

    def outline_calls(self):
        return [c for c in self.calls if c[0] is goal_planning.Plan]


class GoalStore:
    """Enough of the control plane's goal endpoint to exercise the tools."""

    def __init__(self, goal=None):
        self.goal = goal
        self.commands = []

    async def request(self, method, path, **kwargs):
        body = kwargs.get("json")
        if method == "GET" and path.endswith("/goal"):
            return httpx.Response(
                200,
                json={"goal": self.goal, "ticket_status": "open"},
                request=httpx.Request(method, "http://fixture" + path),
            )
        self.commands.append(body)
        action = body["action"]
        if action == "plan":
            self.goal = {
                "revision": 1,
                "state": "planning",
                "budgeted": False,
                "criteria": body["criteria"],
                "questions": body["questions"],
            }
        elif action == "replan":
            assert body["revision"] == self.goal["revision"]
            self.goal = {
                **self.goal,
                "revision": self.goal["revision"] + 1,
                "criteria": body["criteria"],
                "questions": body["questions"],
            }
        elif action == "milestone":
            assert body["revision"] == self.goal["revision"]
            criteria = [dict(c) for c in self.goal["criteria"]]
            criteria[body["index"]].update(status=body["status"], note=body["note"])
            self.goal = {**self.goal, "revision": self.goal["revision"] + 1, "criteria": criteria}
        else:
            return httpx.Response(
                409,
                json={"detail": "fixture refusal"},
                request=httpx.Request(method, "http://fixture" + path),
            )
        return httpx.Response(
            200, json=self.goal, request=httpx.Request(method, "http://fixture" + path)
        )


class Planning(unittest.IsolatedAsyncioTestCase):
    async def test_draft_asks_the_model_once_with_ticket_and_brief(self):
        model = FakeModel(
            goal_planning.Plan(
                milestones=["  Source  HS0201 data ", "Build graph", ""],
                questions=["Is Comtrade ok?"],
                assumptions=["Chilled and frozen both in scope"],
            )
        )
        plan = await goal_planning.draft(TICKET, "focus on 2019-2024", model)
        self.assertEqual(plan.milestones, ["Source HS0201 data", "Build graph"])
        self.assertEqual(plan.questions, ["Is Comtrade ok?"])
        self.assertEqual(len(model.outline_calls()), 1)
        prompt = model.calls[0][1][0]["content"][0]["text"]
        self.assertIn("Beef supply chains", prompt)
        self.assertIn("Public sources only", prompt)
        self.assertIn("focus on 2019-2024", prompt)
        self.assertEqual(model.calls[0][2], goal_planning.OUTLINE_PROMPT)
        self.assertTrue(goal_planning.OUTLINE_PROMPT.startswith(goal_planning.PLAN_PROMPT))
        with self.assertRaises(ValueError):
            await goal_planning.draft(TICKET, "", FakeModel(None))
        # A revision carries the current plan and the owner's feedback, and asks the model to
        # keep untouched milestones verbatim (so recorded progress survives the replan).
        current = {
            "criteria": [{"kind": "human", "description": "Source HS0201 data"}],
            "questions": ["Is Comtrade ok?"],
        }
        model.calls.clear()
        await goal_planning.draft(TICKET, "add a map by state", model, current=current)
        prompt = model.calls[0][1][0]["content"][0]["text"]
        self.assertIn("1. Source HS0201 data", prompt)
        self.assertIn("Is Comtrade ok?", prompt)
        self.assertIn("The owner asks to change: add a map by state", prompt)
        self.assertIn("word for word", model.calls[0][2])
        # The kept milestone is not rewritten; only the new one gets its own call.
        written = [c[1][0]["content"][0]["text"] for c in model.calls[1:]]
        self.assertEqual(len(written), 1)
        self.assertTrue(written[0].endswith("Milestone to write: Build graph"))

    async def test_each_milestone_is_written_alone_and_a_failure_keeps_its_title(self):
        outline = goal_planning.Plan(milestones=["Source data", "Build graph", "Map routes"])
        model = FakeModel(outline)
        plan = await goal_planning.draft(TICKET, "", model)
        self.assertEqual(plan.milestones, ["Source data", "Build graph", "Map routes"])
        per = [c for c in model.calls if c[0] is goal_planning.Milestone]
        self.assertEqual(len(per), 3)
        for (_, messages, system), title in zip(per, outline.milestones, strict=True):
            text = messages[0]["content"][0]["text"]
            self.assertEqual(system, goal_planning.MILESTONE_PROMPT)
            self.assertIn("Beef supply chains", text)
            self.assertIn("3. Map routes", text, "every call sees the whole outline")
            self.assertTrue(text.endswith("Milestone to write: " + title))
            self.assertEqual(len(messages), 1, "no earlier call's output is carried over")

        class Flaky(FakeModel):
            async def structured_output(self, cls, messages, system_prompt=""):
                if (
                    cls is goal_planning.Milestone
                    and "Build graph" in messages[0]["content"][0]["text"].rsplit(":", 1)[1]
                ):
                    raise type("LengthFinishReasonError", (Exception,), {})("length limit")
                async for e in super().structured_output(cls, messages, system_prompt):
                    yield e

        plan = await goal_planning.draft(TICKET, "", Flaky(outline))
        self.assertEqual(plan.milestones, ["Source data", "Build graph", "Map routes"])

    async def test_a_revision_keeps_by_number_and_never_passes_the_change_request_on(self):
        current = {
            "criteria": [
                {
                    "kind": "human",
                    "description": "Source the 2019-2024 Comtrade data for HS0201 and normalise it to tonnes.",
                    "status": "done",
                    "note": "loaded",
                },
                {"kind": "human", "description": "Build the graph.", "status": "pending"},
                {"kind": "human", "description": "Write the report."},
            ],
            "questions": [],
        }
        model = FakeModel(goal_planning.Plan(milestones=["=1", "= 3", "=9", "Map plants by state"]))
        plan = await goal_planning.draft(
            TICKET, "Drop milestone 2, add a map", model, current=current
        )
        self.assertEqual(
            plan.milestones,
            [current["criteria"][0]["description"], "Write the report.", "Map plants by state"],
        )
        self.assertIn("=N", model.calls[0][2])
        written = [c for c in model.calls if c[0] is goal_planning.Milestone]
        self.assertEqual(len(written), 1, "kept milestones are not rewritten")
        self.assertNotIn("Drop milestone 2", written[0][1][0]["content"][0]["text"])
        crit = goal_planning.criteria(plan, "TKT-0001", current)
        self.assertEqual((crit[0]["status"], crit[0]["note"]), ("done", "loaded"))
        self.assertNotIn("status", crit[2])

    async def test_an_outage_after_the_outline_fails_the_draft(self):
        class Down(FakeModel):
            async def structured_output(self, cls, messages, system_prompt=""):
                if cls is goal_planning.Milestone:
                    raise httpx.ConnectError("broker restarting")
                async for e in super().structured_output(cls, messages, system_prompt):
                    yield e

        with self.assertRaises(httpx.ConnectError):
            await goal_planning.draft(
                TICKET, "", Down(goal_planning.Plan(milestones=["Source data"]))
            )

    async def test_a_long_brief_is_summarised_not_cut(self):
        model = FakeModel(goal_planning.Plan(milestones=["Source data"]))
        short = "Two weeks in Guatemala in March."
        await goal_planning.draft(TICKET, short, model)
        self.assertNotIn(goal_planning.Brief, [c[0] for c in model.calls])
        self.assertIn(short, model.calls[0][1][0]["content"][0]["text"])
        model.calls.clear()
        long = "Antigua and Lake Atitlan. " * 100
        await goal_planning.draft(TICKET, long, model)
        self.assertIs(model.calls[0][0], goal_planning.Brief)
        self.assertIn(long.strip(), model.calls[0][1][0]["content"][0]["text"])
        outline = model.outline_calls()[0][1][0]["content"][0]["text"]
        self.assertIn("The owner adds: SUMMARY of Antigua", outline)
        self.assertNotIn(long[:200], outline)

    async def test_recommendations_fold_into_the_stored_question_and_render(self):
        model = FakeModel(
            goal_planning.Plan(
                milestones=["Source data"],
                questions=["Which years?", "Which chambers?"],
                recommendations=["2019-2024", ""],
            )
        )
        plan = await goal_planning.draft(TICKET, "", model)
        self.assertEqual(
            plan.questions, ["Which years? — recommended: 2019-2024", "Which chambers?"]
        )
        self.assertEqual(plan.recommendations, ["2019-2024", ""])
        self.assertEqual(
            goal_planning.split_question(plan.questions[0]), ("Which years?", "2019-2024")
        )
        self.assertEqual(goal_planning.split_question("Plain?"), ("Plain?", ""))
        self.assertLessEqual(len(goal_planning.fold("q" * 400, "r" * 400)), 300)
        text = goal_planning.render(
            "TKT-0001", {"state": "planning", "criteria": [], "questions": plan.questions}
        )
        self.assertIn("- Which years? *(recommended: 2019-2024)*", text)
        self.assertIn("- Which chambers?\n", text + "\n")
        self.assertIn("recommendations", goal_planning.PLAN_PROMPT)

    def test_render_shows_status_questions_and_how_to_adopt(self):
        goal = {
            "state": "planning",
            "criteria": [
                {"kind": "human", "description": "Source data", "status": "pending"},
                {"kind": "human", "description": "Build graph", "status": "done", "note": "n=120"},
            ],
            "questions": ["Which years?"],
        }
        text = goal_planning.render("TKT-0001", goal, ["Chilled only"])
        self.assertIn("1. ▫️ Source data", text)
        self.assertIn("2. ✅ Build graph", text)
        self.assertIn("↳ n=120", text)
        self.assertIn("- Which years?", text)
        self.assertIn("- Chilled only", text)
        self.assertIn("approve or revise it with the buttons", text)
        # A long plan renders whole; pages() cuts it into messages between lines.
        big = {
            "state": "ready",
            "criteria": [
                {
                    "kind": "human",
                    "description": f"Milestone {i} " + "work " * 40,
                    "status": "done",
                    "note": f"note {i} " + "x" * 480,
                }
                for i in range(1, 8)
            ],
            "questions": [],
        }
        whole = goal_planning.render("TKT-0020", big)
        self.assertGreater(len(whole), 1900)
        self.assertIn("x" * 480, whole, "notes are not clipped")
        parts = goal_planning.pages(whole)
        self.assertGreater(len(parts), 1)
        self.assertTrue(all(len(p) <= 1900 for p in parts))
        self.assertEqual("\n".join(parts), whole)
        for part in parts[1:]:
            self.assertTrue(
                part.startswith(("1.", "2.", "3.", "4.", "5.", "6.", "7.", "   ↳")), part[:40]
            )
        self.assertEqual(goal_planning.pages("a" * 4000, 1900), ["a" * 1900, "a" * 1900, "a" * 200])
        self.assertEqual(goal_planning.pages(""), [""])
        ready = goal_planning.render("TKT-0001", {**goal, "state": "ready"})
        self.assertIn("adopted", ready)
        self.assertNotIn(
            "Questions for you", goal_planning.render("TKT-0001", {**goal, "questions": []})
        )

    async def test_a_report_milestone_gets_an_observation_criterion_the_receipt_settles(self):
        """The planner adds an Observation criterion after the human milestones when one asks
        for a report; report_publish's observation projects to receipt evidence matching it
        field for field (the control plane's candidates() rule, mirrored in settled())."""
        from app import evidence, reports

        plan = goal_planning.Plan(
            milestones=["Source data", "Produce a final report with visualizations"]
        )
        made = goal_planning.criteria(plan, "TKT-0020")
        self.assertEqual([c["kind"] for c in made], ["human", "human", "observation"])
        criterion = made[2]
        self.assertEqual(
            {k: criterion[k] for k in ("provider", "predicate", "subject", "arguments")},
            {
                "provider": "harness",
                "predicate": "report_published",
                "subject": "TKT-0020",
                "arguments": ["TKT-0020", "pdf"],
            },
        )
        self.assertEqual(criterion["contract_sha256"], reports.CONTRACT_SHA256)
        self.assertEqual(len(criterion["contract_sha256"]), 64)
        self.assertEqual(criterion["max_age_seconds"], 604800)
        # No report milestone: humans only.
        plain = goal_planning.criteria(goal_planning.Plan(milestones=["Build graph"]), "TKT-1")
        self.assertEqual([c["kind"] for c in plain], ["human"])
        # The observation the tool leaves projects to the evidence the criterion names.
        sink: list = []
        mark = evidence.SINK.set(sink)
        try:
            reports.observe_report(reports.ReportRequest(subject="TKT-0020"))
        finally:
            evidence.SINK.reset(mark)
        self.assertEqual(len(sink), 1)
        projected = goal_runtime.projections(sink)
        self.assertEqual(len(projected), 1)
        e = projected[0]
        for key in ("provider", "predicate", "subject", "arguments", "contract_sha256"):
            self.assertEqual(e[key], criterion[key], key)
        self.assertEqual(sink[0].facts, (("report_published", ("TKT-0020", "pdf")),))
        # Settlement mirrors the store: unsettled with no evidence, settled by this evidence,
        # not by another ticket's, and not past the age ceiling.
        goal = {"state": "ready", "criteria": made, "evidence": []}
        now = e["observed_at"] + 60
        self.assertFalse(goal_planning.settled(criterion, goal, now))
        goal["evidence"] = [e]
        self.assertTrue(goal_planning.settled(criterion, goal, now))
        self.assertEqual(goal_planning.observed_by(criterion, goal, now), [e["observation_id"]])
        self.assertFalse(goal_planning.settled(criterion, goal, now + 604800))
        other = {**e, "subject": "TKT-0021", "arguments": ["TKT-0021", "pdf"]}
        self.assertFalse(goal_planning.settled(criterion, {**goal, "evidence": [other]}, now))
        # A human milestone settles by status only.
        self.assertFalse(goal_planning.settled(made[0], goal, now))
        self.assertTrue(goal_planning.settled({**made[0], "status": "done"}, goal, now))
        # Rendering marks the criterion by evidence.
        text = goal_planning.render("TKT-0020", goal)
        self.assertIn("3. ✅ 🧾 evidence: harness report_published for TKT-0020 — on file", text)
        text = goal_planning.render("TKT-0020", {**goal, "evidence": []})
        self.assertIn("3. ▫️ 🧾 evidence: harness report_published", text)
        self.assertIn("settled only by report_publish", text)

    async def test_a_report_milestone_is_done_only_after_report_publish(self):
        """TKT-0020's milestone 7 was marked done with no report: now the gate refuses until
        a bundle exists for the ticket, report_publish releases the staged charts and body,
        and ticket_close inside a run is deferred to the run's end."""
        import io
        import tempfile

        from PIL import Image

        from app import reports

        def png():
            buf = io.BytesIO()
            Image.new("RGB", (60, 40), (200, 30, 30)).save(buf, format="PNG")
            return buf.getvalue()

        BODY = (
            "## Findings\n\nKalshi lobbied **$800K** in 2026 Q3.\n\n| Entity | Spend |\n|---|---|\n"
            "| Kalshi | $800,000 |\n\n## Limits\n\n"
            + "Senate positions are not in the record; receipts are one page, not totals. "
            * 6
        )

        store = GoalStore(
            {
                "revision": 3,
                "state": "ready",
                "budgeted": False,
                "criteria": [
                    {"kind": "human", "description": "Build graph", "status": "done"},
                    {
                        "kind": "human",
                        "description": "Produce a final report with visualizations",
                        "status": "active",
                    },
                ],
                "questions": [],
            }
        )
        ctx = context()
        logged, closes = [], []

        async def log(ref, kind, text, evidence=None):
            logged.append((ref, kind, text, evidence))
            return SimpleNamespace(status_code=200)

        async def close(ref, commits=None, reason=""):
            closes.append((ref, commits, reason))
            return SimpleNamespace(
                status_code=200, json=lambda: {"id": ref}, raise_for_status=lambda: None
            )

        with (
            tempfile.TemporaryDirectory() as tmp,
            bind(ctx),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(settings, "reports_dir", tmp),
            patch.object(settings, "artifacts_url", "https://example.test/artifacts"),
            patch.object(tools, "_ticket_for_thread", AsyncMock(return_value=TICKET)),
            patch.object(tools.ticket_client, "request", side_effect=store.request),
            patch.object(tools.ticket_client, "log", side_effect=log),
            patch.object(tools.ticket_client, "close", side_effect=close),
        ):
            refused = await tools.goal_milestone(2, "done", "all tallies re-established")
            self.assertEqual(refused.outcome, "invalid")
            self.assertIn("asks for a report", refused)
            self.assertIn("report_publish", refused)
            self.assertEqual(store.commands, [], "nothing reached the store")
            # "graph" is not a report word: Build graph closes on its note alone.
            self.assertIn("Milestone 1 is now done", await tools.goal_milestone(1, "done", "n=120"))
            short = await tools.report_publish("Report", "too short")
            self.assertEqual(short.outcome, "invalid")
            ctx.loop.staged_files["chart-1.png"] = png()
            out = await tools.report_publish("AI lobbying: money and votes", BODY, "a,b\n1,2\n")
            self.assertIn("Published the report for TKT-0001", out)
            self.assertIn("https://example.test/artifacts/reports/TKT-0001/", out)
            self.assertIn("1 chart(s)", out)
            self.assertEqual(len(reports.published("TKT-0001", tmp)), 1)
            ctx.emit_file.assert_awaited_once()
            name, data = ctx.emit_file.await_args.args
            self.assertTrue(name.startswith("TKT-0001-") and name.endswith(".pdf"), name)
            self.assertTrue(data.startswith(b"%PDF"))
            self.assertEqual(logged[0][:2], ("TKT-0001", "finding"))
            self.assertIn("Report published", logged[0][2])
            # With a bundle on file the milestone closes.
            self.assertIn(
                "Milestone 2 is now done", await tools.goal_milestone(2, "done", out[:300])
            )
            # ticket_close inside a run is deferred: the run's end closes, after its receipts.
            run = goal_runtime.Run("TKT-0001", dict(store.goal), 10**9)
            ctx.loop.goal_run = run
            deferred = await tools.ticket_close("Report published and reviewed", [])
            self.assertIn("closes when this run ends", deferred)
            self.assertEqual(closes, [])
            self.assertEqual(run.close_after["reason"], "Report published and reviewed")
            ctx.loop.goal_run = None
            # Outside a run it closes at once, as before.
            self.assertIn("Closed TKT-0001", await tools.ticket_close("done", []))
            self.assertEqual(len(closes), 1)

    async def test_goal_plan_tool_drafts_then_revises_keeping_milestone_progress(self):
        store = GoalStore()
        ctx = context()
        with (
            bind(ctx),
            patch.object(settings, "goals_enabled", True),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(tools, "_ticket_for_thread", AsyncMock(return_value=TICKET)),
            patch.object(tools.ticket_client, "request", side_effect=store.request),
        ):
            out = await tools.goal_plan(["Source data", "Build graph"], ["Which years?"])
            self.assertIn("Drafted", out)
            self.assertIn("button under the plan", out)
            self.assertEqual(store.commands[-1]["action"], "plan")
            self.assertEqual(store.commands[-1]["ticket_revision"], 4)
            # Progress recorded on a milestone survives a revision that keeps its text.
            store.goal["criteria"][0].update(status="done", note="2019-2024 loaded")
            store.goal["state"] = "ready"
            out = await tools.goal_plan(["Source data", "Map routes"], [])
            self.assertIn("Revised", out)
            self.assertEqual(store.commands[-1]["action"], "replan")
            self.assertEqual(store.commands[-1]["criteria"][0]["status"], "done")
            self.assertNotIn("status", store.commands[-1]["criteria"][1])
            store.goal["state"] = "running"
            refused = await tools.goal_plan(["x"], [])
            self.assertEqual(refused.outcome, "invalid")
            self.assertEqual(len(store.commands), 2)
            bad = await tools.goal_plan([], [])
            self.assertEqual(bad.outcome, "invalid")
            noisy = await tools.goal_plan(["a"], ["q"] * 9)
            self.assertEqual(noisy.outcome, "invalid")

    async def test_goal_milestone_tool_is_one_based_and_never_completes(self):
        store = GoalStore(
            {
                "revision": 7,
                "state": "running",
                "criteria": [
                    {"kind": "human", "description": "Source data", "status": "pending"},
                    {"kind": "human", "description": "Build graph", "status": "pending"},
                ],
                "questions": [],
            }
        )
        ctx = context()
        with (
            bind(ctx),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(tools, "_ticket_for_thread", AsyncMock(return_value=TICKET)),
            patch.object(tools.ticket_client, "request", side_effect=store.request),
        ):
            # Inside a run the command goes through the run, so the receipt that follows
            # carries the advanced revision (TKT-0017 wedged on a stale one).
            run = goal_runtime.Run("TKT-0001", dict(store.goal), 10**9)
            ctx.loop.goal_run = run
            out = await tools.goal_milestone(1, "done", "HS0201/0202 split, 2019-2024")
            self.assertIn("Milestone 1 is now done", out)
            self.assertIn("1/2 done", out)
            self.assertEqual(store.commands[-1]["index"], 0)
            self.assertEqual(store.goal["state"], "running")
            self.assertEqual(run.state["revision"], store.goal["revision"])
            self.assertFalse(run.halted)
            ctx.loop.goal_run = None
            # Structured fields render into the note in a fixed form; a next lookup that names
            # a tool the bot lacks, or an argument the tool lacks, is refused.
            out = await tools.goal_milestone(
                2,
                "active",
                "M2 progress",
                established=["Wahab committee C00900001 (member_lookup)"],
                gap="no receipts yet",
                next={"tool": "fec_contributions", "argument": "committee", "value": "C00900001"},
            )
            self.assertIn("Milestone 2 is now active", out)
            self.assertEqual(
                store.commands[-1]["note"],
                "M2 progress Established: Wahab committee C00900001 (member_lookup). Gap: no receipts yet. "
                "Next: fec_contributions(committee=C00900001)",
            )
            bad = await tools.goal_milestone(
                2, "active", next={"tool": "fec_contributions", "argument": "pac", "value": "x"}
            )
            self.assertEqual(bad.outcome, "invalid")
            self.assertIn("takes no argument", str(bad))
            bad = await tools.goal_milestone(
                2, "active", next={"tool": "google", "argument": "q", "value": "x"}
            )
            self.assertIn("names no tool", str(bad))
            # A long note with multibyte punctuation is bounded in bytes, as the store counts,
            # and keeps its next step; a plain note is bounded the same way.
            long = await tools.goal_milestone(
                2,
                "active",
                "Receipts — " * 60,
                established=["FAIRSHAKE $25M… top recipient"] * 6,
                gap="members behind the PAC",
                next={"tool": "member_lookup", "argument": "name", "value": "Wahab"},
            )
            self.assertIn("Milestone 2 is now active", long)
            self.assertLessEqual(len(store.commands[-1]["note"].encode()), 500)
            self.assertTrue(store.commands[-1]["note"].endswith("Next: member_lookup(name=Wahab)"))
            plain = await tools.goal_milestone(2, "active", "é" * 600)
            self.assertIn("Milestone 2 is now active", plain)
            self.assertLessEqual(len(store.commands[-1]["note"].encode()), 500)
            self.assertTrue(store.commands[-1]["note"].endswith("…"))
            blocked = await tools.goal_milestone(2, "blocked", "need the MLA PDF approved")
            self.assertIn("Tell the owner", blocked)
            for index, status in [(3, "done"), (0, "done"), (1, "finished")]:
                self.assertEqual((await tools.goal_milestone(index, status)).outcome, "invalid")
            self.assertEqual(len(store.commands), 5)

    async def test_recall_is_capped_per_unattended_run(self):
        """Three recalls a run; the fourth says where the facts are instead of searching on."""
        ctx = context()
        ctx.loop.unattended = True
        with (
            bind(ctx),
            patch.object(settings, "ticket_backend", "control-plane"),
            patch.object(tools, "_recall_search", AsyncMock(return_value="hits")),
        ):
            ctx.seen_calls[("ticket_recall", "a")] = 2
            ctx.seen_calls[("ticket_recall", "b")] = 1
            self.assertEqual(await tools.ticket_recall(query="x"), "hits")
            ctx.seen_calls[("ticket_recall", "c")] = 1
            out = await tools.ticket_recall(query="y")
            self.assertEqual(out.outcome, "invalid")
            self.assertIn("looked up again with the tool that records it", out)
            # Not a goal run: no cap.
            ctx.loop.unattended = False
            self.assertEqual(await tools.ticket_recall(query="z"), "hits")

    async def test_runtime_skips_a_plan_under_discussion_and_reserves_all_calls(self):
        ctx = context()
        commands = []

        async def request(method, path, **kwargs):
            body = kwargs.get("json")
            if body:
                commands.append(body)
                return httpx.Response(
                    200,
                    json={
                        "revision": 2,
                        "state": "running",
                        "budgeted": True,
                        "lease": {
                            "run_id": body["run_id"],
                            "fence": 2,
                            "calls_left": body["calls"],
                        },
                        "wakeups": [],
                    },
                    request=httpx.Request(method, "http://fixture"),
                )
            return httpx.Response(
                200,
                json={"goal": goal, "ticket_status": "blocked"},
                request=httpx.Request(method, "http://fixture"),
            )

        found = AsyncMock(
            return_value=httpx.Response(
                200, json=[{"id": "TKT-0001"}], request=httpx.Request("GET", "http://fixture")
            )
        )
        base = {
            "revision": 1,
            "budgeted": True,
            "max_calls": 128,
            "reserved_calls": 40,
            "max_seconds": 2400,
            "reserved_seconds": 100,
            "lease": None,
            "wakeups": [],
        }
        for state, cap, expected in [("planning", 0, None), ("ready", 0, 88), ("ready", 16, 16)]:
            goal = {**base, "state": state}
            commands.clear()
            ctx.loop.goal_run = None
            with (
                bind(ctx),
                patch.object(settings, "goals_enabled", True),
                patch.object(settings, "ticket_backend", "control-plane"),
                patch.object(settings, "goal_run_calls", cap),
                patch.object(goal_runtime.ticket_client, "find_for_thread", found),
                patch.object(goal_runtime.ticket_client, "request", side_effect=request),
            ):
                await goal_runtime.begin()
            if expected is None:
                self.assertEqual(commands, [])
                self.assertIsNone(ctx.loop.goal_run)
                self.assertIsNone(ctx.loop.admission)
            else:
                self.assertEqual(commands[0]["calls"], expected)
                self.assertIsNotNone(ctx.loop.goal_run)

    async def test_unattended_runs_get_a_larger_cap_and_a_bookkeeping_wrap_up(self):
        ctx = context()
        guard = agent._LoopGuard()
        event = type("E", (), {"cancel": None, "agent": None})()
        with (
            bind(ctx),
            patch.object(settings, "max_iterations", 12),
            patch.object(settings, "goal_unattended_max_iterations", 40),
        ):
            guard.turns = 12
            guard._before_model(event)
            self.assertEqual(guard.stopped, "max_iterations", "an ordinary message stops at 12")
            guard.stopped, event.cancel = None, None
            ctx.loop.unattended = True
            guard._before_model(event)
            self.assertIsNone(guard.stopped, "an unattended run may keep researching")
            guard.turns = 40
            guard._before_model(event)
            self.assertEqual(guard.stopped, "max_iterations")

        built = {}

        class FakeAgent:
            def __init__(self, **kw):
                built.update(kw)

            async def invoke_async(self, prompt, **kw):
                built["prompt"], built["limits"] = prompt, kw.get("limits")
                return type(
                    "R",
                    (),
                    {
                        "message": {
                            "content": [{"text": "Milestone 1 stays active; handoff written."}]
                        }
                    },
                )()

        specs = [
            {
                "function": {
                    "name": n,
                    "description": "d",
                    "parameters": {"type": "object", "properties": {}},
                }
            }
            for n in ["web_search", "goal_milestone", "ticket_handoff", "ticket_log", "rag_search"]
        ]
        stale = type(
            "A",
            (),
            {"system_prompt": "SYS", "messages": [{"role": "user", "content": [{"text": "x"}]}]},
        )()
        ctx.loop.goal_run = goal_runtime.Run(
            "TKT-0001",
            {"revision": 1, "lease": {"run_id": "r", "fence": 1, "calls_left": 0}},
            10**9,
        )
        with (
            bind(ctx),
            patch.object(agent, "Agent", FakeAgent),
            patch.object(agent, "_offered", AsyncMock(return_value=specs)),
            patch.object(agent, "_model", return_value=object()),
        ):
            result = await agent._wrap_up(stale, 40)
            throttled = await agent._wrap_up(stale, 13, "throttled")
        self.assertEqual(throttled.stop_reason, "throttled")
        self.assertEqual(
            sorted(t.tool_name for t in built["tools"]),
            ["goal_milestone", "ticket_handoff", "ticket_log"],
        )
        self.assertEqual(built["system_prompt"], "SYS")
        self.assertIn("goal_milestone", built["prompt"])
        self.assertEqual(built["limits"], {"turns": 4})
        self.assertEqual(
            (result.text, result.stop_reason),
            ("Milestone 1 stays active; handoff written.", "max_iterations"),
        )

    def test_agent_guidance_follows_the_plan_state(self):
        self.assertIn("Do NOT start", agent._goal_guidance("planning"))
        self.assertIn("goal_milestone", agent._goal_guidance("running"))
        self.assertIn("goal_plan", agent._goal_guidance(None))
        self.assertEqual(agent._goal_guidance("cancelled"), "")


if __name__ == "__main__":
    raise SystemExit(run_unittest(Planning))
