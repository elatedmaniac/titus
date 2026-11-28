"""Work items (tickets) for people: list, show, search, history, attach, close and reopen.

The agent records the work; a person confirms it is finished. Closing and reopening
are limited to the ticket's owner or an admin, and the store enforces that rule; these
commands only show the ticket and ask for confirmation first. Agent sessions with no
one to approve (the Claude Code bridge) record a close proposal, which surfaces here
under `/ticket list proposed`.
"""

import asyncio
import contextlib
import dataclasses
import logging
from types import SimpleNamespace

import discord
from discord import app_commands

from .command_policy import tiered

from . import goal_planning, goal_worker, ticket_notify, tools, ticket_client
from .context import bind
from .data_commands import identity, reply
from .resource_commands import confirm
from .goal_state import GoalState
from .config import settings

log = logging.getLogger("discord-bot.work")
ticket_group = tiered("operator")(
    app_commands.Group(name="ticket", description="Tickets the agent is tracking")
)
goal_group = tiered("operator")(
    app_commands.Group(name="goal", description="Activate and inspect a ticket's structured goal")
)


def goal_status(item, result):
    goal = result.get("goal")
    if goal is None:
        return f"{item}: no structured goal. Use /goal plan item:{item} to draft one."
    if goal.get("state") == GoalState.PLANNING:
        return goal_planning.render(item, goal)
    lease = goal.get("lease")
    unresolved = sum(r["outcome"] in {"pending", "unknown"} for r in goal.get("receipts", []))
    mode = (
        "unmetered"
        if not goal.get("budgeted", True)
        else (
            f"budgeted: {goal['reserved_calls']}/{goal['max_calls']} calls reserved, "
            f"{goal['reserved_seconds']}/{goal['max_seconds']} seconds reserved"
        )
    )
    done = sum(goal_planning.settled(c, goal) for c in goal["criteria"])
    return (
        goal_planning.render(item, goal)
        + f"\n\nTicket {result.get('ticket_status', 'unknown')}; goal {goal['state']}; {mode}. "
        f"Milestones done: {done}/{len(goal['criteria'])}; completion is a human decision.\n"
        f"Lease: {'present (may be expired)' if lease else 'none'}; unresolved receipts: {unresolved}. "
        "Continue by sending a message in the ticket's thread; tool approvals stay separate."
    )


PICK_HINT = "The ticket, e.g. TKT-0018; leave empty to pick one of your open tickets"


@goal_group.command(
    name="status", description="Show goal state, limits, receipts and continuation requirements"
)
@app_commands.describe(item=PICK_HINT)
async def goal_status_cmd(interaction: discord.Interaction, item: str = ""):
    ctx = await identity(interaction)
    if ticket_client.backend() != "control-plane":
        raise ValueError("Structured goals require the control-plane ticket backend.")
    if not item:
        await offer_pick(interaction, ctx, "status", _status)
        return
    await _status(interaction, ctx, ref(item))


async def _status(interaction, ctx, item):
    result = (await vault(ctx, "GET", f"/work/{item}/goal")).json()
    goal = result.get("goal")
    home = ""
    if goal is not None and goal.get("state") == GoalState.PLANNING:
        # Only someone in a thread attached to the ticket gets the approve pair; from a DM,
        # someone who can see the ticket's thread, and the plan's home is that thread.
        found = (await vault(ctx, "GET", f"/work/{item}")).json()
        threads = [str(t) for t in found.get("threads") or []]
        if ctx.thread_id in threads:
            home = ctx.thread_id
        elif ctx.private_research and threads and await can_see(interaction.user.id, threads[-1]):
            home = threads[-1]
    if home:
        channel, is_dm = await inbox(interaction)
        await post_plan(channel, interaction.user.id, item, goal, home=home)
        await reply(
            interaction,
            f"Reposted the proposed plan for {item} with its buttons"
            + (" in your DMs." if is_dm else "."),
        )
        return
    await reply_pages(interaction, goal_status(item, result))


class PlanView(discord.ui.View):
    """The approval pair under a drafted plan: approve it, or say what to change and get a
    revised draft. Free discussion still happens in the thread."""

    def __init__(
        self,
        author_id: int,
        item: str,
        *,
        home: str = "",
        questions: list[str] | None = None,
        planning: bool = True,
        timeout: float = 86400,
    ) -> None:
        super().__init__(timeout=timeout)
        self.author_id = author_id
        self.item = item
        # The ticket thread the plan was drafted in: the only channel adoption registers.
        self.home = home
        self.questions = list(questions or [])
        self.message = None
        # Approve/Revise belong to a draft; Answer questions to any plan with open questions.
        if not planning:
            self.remove_item(self.approve)
            self.remove_item(self.revise)
        if not self.questions:
            self.remove_item(self.answer)

    async def on_timeout(self) -> None:
        await self.retire()

    async def retire(self) -> None:
        self.stop()
        with contextlib.suppress(Exception):
            if self.message is not None:
                await self.message.edit(view=None)

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked for the plan can approve or revise it.", ephemeral=True
            )
            return False
        return True

    @discord.ui.button(label="Approve plan", style=discord.ButtonStyle.success, emoji="✅")
    async def approve(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        ctx = await identity(interaction)
        try:
            state = await adopt_plan(ctx, self.item, interaction, home=self.home)
        except ValueError as exc:
            await reply(interaction, str(exc))
            return
        await self.retire()
        channel, is_dm = await inbox(interaction)
        await reply(
            interaction,
            f"Approved the plan for {self.item}."
            + (" Runs, approvals and updates arrive in your DMs." if is_dm else ""),
        )
        with contextlib.suppress(Exception):
            await send_pages(
                channel,
                goal_planning.render(self.item, state)
                + "\n\nThe bot starts on milestone 1 shortly, in the ticket's thread, and asks "
                "you here when one needs you. Anything you write here is guidance for the next "
                "run; `/goal pause` stops unattended runs.",
            )

    @discord.ui.button(label="Revise plan", style=discord.ButtonStyle.secondary, emoji="✏️")
    async def revise(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await interaction.response.send_modal(ReviseModal(self))

    @discord.ui.button(label="Answer questions", style=discord.ButtonStyle.primary, emoji="💬")
    async def answer(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await interaction.response.send_modal(AnswerModal(self))


class BlockedView(discord.ui.View):
    """Under a blocked milestone in the owner's DM: answer the agent's question (recorded as a
    decision; the milestone reopens and the next run starts now) or skip the milestone."""

    def __init__(
        self, author_id: int, item: str, number: int, question: str, timeout: float = 86400 * 3
    ):
        super().__init__(timeout=timeout)
        self.author_id, self.item, self.number, self.question = author_id, item, number, question
        self.message = None

    async def on_timeout(self) -> None:
        await self.retire()

    async def retire(self) -> None:
        self.stop()
        with contextlib.suppress(Exception):
            if self.message is not None:
                await self.message.edit(view=None)

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the goal's owner can answer for it.", ephemeral=True
            )
            return False
        return True

    @discord.ui.button(label="Answer", style=discord.ButtonStyle.primary, emoji="💬")
    async def answer(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await interaction.response.send_modal(BlockModal(self))

    @discord.ui.button(label="Skip milestone", style=discord.ButtonStyle.secondary, emoji="⏭️")
    async def skip(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        ctx = await identity(interaction)
        current = (await vault(ctx, "GET", f"/work/{self.item}/goal")).json().get("goal") or {}
        await vault(
            ctx,
            "POST",
            f"/work/{self.item}/goal",
            json={
                "action": "milestone",
                "revision": current.get("revision"),
                "index": self.number - 1,
                "status": "skipped",
                "note": "Skipped by the owner.",
            },
        )
        goal_worker.nudge(str(interaction.user.id), f"{self.item}: skipped milestone {self.number}")
        await self.retire()
        await reply(
            interaction,
            f"Skipped milestone {self.number} on {self.item}; the next run starts within a minute.",
        )


class BlockModal(discord.ui.Modal, title="Answer the agent"):  # type: ignore[call-arg]  # discord is untyped here; the base class takes it
    """One field: what the owner decides. Recorded as a decision, reopens the milestone."""

    def __init__(self, view: BlockedView) -> None:
        super().__init__()
        self.view = view
        self.decision = discord.ui.TextInput(
            label=f"Milestone {view.number}: your decision"[:45],
            style=discord.TextStyle.paragraph,
            placeholder=view.question[:100] or "What should the agent do?",
            required=True,
            max_length=1000,
        )
        self.add_item(self.decision)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        ctx = await identity(interaction)
        with bind(ctx):
            reopened = await goal_worker.answer_block(self.view.item, str(self.decision.value))
        await self.view.retire()
        if reopened is None:
            await reply(interaction, f"Nothing is blocked on {self.view.item} any more.")
            return
        number, _text = reopened
        log.info(
            "goal_unblocked item=%s by=%s milestone=%d", self.view.item, ctx.google_email, number
        )
        await reply(
            interaction,
            f"Recorded your decision on {self.view.item}; milestone {number} is active again and "
            "the next run starts within a minute.",
        )


async def post_block(
    channel, author_id: int, item: str, number: int, text: str, question: str
) -> None:
    """The blocked-milestone prompt in the owner's DM, with its buttons."""
    view = BlockedView(author_id, item, number, question)
    body = (
        f"<@{author_id}> `{item}` needs you: milestone {number} is blocked.\n"
        f"**{escape(text)[:300]}**\n"
        f"The agent asks: {escape(question)[:900] or '(no note)'}\n"
        "Answer with the button, or reply here (your reply is recorded as the decision and the "
        "milestone reopens); Skip drops the milestone.\n"
        f"Ticket page: <{ticket_notify.ticket_url(item)}>"
    )
    view.message = await channel.send(
        body,
        view=view,
        allowed_mentions=discord.AllowedMentions(
            users=[discord.Object(id=int(author_id))], roles=False, everyone=False
        ),
    )


class AnswerModal(discord.ui.Modal, title="Answer the plan's questions"):  # type: ignore[call-arg]  # discord is untyped here; the base class takes it
    """One field per open question (Discord allows five), prefilled with the planner's
    recommended answer; the owner accepts, edits or clears it. Submitting records each answer
    as a decision on the ticket; a draft plan is then revised from the answers, an adopted one
    carries them into its next run."""

    def __init__(self, view: PlanView) -> None:
        super().__init__()
        self.view = view
        self.fields: list[tuple[str, discord.ui.TextInput]] = []
        for q in view.questions[:5]:
            text, rec = goal_planning.split_question(q)
            field = discord.ui.TextInput(
                label=text[:45],
                style=discord.TextStyle.paragraph,
                placeholder=text[:100],
                default=rec[:1000] or None,
                required=False,
                max_length=1000,
            )
            self.add_item(field)
            self.fields.append((text, field))

    async def on_submit(self, interaction: discord.Interaction) -> None:
        ctx = await identity(interaction)
        item = self.view.item
        await goal_home(ctx, item, self.view.home)
        found = (await vault(ctx, "GET", f"/work/{item}")).json()
        current = (await vault(ctx, "GET", f"/work/{item}/goal")).json().get("goal")
        answers = [
            (q, " ".join(str(f.value).split())) for q, f in self.fields if str(f.value).strip()
        ]
        if not answers:
            await reply(interaction, "No answers given; the questions stay open.")
            return
        with bind(ctx):
            for q, a in answers:
                r = await ticket_client.log(item, "decision", f"Plan question: {q}\nAnswer: {a}")
                if r.status_code >= 400:
                    raise ValueError(f"Refused ({r.status_code}): {tools.vault_detail(r)}")
        log.info("goal_answers item=%s by=%s n=%d", item, ctx.google_email, len(answers))
        n = len(answers)
        left = len(self.view.questions) - len(self.fields)
        more = (
            f" {left} more question{'s' if left != 1 else ''} follow in the plan." if left else ""
        )
        await self.view.retire()
        if current is not None and current.get("state") == GoalState.PLANNING:
            brief = "The owner answers the plan's questions. " + " ".join(
                f"{q}: {a}." for q, a in answers
            )
            await propose(ctx, found, brief, interaction, existing=current, revise=True)
            await late_reply(
                interaction,
                f"Recorded {n} answer{'s' if n != 1 else ''} on {item} and posted a revised plan.{more}",
            )
            return
        goal_worker.nudge(str(interaction.user.id), f"{item}: answered the plan's questions")
        await reply(
            interaction,
            f"Recorded {n} answer{'s' if n != 1 else ''} as decisions on {item}; the next "
            "unattended run reads them and starts shortly.",
        )

    async def on_error(self, interaction, error):  # noqa: D102 -- discord.py hook
        await on_error(interaction, error)


class ReviseModal(discord.ui.Modal, title="Revise the plan"):  # type: ignore[call-arg]  # discord is untyped here; the base class takes it
    """What should change; submitting it redrafts the plan from the current one."""

    feedback = discord.ui.TextInput(
        label="What should change?",
        style=discord.TextStyle.paragraph,
        placeholder="Drop milestone 3, add a map of plants by state, 2019-2024 only…",
        min_length=3,
        max_length=1500,
    )

    def __init__(self, view: PlanView) -> None:
        super().__init__()
        self.view = view

    async def on_submit(self, interaction: discord.Interaction) -> None:
        ctx = await identity(interaction)
        item = self.view.item
        # From the DM as much as from the thread: the plan's home thread is the check.
        await goal_home(ctx, item, self.view.home)
        found = (await vault(ctx, "GET", f"/work/{item}")).json()
        current = (await vault(ctx, "GET", f"/work/{item}/goal")).json().get("goal")
        if current is None or current.get("state") != GoalState.PLANNING:
            raise ValueError(f"{item}'s plan is no longer open for revision; see /goal status.")
        await self.view.retire()
        await propose(
            ctx, found, str(self.feedback.value), interaction, existing=current, revise=True
        )
        await late_reply(interaction, f"Posted a revised plan for {item} in this thread.")

    async def on_error(self, interaction, error):  # noqa: D102 -- discord.py hook
        await on_error(interaction, error)


async def owned_tickets(ctx, statuses=("open",)):
    """The caller's tickets in `statuses`, newest first, as the pick menus offer them: the
    ones they opened (the store's requester); an admin, who may act on any ticket, sees them
    all. The store has no owner filter, so the page is filtered here; a menu holds 25 at most."""
    query = statuses[0] if len(statuses) == 1 and statuses[0] in ("open", "proposed") else "all"
    items = (await vault(ctx, "GET", "/work", params={"status": query, "limit": 200})).json()
    if query == "all":
        items = [i for i in items if i.get("status") in statuses]
    if not getattr(ctx, "is_admin", False):
        items = [i for i in items if i.get("requester") == ctx.google_email]
    return items[:25]


def ticket_option(item):
    summary = "".join(ch for ch in str(item.get("summary", "")) if ch.isprintable())
    return discord.SelectOption(
        label=str(item.get("id", ""))[:100],
        value=str(item.get("id", ""))[:100],
        description=" ".join(summary.split())[:100] or None,
    )


class TicketPick(discord.ui.View):
    """Under `/goal status`, `start` or `pause` given no ticket: a menu of the caller's own
    open tickets. Picking one runs that command for it, in the same ephemeral message, with
    the same identity check a typed id gets."""

    def __init__(self, author_id, items, action, run, *, timeout=180):
        super().__init__(timeout=timeout)
        self.author_id = author_id
        self.run = run
        self.pick.placeholder = f"Choose the ticket to {action}"
        self.pick.options = [ticket_option(i) for i in items[:25]]

    async def interaction_check(self, interaction):
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can choose.", ephemeral=True
            )
            return False
        return True

    @discord.ui.select(min_values=1, max_values=1)
    async def pick(self, interaction, select):
        await interaction.response.defer()
        self.stop()
        ctx = await identity(interaction, acknowledge=False)
        await self.run(interaction, ctx, select.values[0])

    async def on_error(self, interaction, error, item):  # noqa: D102 -- discord.py hook
        await on_error(interaction, error)


async def offer_pick(interaction, ctx, action, run, statuses=("open",)):
    """The menu for a command given no ticket, or the reason there is none to offer."""
    items = await owned_tickets(ctx, statuses)
    which = " or ".join("closed" if x == "done" else x for x in statuses)
    if not items:
        await reply(
            interaction,
            f"You have no {which} tickets to {action}. Name one with item:"
            + (
                ", or draft a plan with /goal plan in a server thread."
                if statuses == ("open",)
                else "."
            ),
        )
        return
    await reply(
        interaction,
        f"Which ticket? Your {which} tickets, newest first.",
        view=TicketPick(interaction.user.id, items, action, run),
    )


async def can_see(user_id, thread_id: str) -> bool:
    """Whether the server member may view the ticket's thread: what being in the thread
    proves when the command comes from one, checked when it comes from a DM instead."""
    from . import bot as gateway

    guild = gateway.bot.get_guild(int(settings.guild_id))
    if guild is None:
        return False
    try:
        thread = guild.get_thread(int(thread_id)) or await guild.fetch_channel(int(thread_id))
        member = guild.get_member(int(user_id)) or await guild.fetch_member(int(user_id))
    except (discord.HTTPException, ValueError):
        return False
    return bool(thread and member and thread.permissions_for(member).view_channel)


async def inbox(interaction):
    """Where a goal talks to its owner: their DM, whatever channel the command came from.
    Returns (channel, is_dm); the command's own channel when DMs are closed to the bot."""
    create = getattr(interaction.user, "create_dm", None)
    if create is None:
        return getattr(interaction, "channel", None), False
    try:
        dm = await create()
    except discord.HTTPException as exc:
        log.warning("goal dm unavailable user=%s kind=%s", interaction.user.id, type(exc).__name__)
        return getattr(interaction, "channel", None), False
    return dm, True


async def _tell_owner(interaction, text):
    """A message to the owner that does not depend on the interaction still being live."""
    channel, is_dm = await inbox(interaction)
    if not is_dm or channel is None:
        return
    with contextlib.suppress(discord.HTTPException):
        await channel.send(text, allowed_mentions=discord.AllowedMentions.none())


async def late_reply(interaction, text):
    """reply() after a long draft: the interaction may have expired (15 minutes), and the
    plan itself has already reached the owner's DM, so a lost confirmation is only logged."""
    try:
        await reply(interaction, text)
    except discord.HTTPException as exc:
        log.info("goal reply after the interaction expired kind=%s", type(exc).__name__)


async def _tell_origin(interaction, channel, text):
    """A one-line pointer in the command's channel when the real message went to a DM."""
    if getattr(channel, "id", None) == getattr(interaction.channel, "id", None):
        return
    with contextlib.suppress(Exception):
        await interaction.channel.send(text, allowed_mentions=discord.AllowedMentions.none())


async def post_plan(channel, author_id, item, state, assumptions=None, *, home=""):
    """The plan in the thread with the approve/revise pair while it is still a draft. `home`
    is the ticket thread the plan belongs to; the pair adopts into exactly that thread."""
    text = goal_planning.render(item, state, assumptions)
    planning = state.get("state") == GoalState.PLANNING
    questions = list(state.get("questions") or [])
    view = (
        PlanView(author_id, item, home=home, questions=questions, planning=planning)
        if planning or questions
        else None
    )
    posted = await send_pages(channel, text, view=view)
    if view is not None:
        view.message = posted
    return posted


async def propose(ctx, found, brief, interaction, *, existing, revise=False, reply_to=None):
    """Draft the plan (a revision of `existing` from the owner's feedback when `revise`),
    record it, and post it with the approval pair. `interaction` is where the plan is posted
    (a stand-in for a thread the command just made); `reply_to` is the real interaction, the
    only thing that can edit the command's deferred reply."""
    from .agent import _model

    item = found["id"]
    budget = settings.goal_plan_timeout
    minutes = max(1, round(budget / 60))
    span = f"{minutes} minute{'s' if minutes != 1 else ''}"
    # Thinking drafts take minutes: say so now, while the interaction can still be edited
    # (Discord lets a deferred reply be edited for 15 minutes only).
    with contextlib.suppress(discord.HTTPException, AttributeError):
        await reply(
            reply_to or interaction,
            f"Drafting a plan for {item}"
            + (" with thinking on" if settings.goal_plan_thinking else "")
            + f"; this can take a few minutes (at most {span}). The plan arrives in your DMs.",
        )
    try:
        # The model call runs under the caller's context: the inference credential
        # (inference_auth) and the egress watch read it, as they do inside a handled message.
        with bind(ctx):
            plan = await asyncio.wait_for(
                goal_planning.draft(
                    found,
                    brief,
                    _model(
                        thinking=settings.goal_plan_thinking,
                        max_tokens=settings.goal_plan_max_tokens,
                    ),
                    current=existing if revise else None,
                    outline_model=_model(
                        thinking=settings.goal_plan_thinking,
                        max_tokens=settings.goal_plan_outline_max_tokens,
                    ),
                ),
                timeout=budget,
            )
    except Exception as exc:  # noqa: BLE001 -- the model call is best effort
        log.warning(
            "goal_plan draft failed item=%s kind=%s: %s",
            item,
            type(exc).__name__,
            " ".join(str(exc).split())[:200],
        )
        if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
            message = (
                f"The plan for {item} was not finished within {span} and was "
                "stopped. Try again, or give a shorter brief."
            )
        elif type(exc).__name__ == "LengthFinishReasonError":
            message = (
                f"The plan for {item} ran past its length limit without finishing "
                "(a runaway generation, usually a one-off). Try again; if it repeats, "
                "give a shorter brief."
            )
        else:
            message = (
                f"The agent could not draft a plan for {item} right now; try again, or give "
                "a short brief."
            )
        # The interaction may have expired by now: the owner's DM always hears.
        await _tell_owner(interaction, message)
        raise ValueError(message) from exc
    if existing is None:
        body = {
            "action": "plan",
            "ticket_revision": found["revision"],
            "criteria": goal_planning.criteria(plan, item),
            "questions": plan.questions,
        }
    else:
        body = {
            "action": "replan",
            "revision": existing["revision"],
            "criteria": goal_planning.criteria(plan, item, existing),
            "questions": plan.questions,
        }
    state = (await vault(ctx, "POST", f"/work/{item}/goal", json=body)).json()
    channel, _ = await inbox(interaction)
    await post_plan(channel, interaction.user.id, item, state, plan.assumptions, home=ctx.thread_id)
    await _tell_origin(
        interaction,
        channel,
        goal_planning.render(item, state, plan.assumptions)
        + "\n\nAnswer the questions with the **Answer questions** button in your DMs (each "
        "comes prefilled with a recommendation), or reply here. Approve and Revise are there too.",
    )
    log.info(
        "goal_plan item=%s by=%s milestones=%d questions=%d revised=%s",
        item,
        ctx.google_email,
        len(plan.milestones),
        len(plan.questions),
        revise,
    )
    return state


async def adopt_plan(ctx, item, interaction, *, home: str = ""):
    """`planning` → `ready`, unattended: the bot then runs milestones in the ticket's thread
    on its own, as the adopter, until one needs them. `home` is the thread the plan was
    drafted in (from its buttons); it must still be attached to the ticket."""
    home = await goal_home(ctx, item, home or ctx.thread_id)
    current = (await vault(ctx, "GET", f"/work/{item}/goal")).json().get("goal")
    if current is None:
        raise ValueError(f"{item} has no plan yet; draft one with /goal plan item:{item}.")
    if current.get("state") != GoalState.PLANNING:
        raise ValueError(f"{item}'s plan is already {current.get('state')}; nothing to adopt.")
    state = (
        await vault(
            ctx,
            "POST",
            f"/work/{item}/goal",
            json={"action": "adopt", "revision": current["revision"], "unattended": True},
        )
    ).json()
    channel, is_dm = await inbox(interaction)
    goal_worker.register(item, str(interaction.user.id), home, str(channel.id) if is_dm else "")
    log.info(
        "goal_adopt item=%s by=%s unattended=True home=%s dm=%s",
        item,
        ctx.google_email,
        home,
        is_dm,
    )
    return state


async def goal_home(ctx, item, home: str) -> str:
    """The channel a goal's runs are admitted in: the ticket thread its plan was drafted in,
    checked against the store at adoption. Never the channel the button was pressed in (the
    DM has no guild member to admit) and never a thread someone attached since: the admission
    channel decides exec pre-approval, so only the drafting thread qualifies."""
    found = (await vault(ctx, "GET", f"/work/{item}")).json()
    threads = {str(t) for t in (found.get("threads") or []) if t}
    if not home or str(home) not in threads:
        raise ValueError(
            f"This plan's thread is no longer attached to {item}; run /goal plan again in the "
            "ticket's thread and approve the new plan there."
        )
    return str(home)


async def set_unattended(ctx, item, interaction, enabled):
    current = (await vault(ctx, "GET", f"/work/{item}/goal")).json().get("goal")
    if current is None or current.get("state") not in {GoalState.READY, GoalState.RUNNING}:
        raise ValueError(f"{item} has no adopted plan to {'resume' if enabled else 'pause'}.")
    state = (
        await vault(
            ctx,
            "POST",
            f"/work/{item}/goal",
            json={"action": "unattended", "revision": current["revision"], "enabled": enabled},
        )
    ).json()
    if enabled:
        channel, is_dm = await inbox(interaction)
        goal_worker.register(
            item,
            str(interaction.user.id),
            str(interaction.channel_id),
            str(channel.id) if is_dm else "",
        )
    else:
        goal_worker.forget(item)
    log.info("goal_unattended item=%s by=%s enabled=%s", item, ctx.google_email, enabled)
    return state


@goal_group.command(name="pause", description="Stop the bot's unattended runs on a plan")
@app_commands.describe(item=PICK_HINT)
async def goal_pause_cmd(interaction: discord.Interaction, item: str = ""):
    ctx = await identity(interaction)
    if not settings.goals_enabled or ticket_client.backend() != "control-plane":
        raise ValueError("Structured goals are not enabled on this ticket backend.")
    if not item:
        await offer_pick(interaction, ctx, "pause", _pause)
        return
    await _pause(interaction, ctx, ref(item))


async def _pause(interaction, ctx, item):
    await set_unattended(ctx, item, interaction, False)
    await reply(
        interaction,
        f"Paused unattended runs on {item}. Messages in its thread still work; "
        "`/goal start` resumes them.",
    )


# What a ticket opened for a plan is done by, until the approved plan's milestones say more.
PLAN_EXIT_CRITERIA = "The plan approved under /goal plan has every milestone settled."


async def open_ticket_here(ctx, interaction, brief):
    """A ticket for this thread, opened for the plan: the brief is its summary, else the
    thread's name. The agent's own ticket_open tool writes the same record."""
    name = str(getattr(getattr(interaction, "channel", None), "name", "") or "").strip()
    summary = " ".join(brief.split())[:300] or name[:300] or "Goal planned in this thread"
    if len(summary) < 3:
        summary = f"Goal: {summary}"
    payload = {
        "summary": summary,
        "exit_criteria": PLAN_EXIT_CRITERIA,
        "success_definition": "",
        "category": "feature",
        "constraints": [],
        "thread": ctx.thread_id,
        "hints": {},
    }
    found = (await vault(ctx, "POST", "/work", json=payload)).json()
    log.info("ticket_open_for_plan id=%s by=%s", found["id"], ctx.google_email)
    return {**found, "_opened_here": True}


async def ticket_here(ctx, item, *, open_for=None, brief=""):
    """The ticket `item` names, or this thread's; it must be attached to this thread. With
    `open_for` (the interaction) a thread without a ticket gets one opened for it."""
    if item:
        found = (await vault(ctx, "GET", f"/work/{ref(item)}")).json()
    else:
        items = (await vault(ctx, "GET", "/work", params={"thread": ctx.thread_id})).json()
        if not items and open_for is not None:
            items = [await open_ticket_here(ctx, open_for, brief)]
        if not items:
            raise ValueError(
                "This thread has no ticket. Give item:TKT-… or run /ticket attach first."
            )
        found = items[0]
    threads = found.get("threads") or ([found["thread"]] if found.get("thread") else [])
    if ctx.thread_id not in {str(t) for t in threads}:
        raise ValueError(
            f"Run this in a thread attached to {found['id']} (/ticket attach item:{found['id']}), "
            "so the plan can be discussed there."
        )
    return found


@goal_group.command(
    name="plan",
    description="Have the agent propose milestones and questions for a ticket, to discuss here",
)
@app_commands.describe(
    item="The ticket, e.g. TKT-0018; defaults to this thread's ticket",
    brief="Optional: anything the agent should know before proposing (scope, sources, deadline)",
)
async def goal_plan_cmd(interaction: discord.Interaction, item: str = "", brief: str = ""):
    ctx = await identity(interaction)
    if not settings.goals_enabled or ticket_client.backend() != "control-plane":
        raise ValueError("Structured goals are not enabled on this ticket backend.")
    kind = getattr(getattr(interaction, "channel", None), "type", None)
    if kind in (discord.ChannelType.private, discord.ChannelType.group):
        raise ValueError(
            "Run /goal plan in a server channel or thread. The goal's runs are admitted there "
            "and its thread is where you answer the plan's questions; the plan, its buttons "
            "and every run report still come to your DMs."
        )
    # A thread without a ticket gets one opened for the plan rather than a refusal.
    found = await ticket_here(ctx, item, open_for=None if item else interaction, brief=brief)
    opened = found.pop("_opened_here", False)
    made = None
    if kind == discord.ChannelType.text:
        # A channel, not a thread: the goal gets a thread of its own, and the ticket moves there.
        made = await thread_for(ctx, found, interaction)
        found = (
            await vault(ctx, "POST", f"/work/{found['id']}/attach", json={"thread": str(made.id)})
        ).json()
        ctx = dataclasses.replace(ctx, thread_id=str(made.id))
    if found["status"] == "done":
        raise ValueError("Use /ticket reopen first; a closed ticket is not planned.")
    item = found["id"]
    existing = (await vault(ctx, "GET", f"/work/{item}/goal")).json().get("goal")
    if existing is not None and existing.get("state") == GoalState.RUNNING:
        raise ValueError(f"{item} has a run in progress; wait for it to finish, then re-plan.")
    # The plan is posted where the ticket now lives (the new thread, when one was made); the
    # reply still goes through the real interaction, which alone can edit its response.
    origin = interaction
    if made is not None:
        origin = SimpleNamespace(
            user=interaction.user, channel_id=made.id, channel=made, guild=interaction.guild
        )
    await propose(
        ctx,
        found,
        brief,
        origin,
        existing=existing,
        revise=bool(brief.strip() and existing),
        reply_to=interaction,
    )
    where = f"Opened {item} and posted" if opened else "Posted"
    place = f"in its new thread <#{made.id}>" if made is not None else "in this thread"
    await late_reply(
        interaction, f"{where} a proposed plan for {item} {place}; the buttons are in your DMs."
    )


async def thread_for(ctx, found, interaction):
    """A public thread off this channel for the goal, named after the ticket."""
    name = " ".join(f"{found['id']} · {found.get('summary', '')}".split())[:100]
    made = await interaction.channel.create_thread(
        name=name, type=discord.ChannelType.public_thread, reason=f"goal plan {found['id']}"
    )
    log.info("goal_thread item=%s thread=%s by=%s", found["id"], made.id, ctx.google_email)
    return made


@goal_group.command(
    name="start",
    description="Resume a paused plan, or activate a goal on a ticket without one",
)
@app_commands.describe(
    item=PICK_HINT,
    done_when="Optional completion criterion (max 500 characters); defaults to the ticket's",
    unmetered="No cumulative goal spending limit (default true); tool approvals still apply",
)
async def goal_start_cmd(
    interaction: discord.Interaction, item: str = "", done_when: str = "", unmetered: bool = True
):
    ctx = await identity(interaction)
    if not settings.goals_enabled or ticket_client.backend() != "control-plane":
        raise ValueError("Structured goals are not enabled on this ticket backend.")
    if ctx.private_research:
        raise ValueError(
            "Run /goal start in the ticket's thread in the server: that thread is where its "
            "runs are admitted. The plan, its buttons and run reports still come to this DM."
        )
    if not item:
        if done_when:
            raise ValueError("Name the ticket (item:) when giving done_when.")

        async def start(interaction, ctx, picked):
            await _start(interaction, ctx, picked, "", unmetered)

        await offer_pick(interaction, ctx, "start", start)
        return
    await _start(interaction, ctx, ref(item), done_when, unmetered)


async def _start(interaction, ctx, item, done_when, unmetered):
    found = (await vault(ctx, "GET", f"/work/{item}")).json()
    if found["status"] != "open":
        raise ValueError("Use /ticket reopen first; goal start does not reopen tickets.")
    existing = (await vault(ctx, "GET", f"/work/{item}/goal")).json().get("goal")
    if existing is not None and existing.get("state") == GoalState.PLANNING:
        raise ValueError(
            f"{item} has a proposed plan: approve or revise it with the buttons under the plan "
            f"in your DMs (/goal status item:{item} brings them back)."
        )
    if (
        existing is not None
        and existing.get("state") in {GoalState.READY, GoalState.RUNNING}
        and not existing.get("unattended")
        and not done_when
    ):
        ctx = await confirm(
            interaction, ctx, f"Resume unattended milestone runs on {item} in this thread?"
        )
        if ctx is None:
            return
        await ticket_here(ctx, item)
        await set_unattended(ctx, item, interaction, True)
        await reply(interaction, f"Resumed unattended runs on {item}.", view=None)
        return
    if existing is not None:
        if unmetered and existing.get("budgeted", True) and not done_when:
            ctx = await confirm(
                interaction,
                ctx,
                f"Remove cumulative spending limits for {item}'s existing goal? Criteria, history and tool approvals stay unchanged.",
            )
            if ctx is None:
                return
            await vault(
                ctx,
                "POST",
                f"/work/{item}/goal",
                json={
                    "action": "remove_budget",
                    "revision": existing["revision"],
                },
            )
            result = (await vault(ctx, "GET", f"/work/{item}/goal")).json()
            await reply_pages(interaction, goal_status(item, result), view=None)
            return
        raise ValueError(
            f"{item} already has a goal. Use /goal status; no history or limits were reset."
        )
    criterion = (done_when or found.get("exit_criteria", "")).strip()
    if not 3 <= len(criterion) <= 500:
        raise ValueError("Provide done_when with 3–500 characters describing checkable completion.")
    ctx = await confirm(
        interaction,
        ctx,
        f"Activate goal for {item}: {escape(found['summary'])[:300]}?\n"
        f"Done when: {escape(criterion)}\n"
        + (
            "Unmetered goal spending."
            if unmetered
            else "Limit: 128 calls / 2400 seconds reserved cumulatively."
        )
        + " Human review required. Manual continuation; tool approvals stay separate.",
    )
    if ctx is None:
        return
    created = False
    try:
        state = (
            await vault(
                ctx,
                "POST",
                f"/work/{item}/goal",
                json={
                    "action": "create",
                    "ticket_revision": found["revision"],
                    "criteria": [{"kind": "human", "description": criterion}],
                    "max_calls": 128,
                    "max_seconds": 2400,
                },
            )
        ).json()
        created = True
        if unmetered:
            await vault(
                ctx,
                "POST",
                f"/work/{item}/goal",
                json={
                    "action": "remove_budget",
                    "revision": state["revision"],
                },
            )
        result = (await vault(ctx, "GET", f"/work/{item}/goal")).json()
    except Exception as exc:
        raise ValueError(
            f"{'Goal created, but setup/readback did not finish' if created else 'Goal creation could not be confirmed'}. "
            f"Check /goal status item:{item} before retrying. No tool approval was granted."
        ) from exc
    await reply_pages(interaction, goal_status(item, result), view=None)


def escape(value):
    return discord.utils.escape_markdown(str(value))


def ref(value):
    """`TKT-0013`, `tkt-13`, `WI-0012` or `wi-12` → the canonical id.

    A bare number is refused: with two prefixes in use it could name either ticket.
    """
    found = tools.ticket_ref(value)
    if found is None:
        raise ValueError("Give a ticket id like TKT-0013 (older tickets: WI-0012).")
    return found


async def reply_pages(interaction, text, **kwargs):
    """reply() over as many messages as the text needs: the first edits the deferred reply,
    the rest are ephemeral follow-ups, and a `view` goes under the last one."""
    parts = goal_planning.pages(str(text))
    if len(parts) == 1:
        await reply(interaction, parts[0], **kwargs)
        return
    view = kwargs.pop("view", None)
    await reply(interaction, parts[0], view=None, **kwargs)
    for i, part in enumerate(parts[1:], 2):
        last = i == len(parts)
        await interaction.followup.send(
            part,
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
            **({"view": view} if last and view is not None else {}),
        )


async def send_pages(channel, text, *, view=None):
    """channel.send over as many messages as the text needs; the view under the last. Returns
    the last message, the one a view belongs to."""
    posted = None
    parts = goal_planning.pages(str(text))
    for i, part in enumerate(parts, 1):
        last = i == len(parts)
        posted = await channel.send(
            part,
            allowed_mentions=discord.AllowedMentions.none(),
            **({"view": view} if last and view is not None else {}),
        )
    return posted


async def vault(ctx, method, path, **kwargs):
    """One work-item call, against whichever store is configured, under the caller's task
    grant; refusals become readable errors."""
    with bind(ctx):
        response = await ticket_client.request(method, path, **kwargs)
    if response.status_code >= 400:
        raise ValueError(f"Refused ({response.status_code}): {tools.vault_detail(response)}")
    return response


def line(item):
    proposed = " · close proposed" if item.get("close_proposed_at") else ""
    return (
        f"`{item.get('id')}` · **{item.get('status')}**{proposed} · "
        f"{escape(item.get('summary', ''))[:120]} · {escape(item.get('requester', ''))}"
    )


def show(item):
    parts = [
        f"**{item.get('id')}** · {item.get('status')} · owner {escape(item.get('requester', ''))}",
        f"**Goal:** {escape(item.get('summary', ''))}",
        f"**Done when:** {escape(item.get('exit_criteria', ''))}",
    ]
    if item.get("constraints"):
        parts.append("**Constraints:** " + escape("; ".join(item["constraints"])))
    threads = item.get("threads") or ([item["thread"]] if item.get("thread") else [])
    if threads:
        parts.append("**Threads:** " + escape(", ".join(str(t) for t in threads[:8])))
    blockers = item.get("blockers") or []
    if blockers:
        parts.append(
            "**Open blockers:**\n" + "\n".join("• " + escape(b)[:300] for b in blockers[:5])
        )
    if item.get("context"):
        # The same context pack the agent starts each turn from.
        parts.append("**What the agent sees:**\n" + escape(item["context"])[:1200])
    else:
        parts.append("**Last handoff:**\n" + escape(item.get("checkpoint") or "none recorded"))
        notes = item.get("recent_notes") or []
        if notes:
            parts.append(
                "**Recent notes (newest first):**\n"
                + "\n".join("• " + escape(n)[:300] for n in notes[:3])
            )
    if item.get("close_proposal"):
        parts.append("**Close proposed:**\n" + escape(item["close_proposal"])[:600])
    return "\n".join(parts)


@ticket_group.command(name="list", description="List tickets")
@app_commands.choices(
    status=[app_commands.Choice(name=n, value=n) for n in ("open", "proposed", "all")]
)
async def list_cmd(interaction: discord.Interaction, status: str = "open"):
    ctx = await identity(interaction)
    response = await vault(ctx, "GET", "/work", params={"status": status, "limit": 20})
    items = response.json()
    if not items:
        await reply(interaction, f"No {status} tickets.")
        return
    total = response.headers.get("x-total-count", str(len(items)))
    await reply(
        interaction,
        f"{total} {status} ticket(s), newest first:\n" + "\n".join(line(i) for i in items),
    )


@ticket_group.command(name="show", description="Show a ticket's goal, state and history")
@app_commands.describe(item=PICK_HINT)
async def show_cmd(interaction: discord.Interaction, item: str = ""):
    ctx = await identity(interaction)
    if not item:
        await offer_pick(interaction, ctx, "show", _show)
        return
    await _show(interaction, ctx, ref(item))


async def _show(interaction, ctx, item):
    found = (await vault(ctx, "GET", f"/work/{item}")).json()
    await reply_pages(interaction, show(found))


@ticket_group.command(name="close", description="Close a ticket (its owner or an admin)")
@app_commands.describe(item=PICK_HINT, reason="Optional: why it is done")
async def close_cmd(interaction: discord.Interaction, item: str = "", reason: str = ""):
    ctx = await identity(interaction)

    async def run(interaction, ctx, picked):
        await _close(interaction, ctx, picked, reason)

    if not item:
        await offer_pick(interaction, ctx, "close", run)
        return
    await _close(interaction, ctx, ref(item), reason)


async def _close(interaction, ctx, item, reason):
    found = (await vault(ctx, "GET", f"/work/{item}")).json()
    if found.get("status") == "done":
        raise ValueError(f"{found['id']} is already closed.")
    proposal = found.get("close_proposal") or "No close proposal; closing on your judgement."
    ctx = await confirm(
        interaction,
        ctx,
        f"Close {found['id']}: {escape(found.get('summary', ''))}?\n"
        f"Done when: {escape(found.get('exit_criteria', ''))}\n{escape(proposal)[:700]}",
    )
    if ctx is None:
        return
    closed = (
        await vault(
            ctx, "POST", f"/work/{found['id']}/close", json={"commits": [], "reason": reason[:500]}
        )
    ).json()
    log.info("ticket_close id=%s by=%s", closed["id"], ctx.google_email)
    await reply(interaction, f"Closed {closed['id']}.", view=None)


@ticket_group.command(name="reopen", description="Resume a blocked or closed ticket")
@app_commands.describe(
    reason="Why it needs more work",
    item="The ticket, e.g. TKT-0018; leave empty to pick one of your blocked or closed tickets",
)
async def reopen_cmd(interaction: discord.Interaction, reason: str, item: str = ""):
    ctx = await identity(interaction)
    if len(reason.strip()) < 3:
        raise ValueError("Give a reason of at least 3 characters.")

    async def run(interaction, ctx, picked):
        await _reopen(interaction, ctx, picked, reason)

    if not item:
        await offer_pick(interaction, ctx, "reopen", run, ("blocked", "done"))
        return
    await _reopen(interaction, ctx, ref(item), reason)


async def _reopen(interaction, ctx, item, reason):
    found = (await vault(ctx, "GET", f"/work/{item}")).json()
    if found.get("status") not in {"blocked", "done"}:
        raise ValueError(f"{found['id']} is already open; send a message to continue it.")
    ctx = await confirm(
        interaction, ctx, f"Reopen {found['id']}: {escape(found.get('summary', ''))}?"
    )
    if ctx is None:
        return
    reopened = (
        await vault(ctx, "POST", f"/work/{found['id']}/reopen", json={"reason": reason[:500]})
    ).json()
    log.info("ticket_reopen id=%s by=%s", reopened["id"], ctx.google_email)
    await reply(
        interaction,
        f"Reopened {reopened['id']}. Send a message in its attached thread to continue. "
        "Tool approvals and execution history are unchanged.",
        view=None,
    )


MESSAGE_LIMIT = 1900


def search_lines(query, hits, notes):
    """One Discord message: each ticket once, with how it matched and its best snippet."""
    lines = [f"Tickets matching {escape(query)} (best first):"]
    tail = [escape(n) for n in notes]
    for h in hits:
        entry = (
            f"`{h.get('ref')}` · **{h.get('status', '')}** · "
            f"{escape(h.get('summary', ''))[:100]} · _{h.get('matched')}_\n"
            f"> {escape(h.get('snippet', ''))[:220]}"
        )
        if len("\n".join([*lines, entry, *tail])) > MESSAGE_LIMIT:
            break
        lines.append(entry)
    return "\n".join([*lines, *tail])


def _milestone_title(criterion, n):
    text = " ".join(str(criterion.get("description") or criterion.get("note") or "").split())
    return f"{n} ({text[:60]}{'…' if len(text) > 60 else ''})" if text else str(n)


def goal_change(goal, before=None):
    """A goal_state event as what it changed: the goal's state, milestones that moved, the
    run lease, receipts and questions; against `before` (the previous goal_state), else the
    goal as it stands. The event holds the whole goal, which as JSON says nothing at 200
    characters."""
    if not isinstance(goal, dict):
        return "goal saved"
    criteria = goal.get("criteria") or []
    status = [str(c.get("status") or "pending") for c in criteria]
    done = sum(s in ("done", "skipped") for s in status)
    parts = []
    if before is None:
        parts.append(f"goal {goal.get('state', '?')} · {done}/{len(criteria)} milestones settled")
        active = [i for i, s in enumerate(status) if s == "active"]
        if active:
            parts.append(
                "working on milestone " + _milestone_title(criteria[active[0]], active[0] + 1)
            )
        return " · ".join(parts)
    was = [str(c.get("status") or "pending") for c in before.get("criteria") or []]
    if before.get("state") != goal.get("state"):
        parts.append(f"goal {before.get('state', '?')} → {goal.get('state', '?')}")
    for i, s in enumerate(status):
        if i < len(was) and was[i] != s:
            parts.append(f"milestone {_milestone_title(criteria[i], i + 1)} {was[i]} → {s}")
    if len(status) != len(was):
        parts.append(f"plan now has {len(status)} milestones (was {len(was)})")
    if bool(before.get("lease")) != bool(goal.get("lease")):
        parts.append("run started" if goal.get("lease") else "run ended")
    for key, noun in (
        ("receipts", "tool receipt"),
        ("questions", "question"),
        ("wakeups", "wakeup"),
    ):
        a, b = len(before.get(key) or []), len(goal.get(key) or [])
        if b != a:
            parts.append(f"{b - a:+d} {noun}{'s' if abs(b - a) != 1 else ''}")
    if not parts:
        return f"goal saved, nothing visible changed ({done}/{len(criteria)} settled)"
    return " · ".join(parts) + f" · {done}/{len(criteria)} settled"


def _event_line(event, text):
    actor = str(event.get("actor") or "")
    who = actor.split("@", 1)[0] if "@" in actor else actor
    return (
        f"`#{event.get('seq')}` {str(event.get('at', ''))[:16].replace('T', ' ')} "
        f"**{event.get('kind', '')}**{' · ' + escape(who) if who else ''}: {escape(text)}"
    )


def history_lines(ticket_id, events, before):
    """Newest first within one Discord message: a goal_state event as what it changed since
    the previous one, repeats folded into one line, other events at full length."""
    header = f"**{ticket_id}** history" + (f" before #{before}" if before else "") + ":"
    lines = [header]
    rendered = []  # (event, text), oldest first
    previous_goal = None
    for event in sorted(events, key=lambda e: e.get("seq", 0)):
        if event.get("kind") == "goal_state":
            goal = event.get("payload")
            text = goal_change(goal, previous_goal)
            previous_goal = goal if isinstance(goal, dict) else previous_goal
        else:
            text = tools._event_text(event)
        if (
            rendered
            and rendered[-1][0].get("kind") == event.get("kind") == "goal_state"
            and "nothing visible changed" in text
        ):
            rendered[-1][2] += 1  # a save that changed nothing folds into the one before it
            continue
        rendered.append([event, text, 1])
    shown_last = None
    truncated = False
    for event, text, count in reversed(rendered):
        entry = _event_line(event, text[:420] + ("…" if len(text) > 420 else ""))
        if count > 1:
            entry += f" (+{count - 1} unchanged save{'s' if count > 2 else ''})"
        if len("\n".join([*lines, entry])) > MESSAGE_LIMIT - 80:
            truncated = True
            break
        lines.append(entry)
        shown_last = event.get("seq")
    if not events:
        lines.append("(no events)")
    elif (truncated or len(events) >= 20) and shown_last and shown_last > 1:
        lines.append(f"Older: `/ticket history {ticket_id} before:{shown_last}`")
    return "\n".join(lines)


@ticket_group.command(name="search", description="Search tickets by meaning and by words")
@app_commands.describe(query="What the work was about")
async def search_cmd(interaction: discord.Interaction, query: str):
    ctx = await identity(interaction)
    if not query.strip():
        raise ValueError("Give some words to search for.")
    with bind(ctx):
        try:
            hits, notes = await tools.ticket_hybrid_search(query)
        except RuntimeError:
            raise ValueError("Ticket search is unavailable right now; try again shortly.") from None
    if not hits:
        await reply(interaction, f"No ticket matches {escape(query)}.")
        return
    await reply(interaction, search_lines(query, hits, notes))


@ticket_group.command(name="history", description="Page through a ticket's full history")
@app_commands.describe(item=PICK_HINT, before="Show events before this number")
async def history_cmd(interaction: discord.Interaction, item: str = "", before: int | None = None):
    ctx = await identity(interaction)
    if before is not None and before < 1:
        raise ValueError("before must be a positive event number.")

    async def run(interaction, ctx, picked):
        await _history(interaction, ctx, picked, before)

    if not item:
        await offer_pick(interaction, ctx, "page through", run, ("open", "blocked", "done"))
        return
    await _history(interaction, ctx, ref(item), before)


async def _history(interaction, ctx, target, before):
    found = (await vault(ctx, "GET", f"/work/{target}")).json()
    cursor = before
    if cursor is None:
        latest = found.get("last_event_seq")
        cursor = int(latest) + 1 if isinstance(latest, int) and latest > 0 else 2_147_483_647
    page = (
        await vault(ctx, "GET", f"/work/{target}/events", params={"before": cursor, "limit": 20})
    ).json()
    await reply(interaction, history_lines(found["id"], page.get("events") or [], before))


@ticket_group.command(name="attach", description="Continue a ticket in this thread")
@app_commands.describe(item=PICK_HINT)
async def attach_cmd(interaction: discord.Interaction, item: str = ""):
    ctx = await identity(interaction)
    if ctx.private_research or isinstance(getattr(interaction, "channel", None), discord.DMChannel):
        raise ValueError("Run /ticket attach in the server thread that should continue the ticket.")
    if not item:
        await offer_pick(interaction, ctx, "continue here", _attach)
        return
    await _attach(interaction, ctx, ref(item))


async def _attach(interaction, ctx, item):
    found = (await vault(ctx, "GET", f"/work/{item}")).json()
    thread = str(interaction.channel_id)
    ctx = await confirm(
        interaction,
        ctx,
        f"Continue {found['id']} ({escape(found.get('summary', ''))}) in this thread? "
        "The agent here will start from its last handoff.",
    )
    if ctx is None:
        return
    attached = (
        await vault(ctx, "POST", f"/work/{found['id']}/attach", json={"thread": thread})
    ).json()
    log.info("ticket_attach id=%s by=%s", attached["id"], ctx.google_email)
    await reply(interaction, f"This thread now continues {attached['id']}.", view=None)


async def on_error(interaction, exc):
    original = getattr(exc, "original", exc)
    from .bot import Denied

    if isinstance(original, (ValueError, PermissionError, Denied)):
        message = str(original) or "Access refused."
    else:
        message = "The work-item request could not complete; nothing further was done."
    log.warning(
        "ticket_command failed kind=%s: %s",
        type(original).__name__,
        " ".join(str(original).split())[:200],
    )
    if interaction.response.is_done():
        await reply(interaction, message, view=None)
    else:
        await interaction.response.send_message(
            message, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
        )


ticket_group.on_error = on_error
goal_group.on_error = on_error


def install(bot):
    bot.tree.add_command(ticket_group)
    bot.tree.add_command(goal_group)
