"""Owner-facing resource commands; every call uses the agent's authenticated catalog path."""

import json
import logging
import uuid

import discord
from discord import app_commands

from .command_policy import tiered

from . import operation_watch, resource_tools
from .context import bind
from .data_commands import identity, reply

log = logging.getLogger("discord-bot.resources")
group = tiered("operator")(
    app_commands.Group(
        name="resources", description="Owned graphs, collections, sharing and tracked operations"
    )
)
KINDS = ("graph", "collection", "database")
ROLES = ("reader", "writer")
UNAVAILABLE = "This capability is not available in this deployment yet."


def backend(name):
    """Resolve a catalog operation; a missing backend degrades to a clear reply, never a crash."""
    operation = getattr(resource_tools, name, None)
    if operation is None:
        raise ValueError(UNAVAILABLE)
    return operation


def parse(text):
    """Catalog helpers return JSON for the agent; refusals arrive as plain text."""
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        raise ValueError(str(text)[:600]) from None


def identifier(value, what):
    try:
        return str(uuid.UUID(str(value).strip()))
    except ValueError:
        raise ValueError(f"Provide a valid {what} UUID.") from None


def escape(value):
    return discord.utils.escape_markdown(str(value))


def summary(resource):
    name = escape(resource.get("name", ""))
    line = (
        f"`{resource.get('id', '')}` · **{name}** · {resource.get('kind', '?')} · "
        f"state **{resource.get('state', '?')}** · revision {resource.get('revision', '?')}"
    )
    if resource.get("kind") == "database":
        details = resource.get("backend") or resource.get("details") or {}
        if isinstance(details, dict):
            parts = [
                f"{key} {escape(details[key])}"
                for key in ("size_bytes", "roles", "backups")
                if key in details
            ]
            if parts:
                line += "\n" + " · ".join(parts)
    return line


async def catalog(ctx, operation, *args, **kwargs):
    with bind(ctx):
        return parse(await backend(operation)(*args, **kwargs))


async def principal_of(interaction, member):
    from .bot import bot

    binding = await bot.link.resolve_profile(str(member.id))
    if not binding or not binding.get("principal_id"):
        raise ValueError("That member must link a Google identity with /login first.")
    return str(uuid.UUID(binding["principal_id"]))


async def confirm(interaction, ctx, text):
    """Reuse the agent approval card; a click never outlives a fresh identity check."""
    from .bot import ApprovalView

    view = ApprovalView(
        interaction.user.id,
        timeout=180,
        rid=ctx.request_id,
        email=ctx.google_email,
        thread_id=ctx.thread_id,
    )
    await reply(interaction, "🔐 " + text, view=view)
    view.message = await interaction.original_response()
    await view.wait()
    if view.result is not True:
        await reply(interaction, "Not approved; no action taken.", view=None)
        return None
    refreshed = await identity(interaction, acknowledge=False)
    if refreshed.google_email != ctx.google_email:
        raise PermissionError("Identity changed since preview; request a new approval.")
    log.info("resource_approval rid=%s outcome=grant", ctx.request_id)
    return refreshed


@group.command(name="list", description="List resources you own or were granted")
async def list_cmd(interaction: discord.Interaction):
    ctx = await identity(interaction)
    rows = await catalog(ctx, "listing")
    items = rows.get("resources", rows) if isinstance(rows, dict) else rows
    if not items:
        await reply(interaction, "No resources are visible to you.")
        return
    await reply(interaction, "\n".join(summary(r) for r in items[:25]))


@group.command(
    name="create", description="Create an owned graph, collection or database (operators)"
)
@app_commands.describe(kind="Resource kind", name="Display name")
@app_commands.choices(kind=[app_commands.Choice(name=k, value=k) for k in KINDS])
async def create_cmd(interaction: discord.Interaction, kind: str, name: str):
    name = name.strip()
    if kind not in KINDS or not 1 <= len(name) <= 64:
        raise ValueError("Choose a supported kind and a name of at most 64 characters.")
    ctx = await identity(interaction)
    ctx = await confirm(interaction, ctx, f"Create a new {kind} named **{escape(name)}**?")
    if ctx is None:
        return
    result = await catalog(ctx, "create", kind, name, uuid.uuid4().hex)
    operation_watch.record(
        json.dumps(result),
        tool="resource_create",
        thread_id=str(interaction.channel_id),
        email=ctx.google_email,
    )
    # The control plane answers {resource, operation}; the card summarises the resource.
    resource = result.get("resource", result) if isinstance(result, dict) else {}
    await reply(interaction, "Provisioning started.\n" + summary(resource), view=None)


def _operation_option(op):
    return discord.SelectOption(
        label=f"{_plain(op.get('action', '?'), 20)} · {_plain(op.get('state', '?'), 20)} · {str(op.get('id', ''))[:8]}"[
            :100
        ],
        value=str(op.get("id", ""))[:100],
        description=f"revision {_count(op.get('revision'))}"[:100],
    )


RUNNING = ("requested", "running")


class InspectView(discord.ui.View):
    """The resource card: refresh it, pick one of its operations, read or cancel it."""

    def __init__(self, author_id, resource_id, operations):
        super().__init__(timeout=300)
        self.author_id = author_id
        self.resource_id = resource_id
        self.operations = {}
        self.selected = None
        self._load(operations)

    def _load(self, operations):
        self.operations = {
            str(op["id"]): op for op in operations if isinstance(op, dict) and op.get("id")
        }
        options = [_operation_option(op) for op in list(self.operations.values())[:25]]
        self.pick.options = options or [discord.SelectOption(label="No operations yet", value="-")]
        self.pick.disabled = not options
        if self.selected not in self.operations:
            self.selected = None
        self._sync()

    def _sync(self):
        op = self.operations.get(self.selected)
        self.status.disabled = op is None
        self.cancel.disabled = op is None or op.get("state") not in RUNNING

    async def interaction_check(self, interaction):
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can use this.", ephemeral=True
            )
            return False
        return True

    async def _refresh(self, ctx):
        resource = await catalog(ctx, "status", self.resource_id)
        listed = await catalog(ctx, "operations", self.resource_id)
        ops = listed.get("operations", []) if isinstance(listed, dict) else []
        self._load(ops)
        return resource, ops

    @discord.ui.select(placeholder="Choose an operation", min_values=1, max_values=1)
    async def pick(self, interaction, select):
        self.selected = select.values[0]
        self._sync()
        op = self.operations.get(self.selected)
        await interaction.response.edit_message(
            content=_operation_text(op, self.selected) if op else "Choose an operation.", view=self
        )

    @discord.ui.button(label="Refresh", style=discord.ButtonStyle.secondary, emoji="🔄")
    async def refresh(self, interaction, _button):
        await interaction.response.defer()
        ctx = await identity(interaction, acknowledge=False)
        resource, ops = await self._refresh(ctx)
        await interaction.edit_original_response(content=_inspect_text(resource, ops), view=self)

    @discord.ui.button(label="Status", style=discord.ButtonStyle.primary, emoji="🔎", disabled=True)
    async def status(self, interaction, _button):
        await interaction.response.defer()
        ctx = await identity(interaction, acknowledge=False)
        op = await catalog(ctx, "status", self.resource_id, self.selected)
        self.operations[self.selected] = (
            op if isinstance(op, dict) else self.operations[self.selected]
        )
        self._sync()
        await interaction.edit_original_response(
            content=_operation_text(op, self.selected), view=self
        )

    @discord.ui.button(
        label="Cancel operation", style=discord.ButtonStyle.danger, emoji="⏹️", disabled=True
    )
    async def cancel(self, interaction, _button):
        await interaction.response.defer()
        ctx = await identity(interaction, acknowledge=False)
        result = await catalog(ctx, "operation_cancel", self.resource_id, self.selected)
        operation_watch.record(
            json.dumps(result),
            tool="operation_cancel",
            thread_id=str(interaction.channel_id),
            email=ctx.google_email,
        )
        resource, ops = await self._refresh(ctx)
        await interaction.edit_original_response(
            content=_inspect_text(resource, ops)
            + f"\n\nCancel requested for `{self.selected[:8]}…`; a running backend step "
            "finishes its current checkpoint before stopping.",
            view=self,
        )

    async def on_error(self, interaction, exc, item):
        await error(interaction, exc)


def _operation_text(op, fallback_id=""):
    """An operation as its owner-visible facts only: never its arguments (someone's query)
    or its result body (that query's output), which inspect permission does not cover."""
    if not isinstance(op, dict):
        return f"Operation `{fallback_id}`: no details."
    line = (
        f"Operation `{_plain(op.get('id', fallback_id), 40)}` · **{_plain(op.get('state', '?'), 30)}** · "
        f"{_plain(op.get('action', ''), 30)} · revision {_count(op.get('revision'))}"
    )
    result = op.get("result")
    if isinstance(result, dict) and result.get("error"):
        line += f"\nerror: `{_plain(result['error'], 120)}`"
    return line


def _inspect_text(result, operations=None):
    """The resource's public facts: summary line plus its operations by id and state."""
    lines = [summary(result)]
    if isinstance(result, dict):
        if result.get("owner"):
            lines.append(f"owner `{_plain(result['owner'], 40)}`")
        if result.get("protected"):
            lines.append("protected: infrastructure-owned")
    ops = (
        operations
        if operations is not None
        else (result.get("operations") if isinstance(result, dict) else None)
    )
    if isinstance(ops, list) and ops:
        lines.append("operations (newest first):")
        lines += [
            f"  `{str(o.get('id', '?'))[:8]}…` {_plain(o.get('action', ''), 20)} "
            f"**{_plain(o.get('state', '?'), 20)}**"
            for o in ops[:10]
            if isinstance(o, dict)
        ]
    return "\n".join(lines)[:1900]


@group.command(
    name="inspect", description="A resource's state and revision, with operation buttons"
)
async def inspect_cmd(interaction: discord.Interaction, resource_id: str):
    resource_id = identifier(resource_id, "resource")
    ctx = await identity(interaction)
    result = await catalog(ctx, "status", resource_id)
    try:
        listed = await catalog(ctx, "operations", resource_id)
        ops = listed.get("operations", []) if isinstance(listed, dict) else []
    except ValueError:
        ops = []
    await reply(
        interaction,
        _inspect_text(result, ops),
        view=InspectView(interaction.user.id, resource_id, ops),
    )


@group.command(name="permissions", description="List who can use a resource you own")
async def permissions_cmd(interaction: discord.Interaction, resource_id: str):
    resource_id = identifier(resource_id, "resource")
    ctx = await identity(interaction)
    rows = await catalog(ctx, "resource_permissions", resource_id)
    items = rows.get("permissions", rows) if isinstance(rows, dict) else rows
    if not items:
        await reply(interaction, "Only the owner can use this resource.")
        return
    await reply(
        interaction,
        "\n".join(f"`{r.get('principal_id', '?')}` · {r.get('role', '?')}" for r in items[:50]),
    )


@group.command(name="share", description="Grant a linked member reader or writer access")
@app_commands.describe(member="Linked Discord member", role="Role to grant")
@app_commands.choices(role=[app_commands.Choice(name=r, value=r) for r in ROLES])
async def share_cmd(
    interaction: discord.Interaction, resource_id: str, member: discord.Member, role: str
):
    resource_id = identifier(resource_id, "resource")
    if role not in ROLES:
        raise ValueError("Grant reader or writer.")
    ctx = await identity(interaction)
    principal = await principal_of(interaction, member)
    current = await catalog(ctx, "status", resource_id)
    ctx = await confirm(
        interaction,
        ctx,
        f"Grant **{role}** on {summary(current)} to {member.mention}? Their global tier still caps what the grant allows.",
    )
    if ctx is None:
        return
    await catalog(ctx, "resource_share", resource_id, principal, role, current["revision"])
    await reply(interaction, f"Granted {role} to {member.mention}.", view=None)


@group.command(name="unshare", description="Revoke a member's access to a resource")
async def unshare_cmd(interaction: discord.Interaction, resource_id: str, member: discord.Member):
    resource_id = identifier(resource_id, "resource")
    ctx = await identity(interaction)
    principal = await principal_of(interaction, member)
    current = await catalog(ctx, "status", resource_id)
    await catalog(ctx, "resource_unshare", resource_id, principal, current["revision"])
    await reply(interaction, f"Revoked access for {member.mention}.")


@group.command(
    name="delete",
    description="Purge an owned resource; re-enter the current revision to confirm",
)
@app_commands.describe(revision="Current revision shown by a first run without it")
async def delete_cmd(interaction: discord.Interaction, resource_id: str, revision: int = 0):
    resource_id = identifier(resource_id, "resource")
    ctx = await identity(interaction)
    current = await catalog(ctx, "status", resource_id)
    if revision < 1:
        await reply(
            interaction,
            summary(current)
            + f"\nTo purge it, run `/resources delete resource_id:{resource_id} revision:{current['revision']}`.",
        )
        return
    if revision != current.get("revision"):
        raise ValueError(
            f"Revision {revision} is stale; the resource is now at revision {current.get('revision')}."
        )
    ctx = await confirm(
        interaction,
        ctx,
        f"Permanently delete {summary(current)}? Access is revoked, work is cancelled and storage is purged.",
    )
    if ctx is None:
        return
    result = await catalog(ctx, "purge", resource_id, revision, uuid.uuid4().hex)
    operation_watch.record(
        json.dumps(result),
        tool="resource_purge",
        thread_id=str(interaction.channel_id),
        email=ctx.google_email,
    )
    operation = result.get("operation", result) if isinstance(result, dict) else {}
    await reply(interaction, "Deletion recorded.\n" + _operation_text(operation), view=None)


_HEX64 = frozenset("0123456789abcdef")


def _digest_of(status):
    """The plan digest, or '?' unless it is exactly 64 lowercase hex characters."""
    value = str(status.get("digest", "")).lower()
    return value if len(value) == 64 and set(value) <= _HEX64 else "?"


def _count(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _plain(value, limit=80):
    """Text for a card or a menu: markdown escaped, control characters dropped, bounded."""
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return escape(text)[:limit]


def _plan_card(status, plan_id, resource_id):
    """What the server holds for a plan. Every field a plan author chose (source names,
    sessions, labels) is escaped: the card is what the approver reads before deciding."""
    plan = status.get("plan") or {}
    destination = status.get("destination") or {}
    sources = plan.get("sources") or []
    expected = plan.get("expected") or {}
    target = plan.get("target") or {}
    kind, shape = next(iter(target.items()), ("?", {}))
    if kind == "graph" and isinstance(shape, dict):
        nodes = ", ".join(_plain(n.get("label", "?"), 40) for n in shape.get("nodes", []))
        rels = ", ".join(_plain(r.get("type", "?"), 40) for r in shape.get("relationships", []))
        mapping = f"graph nodes [{nodes}]" + (f" relationships [{rels}]" if rels else "")
    elif kind == "database" and isinstance(shape, dict):
        mapping = f"database table {_plain(shape.get('table', '?'), 60)}"
    else:
        mapping = _plain(kind, 20)
    lines = [
        f"**Import plan** `{plan_id}` · {_plain(status.get('state', '?'), 30)}",
        f"into `{resource_id}` ({_plain(destination.get('kind', '?'), 20)}, "
        f"revision {_count(destination.get('revision'))}, "
        f"{_plain(destination.get('state', '?'), 30)})",
        "sources: "
        + "; ".join(
            f"`{_plain(src.get('name', '?'))}` {_count(src.get('records'))} records "
            f"(session `{_plain(src.get('session', '?'), 40)}`)"
            for src in sources
        ),
        f"mapping: {mapping} · {_count(expected.get('batches'))} batches",
        f"digest `{_digest_of(status)}`",
    ]
    if status.get("approval"):
        lines.append(
            f"approved at revision {_count(status['approval'].get('destination_revision'))}"
        )
    if status.get("operation"):
        lines.append(
            f"operation `{_plain(status['operation'].get('id', '?'), 40)}` "
            f"{_plain(status['operation'].get('state', '?'), 30)}"
        )
    return "\n".join(lines)


async def _plan_status(ctx, plan_id, resource_id):
    status = await catalog(ctx, "import_status", plan_id, resource_id)
    if not isinstance(status, dict) or not status.get("digest"):
        raise ValueError("No such import plan on that resource.")
    return status


ACTIONABLE = ("planned", "approved")


async def _waiting_plans(ctx, plan_id=None):
    """(resource, status) for every plan on a resource the caller can see that still
    needs a decision or a run; newest first."""
    rows = await catalog(ctx, "listing")
    resources = rows.get("resources", rows) if isinstance(rows, dict) else rows
    out = []
    for resource in resources or []:
        if not isinstance(resource, dict) or resource.get("kind") not in KINDS:
            continue
        try:
            listed = await catalog(ctx, "import_list", resource["id"])
        except ValueError:
            continue
        for status in listed.get("plans", []) if isinstance(listed, dict) else []:
            try:
                status["id"] = identifier(status.get("id"), "plan")
                resource["id"] = identifier(resource.get("id"), "resource")
            except ValueError:
                continue
            if plan_id and status["id"] != plan_id:
                continue
            if status.get("state") in ACTIONABLE or plan_id:
                out.append((resource, status))
    return out


STATE_LABEL = {"planned": "⏳ needs approval", "approved": "✅ approved"}


def _option(resource, status):
    sources = (status.get("plan") or {}).get("sources", [])
    names = ", ".join(_plain(src.get("name", "?"), 40) for src in sources)
    records = sum(_count(src.get("records")) for src in sources)
    state = str(status.get("state", "?"))
    label = (
        f"{STATE_LABEL.get(state, _plain(state, 20))} · {names or status['id'][:8]} → "
        f"{_plain(resource.get('name') or resource['id'][:8], 40)}"
    )
    description = f"{records} records · {_digest_of(status)[:12]}…"
    return discord.SelectOption(
        label=label[:100], value=f"{resource['id']}|{status['id']}", description=description[:100]
    )


class ImportPlansView(discord.ui.View):
    """Pick a waiting plan, read what the server holds for it, approve or run it."""

    def __init__(self, author_id, ctx, plans, *, timeout=300):
        super().__init__(timeout=timeout)
        self.author_id = author_id
        self.ctx = ctx
        self.selected = None
        self._load(plans)

    def _load(self, plans):
        """Plans to offer: the menu is rebuilt, the selection kept while it is still offered."""
        self.plans = {f"{r['id']}|{s['id']}": (r, s) for r, s in plans}
        if self.selected not in self.plans:
            self.selected = None
        self.select.options = [_option(r, s) for r, s in plans][:25]
        for option in self.select.options:
            option.default = option.value == self.selected
        self._sync_buttons()

    def _sync_buttons(self):
        state = self.plans[self.selected][1].get("state") if self.selected else None
        self.approve.disabled = state != "planned"
        self.execute.disabled = state != "approved"

    async def interaction_check(self, interaction):
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can use this.", ephemeral=True
            )
            return False
        return True

    async def _refresh(self, key):
        resource, status = self.plans[key]
        status = await catalog(self.ctx, "import_status", status["id"], resource["id"])
        self.plans[key] = (resource, status)
        return resource, status

    async def _show(self, interaction, text):
        self._sync_buttons()
        await interaction.response.edit_message(content=text[:1900], view=self)

    @discord.ui.select(placeholder="Choose an import plan", min_values=1, max_values=1)
    async def select(self, interaction, select):
        self.selected = select.values[0]
        resource, status = self.plans[self.selected]
        await self._show(interaction, _plan_card(status, status["id"], resource["id"]))

    async def _act(self, interaction, verb):
        if not self.selected:
            await interaction.response.send_message("Choose a plan first.", ephemeral=True)
            return
        await interaction.response.defer()
        fresh = await identity(interaction, acknowledge=False)
        if fresh.google_email != self.ctx.google_email:
            raise PermissionError(
                "Identity changed since this card was shown; run the command again."
            )
        resource, status = await self._refresh(self.selected)
        plan_id, resource_id = status["id"], resource["id"]
        if verb == "approve":
            if status.get("state") != "planned":
                raise ValueError(f"That plan is {status.get('state')}; it cannot be approved now.")
            revision = (status.get("destination") or {}).get("revision")
            digest = _digest_of(status)
            if digest == "?":
                raise ValueError("The server returned no usable digest for that plan.")
            result = await catalog(fresh, "import_approve", plan_id, digest, resource_id, revision)
            log.info(
                "import_approved plan=%s resource=%s by=%s",
                plan_id,
                resource_id,
                fresh.google_email,
            )
            note = f"Approved at revision {revision}."
        else:
            if status.get("state") != "approved":
                raise ValueError(f"That plan is {status.get('state')}; only an approved plan runs.")
            result = await catalog(fresh, "import_execute", plan_id, resource_id, str(uuid.uuid4()))
            operation = result.get("operation", result) if isinstance(result, dict) else {}
            log.info(
                "import_executed plan=%s resource=%s op=%s",
                plan_id,
                resource_id,
                operation.get("id"),
            )
            operation_watch.record(
                json.dumps(result),
                tool="import_execute",
                thread_id=str(interaction.channel_id),
                email=fresh.google_email,
            )
            note = f"Submitted: operation `{operation.get('id', '?')}`. This thread is told when it finishes."
        # What is still waiting, with this plan's fresh state; done plans leave the menu.
        self._load(await _waiting_plans(fresh))
        if not self.plans:
            self.stop()
            await interaction.edit_original_response(
                content=f"{note}\n\nNothing left to do.", view=None
            )
            return
        if self.selected:
            resource, status = self.plans[self.selected]
            text = _plan_card(status, plan_id, resource_id) + "\n\n" + note
        else:
            text = note + "\n\nChoose another plan."
        await interaction.edit_original_response(content=text[:1900], view=self)

    @discord.ui.button(
        label="Approve", style=discord.ButtonStyle.success, emoji="✅", disabled=True
    )
    async def approve(self, interaction, _button):
        await self._act(interaction, "approve")

    @discord.ui.button(label="Execute", style=discord.ButtonStyle.primary, emoji="▶️", disabled=True)
    async def execute(self, interaction, _button):
        await self._act(interaction, "execute")

    async def on_error(self, interaction, error, item):
        message = (
            str(error)
            if isinstance(error, (ValueError, PermissionError))
            else "That did not complete; nothing was changed."
        )
        log.warning("import_view failed kind=%s", type(error).__name__)
        if interaction.response.is_done():
            await interaction.followup.send(message, ephemeral=True)
        else:
            await interaction.response.send_message(message, ephemeral=True)


@group.command(name="import", description="Approve or run the import plans waiting on you")
@app_commands.describe(plan_id="Optional: show one plan by id, whatever its state")
async def import_cmd(interaction: discord.Interaction, plan_id: str | None = None):
    plan_id = identifier(plan_id, "plan") if plan_id else None
    ctx = await identity(interaction)
    plans = await _waiting_plans(ctx, plan_id)
    if not plans:
        await reply(
            interaction,
            "No import plans are waiting on you."
            if not plan_id
            else "No such plan on your resources.",
        )
        return
    view = ImportPlansView(interaction.user.id, ctx, plans)
    await reply(
        interaction,
        f"{len(plans)} import plan(s) waiting. Choose one to see what the server holds for it.",
        view=view,
    )


async def error(interaction, exc):
    original = getattr(exc, "original", exc)
    from .bot import Denied

    if isinstance(original, (ValueError, PermissionError, Denied)):
        message = str(original) or "Access refused."
    else:
        message = (
            "The resource operation could not complete. Check /resources inspect before retrying."
        )
    log.warning("resource_command failed kind=%s", type(original).__name__)
    if interaction.response.is_done():
        await reply(interaction, message, view=None)
    else:
        await interaction.response.send_message(
            message, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
        )


group.on_error = error


def install(bot):
    bot.tree.add_command(group)
