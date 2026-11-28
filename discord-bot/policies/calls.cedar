// Tool calls (discord-bot), evaluated in shadow beside the live checks in
// app/tools.py (access_denial, authorize). Verdict: `call` denied -> deny; `call`
// allowed and `skip_approval` allowed -> allow; otherwise ask a human.
// Every policy carries an @id; the shadow log names the ones that decided.

// ── call: the tier ladder ───────────────────────────────────────────────────

@id("tier-reader")
permit(principal in Group::"reader", action == Action::"call", resource in ToolGroup::"reader");

@id("tier-operator")
permit(principal in Group::"operator", action == Action::"call", resource in ToolGroup::"operator");

@id("tier-admin")
permit(principal in Group::"admin", action == Action::"call", resource in ToolGroup::"admin");

// ── call: live authority overrides the tier ─────────────────────────────────

@id("revoked")
forbid(principal, action == Action::"call", resource) when { context.revoked };

@id("agent-role")
forbid(principal, action == Action::"call", resource) unless { context.role_allows };

@id("not-configured")
forbid(principal, action == Action::"call", resource) unless { context.enabled };

@id("private-research")
forbid(principal, action == Action::"call", resource)
when { context.private_research && !resource.private_ok };

@id("curator-only")
forbid(principal, action == Action::"call", resource)
when { context.writes_shared && !context.curator };

// ── skip_approval: when no card is needed ───────────────────────────────────

@id("no-approval-needed")
permit(principal, action == Action::"skip_approval", resource) unless { resource.approval };

@id("standing-bypass")
permit(principal, action == Action::"skip_approval", resource)
when { resource.standing_bypass && (context.exec_preapproved || principal.admin) };

// No one can answer a card (the Claude Code bridge): ticket_close records a proposal.
@id("no-approver")
permit(principal, action == Action::"skip_approval", resource == Tool::"ticket_close")
unless { context.approvals_available };

@id("over-budget")
forbid(principal, action == Action::"skip_approval", resource)
when { resource.metered && context.over_budget };
