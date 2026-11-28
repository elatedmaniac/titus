"""Discord command guidance shared by the gateway and research assistant."""


def command_help(tier=None, *, owner=False):
    lines = [
        "**Titus has Discord slash commands.**",
        "`/help` · `/account login|status` — help, identity status and secure linking.",
        "`/account privacy request|status` — personal data deletion requests.",
    ]
    if tier in {"reader", "operator", "admin"}:
        lines.append("`/account logout` — sign out; keep saved data and enrolled MFA methods.")
    if tier in {"operator", "admin"}:
        lines.append(
            "`/account session` — invite or remove a Python session participant (owner of the session)."
        )
        lines.append(
            "`/data search|files|add|upload|list|remove|map` — research data in this thread and maps from it."
        )
        lines.append(
            "`/corpus upload|status|cancel|sources` — add an attached document to your corpus (hash-checked with VirusTotal first), track or cancel an ingest, see data providers and propose one."
        )
        lines.append(
            "`/resources list|create|inspect|share|unshare|permissions|delete|import` — owned graphs, collections and databases; `inspect` carries operation buttons, `import` lists the plans waiting on you and approves or runs one from a menu."
        )
        lines.append(
            "`/ticket list|show|search|history|attach|close|reopen` — work items the agent tracks; reopen resumes blocked or closed tickets with confirmation. Tool approvals remain separate."
        )
        lines.append(
            "`/goal plan|start|status|pause` — have the agent propose milestones and questions for a ticket in its thread, discuss them there, approve or revise it with the buttons under it; the bot then works the milestones on its own in that thread and asks you when one needs you; completion stays a human decision."
        )
        lines.append(
            "`/prefs show|clear` — the preferences you have stated (language, tone, report format, default FEC cycle, sources to prefer or avoid, timezone, currency, units); the agent keeps one when you state it and you confirm on a card, and applies them without restating."
        )
        lines.append(
            "`/approvals` — actions the agent asked to take, with Approve/Decline buttons, including requests from the Claude Code bridge that wait for you here."
        )
    if tier == "admin":
        lines.append(
            "`/admin onboard|onboard-status|tier|offboard|ban|unban|restore` — account administration."
        )
        lines.append(
            "`/rules` — rules the agent proposed (rule_propose), with Approve/Reject buttons; an "
            "approved rule runs with the core program and its head becomes a checkable predicate."
        )
        lines.append(
            "`/admin channel register|unregister|list` — where the bot answers, and where Python runs without an approval card."
        )
        if owner:
            lines.append(
                "`/admin providers-review|providers-enable|privacy-approve|privacy-complete` — owner controls."
            )
            lines.append(
                "`/corpus feeds list|add|summary` — corpus feeds, with Enable/Remove buttons; `/corpus quarantine` — files held by the malware hash check, released or rejected from a menu."
            )
    lines.append(
        "\nUse commands in the server's `/` picker or Titus's App Launcher. For session data, use a research thread. Finish setup buttons and plain-text research also work in bot DMs; slash commands run in the server. Google sign-in, MFA and link confirmation happen in your browser.\n\nMissing commands need a Discord role/command-permission check. Cloudflare login alone does not grant a Titus tier."
    )
    return "\n".join(lines)


# Safe generic guidance; per-user details come from verified context.
COMMAND_HELP = command_help()
