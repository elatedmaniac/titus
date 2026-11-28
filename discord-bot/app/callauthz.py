"""Tool calls under Cedar: the Discord user is the principal.

`policies/calls.cedar` restates the live call checks in app/tools.py (tier, revocation,
agent role, deployment, private research, curator, approvals, paid-call budget) as one
policy. With `call_policy: shadow` every call is also decided here, and the verdict is
logged and counted beside the live one; it never changes what happens to the call. With
`call_policy: enforce` a deny is final (tools._enforce) and a permitted call still goes
through the live hooks, logged the same way. A disagreement is either a gap in the
policy or a precheck the policy does not model yet.

Verdicts: "deny" (`call` refused), "allow" (`call` and `skip_approval` permitted), "ask"
(`call` permitted, `skip_approval` not).
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import cedarpy

from . import toolauthz

log = logging.getLogger("discord-bot.callauthz")

POLICY_DIR = Path(__file__).resolve().parents[1] / "policies"

_POLICY_SET: Any = None
_SCHEMA: Any = None
_IDS: dict[str, str] = {}  # cedarpy's positional id ("policy3") -> the policy's @id

# (live, cedar) -> calls, for /metrics.
shadow_counts: Counter[tuple[str, str]] = Counter()


@dataclass(frozen=True)
class Tool:
    name: str
    tier: str | None  # its ToolGroup; None for a tool with no tier, which nothing permits
    approval: bool
    metered: bool
    private_ok: bool
    standing_bypass: bool


@dataclass(frozen=True)
class Who:
    discord_id: str
    email: str
    tier: str | None
    admin: bool


def load_policy() -> None:
    """Read, validate and parse the policy; every policy must carry an @id."""
    global _POLICY_SET, _SCHEMA, _IDS
    policy = (POLICY_DIR / "calls.cedar").read_text()
    schema = (POLICY_DIR / "calls.cedarschema").read_text()
    result = cedarpy.validate_policies(policy, schema)
    if not result.validation_passed:
        raise RuntimeError(
            "calls.cedar failed schema validation: " + "; ".join(str(e) for e in result.errors)
        )
    static = json.loads(cedarpy.policies_to_json_str(policy))["staticPolicies"]
    unnamed = [k for k, p in static.items() if "id" not in p.get("annotations", {})]
    if unnamed:
        raise RuntimeError(f"calls.cedar: {len(unnamed)} policy(ies) without an @id")
    _IDS = {k: p["annotations"]["id"] for k, p in static.items()}
    _POLICY_SET = cedarpy.PolicySet.from_str(policy)
    _SCHEMA = cedarpy.Schema.from_str(schema)
    log.info("call policy loaded (%d policies, validated)", len(_IDS))


def _entities(who: Who, tool: Tool) -> list[dict[str, Any]]:
    return [
        *toolauthz._GROUPS,
        {"uid": {"type": "ToolGroup", "id": tool.tier or "none"}, "attrs": {}, "parents": []},
        {
            "uid": {"type": "Tool", "id": tool.name},
            "attrs": {
                "approval": tool.approval,
                "metered": tool.metered,
                "private_ok": tool.private_ok,
                "standing_bypass": tool.standing_bypass,
            },
            "parents": [{"type": "ToolGroup", "id": tool.tier}] if tool.tier else [],
        },
        {
            "uid": {"type": "DiscordUser", "id": who.discord_id},
            "attrs": {"email": who.email, "admin": who.admin},
            "parents": [{"type": "Group", "id": who.tier}] if who.tier else [],
        },
    ]


def decide(who: Who, tool: Tool, context: dict[str, Any]) -> tuple[str, list[str]]:
    """(verdict, the @ids of the policies that decided it). The policy is read on first
    use when the process did not load it at start (an evaluation harness driving the
    tools in-process); a policy that fails validation still raises, and the call is refused."""
    if _POLICY_SET is None:
        load_policy()
    entities = _entities(who, tool)

    def ask(action: str) -> tuple[bool, list[str]]:
        answer = cedarpy.is_authorized(
            {
                "principal": f"DiscordUser::{json.dumps(who.discord_id)}",
                "action": f'Action::"{action}"',
                "resource": f"Tool::{json.dumps(tool.name)}",
                "context": context,
            },
            _POLICY_SET,
            entities,
            schema=_SCHEMA,
        )
        if answer.diagnostics.errors:
            raise RuntimeError("; ".join(str(e) for e in answer.diagnostics.errors))
        return bool(answer.allowed), [_IDS.get(r, r) for r in answer.diagnostics.reasons]

    allowed, why = ask("call")
    if not allowed:
        return "deny", why
    skip, why_skip = ask("skip_approval")
    return ("allow", why + why_skip) if skip else ("ask", why + why_skip)


def record(rid: str, who: Who, tool: str, live: str, by: str, cedar: str, why: list[str]) -> None:
    """One shadow line per call, and the (live, cedar) counter."""
    shadow_counts[(live, cedar)] += 1
    log.info(
        "cedar_shadow rid=%s discord=%s tool=%s live=%s by=%s cedar=%s policies=%s agree=%s",
        rid,
        who.discord_id,
        tool,
        live,
        by or "-",
        cedar,
        ",".join(why) or "-",
        live == cedar,
    )
