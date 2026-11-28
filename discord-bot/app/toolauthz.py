"""Evaluate tool invocation permissions with Cedar."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import cedarpy

from . import principals

log = logging.getLogger("discord-bot.toolauthz")

POLICY_DIR = Path(__file__).resolve().parents[1] / "policies"

_POLICY: str = ""
_SCHEMA: str = ""
_POLICY_SET: Any = None
_SCHEMA_OBJ: Any = None
_TOOL_ENTITIES: list[dict[str, Any]] = []

_GROUPS: list[dict[str, Any]] = [
    {
        "uid": {"type": "Group", "id": tier},
        "attrs": {},
        "parents": [{"type": "Group", "id": principals.TIERS[i - 1]}] if i else [],
    }
    for i, tier in enumerate(principals.TIERS)
]


def load_policy() -> None:
    """Read, validate and parse the policy."""
    global _POLICY, _SCHEMA, _POLICY_SET, _SCHEMA_OBJ, _TOOL_ENTITIES
    _POLICY = (POLICY_DIR / "authz.cedar").read_text()
    _SCHEMA = (POLICY_DIR / "authz.cedarschema").read_text()
    _TOOL_ENTITIES = json.loads((POLICY_DIR / "tools.entities.json").read_text())

    result = cedarpy.validate_policies(_POLICY, _SCHEMA)
    if not result.validation_passed:
        raise RuntimeError(
            "authz.cedar failed schema validation: " + "; ".join(str(e) for e in result.errors)
        )
    cedarpy.is_authorized(
        {
            "principal": 'User::"probe"',
            "action": 'Action::"invoke"',
            "resource": 'Tool::"probe"',
            "context": {},
        },
        _POLICY,
        [],
        schema=_SCHEMA,
    )
    _POLICY_SET = cedarpy.PolicySet.from_str(_POLICY)
    _SCHEMA_OBJ = cedarpy.Schema.from_str(_SCHEMA)

    declared = {e["uid"]["id"] for e in _TOOL_ENTITIES if e["uid"]["type"] == "Tool"}
    log.info(
        "tool policy loaded (%d bytes, schema %d bytes, validated) — %d tool(s) declared",
        len(_POLICY),
        len(_SCHEMA),
        len(declared),
    )


def may_invoke(email: str, tool: str) -> bool:
    """Cedar's decision for one (person, tool) pair."""
    if _POLICY_SET is None:
        # Unreachable in a started container -- selfcheck calls load_policy()
        # and raises -- but a Deny is the right answer if it ever is reached.
        log.error("tool policy not loaded; denying %s -> %s", email, tool)
        return False
    tier = principals.tier_of(email)
    entities = [
        *_GROUPS,
        *_TOOL_ENTITIES,
        {
            "uid": {"type": "User", "id": email},
            "attrs": {"email": email},
            "parents": [{"type": "Group", "id": tier}] if tier else [],
        },
    ]
    answer = cedarpy.is_authorized(
        {
            "principal": f'User::"{email}"',
            "action": 'Action::"invoke"',
            "resource": f'Tool::"{tool}"',
            "context": {},
        },
        _POLICY_SET,
        entities,
        schema=_SCHEMA_OBJ,
    )
    return bool(answer.allowed)


def declared_tools() -> dict[str, str]:
    """Tool name -> the tier its ToolGroup names. For the boot-time comparison
    against TOOL_TIER; not an authorization path."""
    out: dict[str, str] = {}
    for e in _TOOL_ENTITIES:
        if e["uid"]["type"] != "Tool":
            continue
        parents = e.get("parents") or []
        groups = [p["id"] for p in parents if p.get("type") == "ToolGroup"]
        out[e["uid"]["id"]] = groups[0] if len(groups) == 1 else f"<{len(groups)} groups>"
    return out
