# Current: this module enforces tiers and owner/participant actions.
"""May this person use this session?"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import cedarpy

from . import principals

log = logging.getLogger("ds-kernel.authz")

POLICY_DIR = Path(__file__).resolve().parents[1] / "policies"

_POLICY: str = ""
_SCHEMA: str = ""
# Pre-parsed handles. docling measured the difference and recorded it: passing the source text
# re-parses and re-typechecks the whole policy set on every call, and the schema is the expensive
# half (6.4x).
_POLICY_SET: Any = None
_SCHEMA_OBJ: Any = None

# The tier chain, built from principals.TIERS exactly as the other two services build it -- each
# tier's parent is the tier beneath, so `in Group::"operator"` matches operator and admin.
_GROUPS: list[dict[str, Any]] = [
    {
        "uid": {"type": "Group", "id": tier},
        "attrs": {},
        "parents": [{"type": "Group", "id": principals.TIERS[i - 1]}] if i else [],
    }
    for i, tier in enumerate(principals.TIERS)
]


def load_policy() -> None:
    """Read, validate and parse. Raises, so a bad policy is a container that
    does not start rather than a sandbox that refuses everyone at 3am."""
    global _POLICY, _SCHEMA, _POLICY_SET, _SCHEMA_OBJ
    _POLICY = (POLICY_DIR / "authz.cedar").read_text()
    _SCHEMA = (POLICY_DIR / "authz.cedarschema").read_text()
    result = cedarpy.validate_policies(_POLICY, _SCHEMA)
    if not result.validation_passed:
        raise RuntimeError(
            "authz.cedar failed schema validation: " + "; ".join(str(e) for e in result.errors)
        )
    # A typed probe, so an action or entity type the schema does not declare is
    # an error at boot rather than a silent Deny on a real request.
    cedarpy.is_authorized(
        {
            "principal": 'User::"probe"',
            "action": 'Action::"execute"',
            "resource": 'Session::"probe"',
            "context": {},
        },
        _POLICY,
        [],
        schema=_SCHEMA,
    )
    _POLICY_SET = cedarpy.PolicySet.from_str(_POLICY)
    _SCHEMA_OBJ = cedarpy.Schema.from_str(_SCHEMA)
    log.info(
        "authz policy loaded (%d bytes, schema %d bytes, validated)", len(_POLICY), len(_SCHEMA)
    )


def may(
    email: str,
    action: str,
    session_id: str = "",
    *,
    owner: str | None = None,
    participants: set[str] | frozenset[str] | None = None,
) -> bool:
    """Cedar's decision for one (person, action, session)."""
    if _POLICY_SET is None:
        log.error("authz policy not loaded; denying %s -> %s", email, action)
        return False
    attrs: dict[str, Any] = {}
    if owner:
        attrs["owner"] = owner
    if participants:
        attrs["participants"] = sorted(participants)
    tier = principals.tier_of(email)
    entities = [
        *_GROUPS,
        {
            "uid": {"type": "User", "id": email},
            "attrs": {"email": email},
            "parents": [{"type": "Group", "id": tier}] if tier else [],
        },
        {"uid": {"type": "Session", "id": session_id or "unnamed"}, "attrs": attrs, "parents": []},
    ]
    answer = cedarpy.is_authorized(
        {
            "principal": f'User::"{email}"',
            "action": f'Action::"{action}"',
            "resource": f'Session::"{session_id or "unnamed"}"',
            "context": {},
        },
        _POLICY_SET,
        entities,
        schema=_SCHEMA_OBJ,
    )
    return bool(answer.allowed)
