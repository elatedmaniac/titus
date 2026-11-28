"""Offline check of the corpus half of policies/authz.cedar — no containers, no GPU."""

import os
import pathlib

import cedarpy

from _check import check, check_true, summary  # noqa: E402

# The image's own copy, which the service loads at boot (Settings.authz_policy_path).
# Override to point at a checkout when running on the host with `uv run --with cedarpy`.
POLICIES = pathlib.Path(os.environ.get("POLICY_DIR", "/app/policies"))
POLICY = (POLICIES / "authz.cedar").read_text()
SCHEMA = (POLICIES / "authz.cedarschema").read_text()

TIERS = ("reader", "operator", "admin")


def group(i: int) -> dict:
    return {
        "uid": {"type": "Group", "id": TIERS[i]},
        "attrs": {},
        "parents": [{"type": "Group", "id": TIERS[i - 1]}] if i else [],
    }


def user(email: str, tier: str | None) -> dict:
    return {
        "uid": {"type": "User", "id": email},
        "attrs": {"email": email},
        "parents": [{"type": "Group", "id": tier}] if tier else [],
    }


ENTITIES = [
    *[group(i) for i in range(len(TIERS))],
    user("reader@x", "reader"),
    user("contrib@x", "operator"),
    user("owner@x", "operator"),
    user("op@x", "operator"),
    user("boss@x", "admin"),
    user("anonymous", None),
    {"uid": {"type": "Document", "id": "d1"}, "attrs": {"ingested_by": "owner@x"}, "parents": []},
    {
        "uid": {"type": "Document", "id": "d-by-reader"},
        "attrs": {"ingested_by": "reader@x"},
        "parents": [],
    },
    {"uid": {"type": "Document", "id": "missing"}, "attrs": {}, "parents": []},
    {"uid": {"type": "Collection", "id": "research-docs"}, "attrs": {}, "parents": []},
]

# (principal, action, resource, expected)
CASES = [
    # read: every tier, nobody else
    ("reader@x", "read", 'Collection::"research-docs"', "Allow"),
    ("reader@x", "read", 'Document::"d1"', "Allow"),
    ("boss@x", "read", 'Document::"d1"', "Allow"),
    ("anonymous", "read", 'Collection::"research-docs"', "Deny"),
    # ingest: operator and above
    ("reader@x", "ingest", 'Collection::"research-docs"', "Deny"),
    ("contrib@x", "ingest", 'Collection::"research-docs"', "Allow"),
    ("op@x", "ingest", 'Collection::"research-docs"', "Allow"),
    ("anonymous", "ingest", 'Collection::"research-docs"', "Deny"),
    # delete/reingest: owner (if still >= operator) or admin
    ("owner@x", "delete", 'Document::"d1"', "Allow"),
    ("owner@x", "reingest", 'Document::"d1"', "Allow"),
    ("contrib@x", "delete", 'Document::"d1"', "Deny"),
    ("op@x", "delete", 'Document::"d1"', "Deny"),
    ("boss@x", "delete", 'Document::"d1"', "Allow"),
    # THE CASE WITH TEETH: a reader who owns it still may not delete it.
    ("reader@x", "delete", 'Document::"d-by-reader"', "Deny"),
    ("boss@x", "delete", 'Document::"d-by-reader"', "Allow"),
    # A missing document has no ingested_by: only an admin passes, so a
    # non-admin gets 403 rather than a 404 that confirms non-existence.
    ("contrib@x", "delete", 'Document::"missing"', "Deny"),
    ("boss@x", "delete", 'Document::"missing"', "Allow"),
    # admin endpoints
    ("op@x", "admin", 'Collection::"research-docs"', "Deny"),
    ("boss@x", "admin", 'Collection::"research-docs"', "Allow"),
]


def decide(principal: str, action: str, resource: str) -> str:
    d = cedarpy.is_authorized(
        {
            "principal": f'User::"{principal}"',
            "action": f'Action::"{action}"',
            "resource": resource,
            "context": {},
        },
        POLICY,
        ENTITIES,
        schema=SCHEMA,
    )
    return str(d.decision).split(".")[-1]


v = cedarpy.validate_policies(POLICY, SCHEMA)
check_true(
    "policy validates against the schema",
    v.validation_passed,
    "; ".join(str(e) for e in v.errors),
)
for principal, action, resource, expected in CASES:
    check(f"{principal:10} {action:8} {resource:30}", decide(principal, action, resource), expected)


def curator():
    """The shared corpus's curator restriction: another administrator is refused before Cedar
    is asked; the curator is let through to Cedar, which still decides (folded from curator_test)."""
    print("\n── curator ──")
    from types import SimpleNamespace
    from unittest.mock import patch

    from fastapi import HTTPException
    from starlette.requests import Request

    from app import authz
    from app.config import settings

    app = SimpleNamespace(state=SimpleNamespace(registry=None))  # _entities is patched below
    request = Request(
        {"type": "http", "method": "POST", "path": "/documents/url", "headers": [], "app": app}
    )
    asked = []

    def cedar(verdict):
        def fake(req, *a, **kw):
            asked.append(req["principal"])
            return SimpleNamespace(decision="Decision." + verdict)

        return fake

    def outcome(who, action, verdict="Allow"):
        with (
            patch.object(authz, "principal_of", return_value=who),
            patch.object(authz, "_entities", return_value=[]),
            patch.object(authz.cedarpy, "is_authorized", side_effect=cedar(verdict)),
        ):
            try:
                return authz.require(action)(request)
            except HTTPException as exc:
                return exc.status_code

    with (
        patch.object(settings, "authz_enabled", True),
        patch.object(settings, "public_corpus_owner", " Owner@X.io "),
    ):
        for action in ("ingest", "delete", "reingest", "admin"):
            asked.clear()
            check(
                f"another admin may not {action} the shared corpus",
                outcome("another-admin@x.io", action),
                403,
            )
            check(f"  ... refused before Cedar is asked ({action})", asked, [])
            check(
                f"the curator may {action} (owner setting trimmed/lowercased)",
                outcome("owner@x.io", action),
                "owner@x.io",
            )
            check(
                f"  ... and Cedar was asked for the curator ({action})",
                asked,
                ['User::"owner@x.io"'],
            )
        check(
            "the curator is still subject to Cedar: a Deny is 403",
            outcome("owner@x.io", "delete", "Deny"),
            403,
        )
        check("read is not curator-gated", outcome("reader@x.io", "read"), "reader@x.io")


from _check import section as _section  # noqa: E402

_section(curator)
raise SystemExit(summary())
