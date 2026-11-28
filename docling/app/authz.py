"""Cedar authorization using independently verified browser or agent identity."""

from __future__ import annotations

import logging
from collections import Counter
import re
from collections.abc import Callable
from typing import Any

import cedarpy
from fastapi import HTTPException, Request, status

from . import agent_token, cf_access, principals
from .config import settings

log = logging.getLogger("docling.authz")

# Sanity check on a value a trusted proxy already vouched for -- rejects
# control characters and absurd lengths, does not adjudicate RFC 5322.
_EMAIL = re.compile(r"^[^\s@<>\"';]{1,64}@[A-Za-z0-9.-]{1,185}\.[A-Za-z]{2,}$")

_POLICY: str = ""
_SCHEMA: str = ""
# Parse the shared policy and schema once.
_POLICY_SET: Any = None
_SCHEMA_OBJ: Any = None


def load_policy() -> None:
    """Read, parse AND VALIDATE the policy at startup, so a mistake fails the boot rather than the first request."""
    global _POLICY, _SCHEMA, _POLICY_SET, _SCHEMA_OBJ
    _POLICY = settings.authz_policy_path.read_text()
    _SCHEMA = settings.authz_schema_path.read_text()
    result = cedarpy.validate_policies(_POLICY, _SCHEMA)
    if not result.validation_passed:
        raise RuntimeError(
            "Cedar policy failed schema validation: " + "; ".join(str(e) for e in result.errors)
        )
    # A throwaway evaluation WITH the schema forces the request path to be type-checked too -- an
    # action or entity type the schema does not declare is an error here, not a Deny at 3am.
    cedarpy.is_authorized(
        {
            "principal": 'User::"probe"',
            "action": 'Action::"read"',
            "resource": 'Collection::"probe"',
            "context": {},
        },
        _POLICY,
        [],
        schema=_SCHEMA,
    )
    # Parsed only after validate_policies() and the probe have both passed, so a bad policy still
    # fails the boot on the text path with its own error message rather than on a parse deep
    # inside the binding.
    _POLICY_SET = cedarpy.PolicySet.from_str(_POLICY)
    _SCHEMA_OBJ = cedarpy.Schema.from_str(_SCHEMA)
    # The roster is parsed here so a malformed PRINCIPALS refuses the boot with the bad line
    # named, and the census makes "nobody can ingest" visible at startup rather than as a wall of
    # 403s.
    roster = principals.roster()  # raises BadPrincipals: refuse to boot
    census = Counter(roster.values())
    log.info(
        "authz policy loaded (%d bytes, schema %d bytes, validated) — roster: %d principal(s) %s",
        len(_POLICY),
        len(_SCHEMA),
        len(roster),
        dict(sorted(census.items())),
    )
    if roster and not any(principals.at_least(roster, e, "operator") for e in roster):
        log.warning(
            "authz: every principal is a reader — nobody may ingest. Legitimate "
            "for a read-only deployment; far likelier a misconfiguration."
        )


def startup_warning() -> None:
    """Validate the optional browser identity configuration."""
    cf_access.require_configuration()
    if cf_access.test_identity_headers_enabled():
        log.warning("cf-access: isolated TEST identity headers enabled with scratch storage")
    elif not cf_access.enabled():
        log.info("cf-access: browser identity disabled; accepting signed agent identities only")


def principal_of(request: Request) -> str:
    """Verify agent bearer first, then Access JWT; otherwise return anonymous."""
    # A token that is PRESENT but INVALID is a hard failure, and it is checked before anything
    # else.
    try:
        subject = agent_token.verified_principal(request)
    except Exception as exc:  # noqa: BLE001 — PyJWT raises a family of these
        log.warning("agent-token: rejecting request with an invalid token: %s", exc)
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "identity token failed verification"
        ) from exc
    if subject:
        if not _EMAIL.match(subject):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed token subject")
        return subject

    # X-ACTING-USER IS GONE.
    if request.headers.get("x-acting-user", "").strip():
        log.warning(
            "agent-token: X-Acting-User is no longer read — this caller needs "
            "a signed token (scripts/mint-service-token.sh)"
        )

    # A token that is PRESENT but INVALID is a hard failure.
    try:
        email = cf_access.verified_email(request)
    except Exception as exc:  # PyJWKClient and PyJWT raise a family of these
        log.warning("cf-access: rejecting request with an invalid Access JWT: %s", exc)
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "Cloudflare Access token failed verification"
        ) from exc
    if email:
        if not _EMAIL.match(email):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed email claim")
        return email

    # Configuration loss cannot select the unsigned identity path.
    if cf_access.enabled() or not cf_access.test_identity_headers_enabled():
        if request.headers.get("x-auth-email", "").strip():
            log.info("cf-access: ignoring X-Auth-Email — no verified Access token")
        return "anonymous"

    # Explicit isolated-test opt-in with scratch storage only.
    raw = request.headers.get("x-auth-email", "").strip().lower()
    if raw:
        if not _EMAIL.match(raw):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed x-auth-email")
        return raw

    return "anonymous"


# The access-tier chain as Cedar entities.
_GROUPS: list[dict[str, Any]] = [
    {
        "uid": {"type": "Group", "id": tier},
        "attrs": {},
        "parents": [{"type": "Group", "id": principals.TIERS[i - 1]}] if i else [],
    }
    for i, tier in enumerate(principals.TIERS)
]


def _entities(email: str, doc_id: str | None, registry: Any) -> list[dict[str, Any]]:
    # The principal's ONLY policy-relevant fact is which Group it is in, and that comes from the
    # roster -- never from a header.
    tier = principals.tier_of(email)
    ents: list[dict[str, Any]] = [
        *_GROUPS,
        {
            "uid": {"type": "User", "id": email},
            "attrs": {"email": email},
            "parents": [{"type": "Group", "id": tier}] if tier else [],  # anonymous: no group
        },
        {
            "uid": {"type": "Collection", "id": settings.collection},
            "attrs": {},
            "parents": [],
        },
    ]
    if doc_id is not None:
        doc = registry.get_document(doc_id)
        attrs: dict[str, Any] = {}
        if doc:
            owner = (doc.get("metadata") or {}).get("ingested_by")
            if owner:
                attrs["ingested_by"] = owner
        # A missing document gets an attribute-less entity: `resource has ingested_by` is false,
        # so only an admin passes -- non-admins get 403 rather than a 404 that confirms non-
        # existence.
        ents.append({"uid": {"type": "Document", "id": doc_id}, "attrs": attrs, "parents": []})
    return ents


def bound(request: Request, observed: dict[str, Any]) -> None:
    """Refuse a task grant whose human approval names a different effect (403).

    Grants without an approval pass; see beepboop_security.task_http.require_bound.
    """
    from beepboop_security.task_http import current_approval, require_bound

    try:
        require_bound(current_approval.get(), observed)
    except ValueError as exc:
        log.warning("approval binding refused %s %s", request.method, request.url.path)
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Request differs from the approved call"
        ) from exc


def bound_path(name: str) -> Callable[[Request], None]:
    """Route dependency: an approval must pin this path parameter's value."""

    def dependency(request: Request) -> None:
        bound(request, {name: request.path_params.get(name)})

    dependency.binds_approval = True
    return dependency


def bound_json(name: str) -> Callable[[Request], Any]:
    """Route dependency: an approval must pin this top-level JSON body field."""

    async def dependency(request: Request) -> None:
        try:
            body = await request.json()
        except ValueError:
            body = None
        bound(request, {name: body.get(name) if isinstance(body, dict) else None})

    dependency.binds_approval = True
    return dependency


def reject_unbound_approval(request: Request) -> None:
    """App-wide dependency: a grant carrying an approval may only reach a route
    that binds it, so an approval is never silently accepted elsewhere."""
    if getattr(request.state, "task_approval", None) is None:
        return
    endpoint = request.scope.get("endpoint")
    for route in request.app.routes:
        if getattr(route, "endpoint", None) is endpoint:
            if any(
                getattr(dep.dependency, "binds_approval", False)
                for dep in getattr(route, "dependencies", [])
            ):
                return
            break
    log.warning("approval not bound by %s %s", request.method, request.url.path)
    raise HTTPException(status.HTTP_403_FORBIDDEN, "Request differs from the approved call")


def require(action: str) -> Callable[[Request], str]:
    """FastAPI dependency factory: `dependencies=[Depends(require("delete"))]`."""

    def dependency(request: Request) -> str:
        if not settings.authz_enabled:
            return principal_of(request)

        email = principal_of(request)
        private = request.headers.get("x-rag-scope") == "private"
        if private and not hasattr(request.state, "workspace"):
            raise HTTPException(403, "private workspace was not resolved")
        if (
            not private
            and action != "read"
            and email != settings.public_corpus_owner.strip().lower()
        ):
            log.info("deny email=%s action=%s reason=not-corpus-curator", email, action)
            raise HTTPException(403, "Only the public research corpus curator may modify it")
        doc_id = request.path_params.get("doc_id")
        resource = f'Document::"{doc_id}"' if doc_id else f'Collection::"{settings.collection}"'
        decision = cedarpy.is_authorized(
            {
                "principal": f'User::"{email}"',
                "action": f'Action::"{action}"',
                "resource": resource,
                "context": {},
            },
            _POLICY_SET if _POLICY_SET is not None else _POLICY,
            _entities(
                email,
                doc_id,
                request.state.workspace.registry if private else request.app.state.registry,
            ),
            schema=_SCHEMA_OBJ if _SCHEMA_OBJ is not None else _SCHEMA,
        )
        rid = (request.headers.get("x-request-id") or "")[:32]
        if str(decision.decision).endswith("Allow"):
            # The positive half.
            log.info("allow rid=%s email=%s action=%s resource=%s", rid, email, action, resource)
            return email

        log.info("deny rid=%s email=%s action=%s resource=%s", rid, email, action, resource)
        if email == "anonymous":
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "no verified identity — present a signed token in Authorization: Bearer",
            )
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"{email} may not {action} {resource}")

    dependency.__name__ = f"require_{action}"
    return dependency


# ── route scopes ─────────────────────────────────────────────────────────────
# Every route declares the one task-grant scope a service caller must hold for it, as
# `dependencies=[Depends(grant("read"))]` on the route itself; health and metrics declare
# PUBLIC. The table the task middleware consults is generated from those declarations
# (route_scopes), and selfcheck refuses the boot when a route declares none or two.
PUBLIC = "public"


def grant(scope: str) -> Callable[[], None]:
    """Route metadata: the task-grant scope this route requires (PUBLIC: none)."""

    def dependency() -> None:
        return None

    dependency.grant_scope = scope  # type: ignore[attr-defined]
    dependency.__name__ = f"grant_{scope.replace('.', '_')}"
    return dependency


def declared_scopes(route: Any) -> list[str]:
    """The grant scopes a route declares (exactly one on a well-formed route)."""
    return [
        dep.dependency.grant_scope
        for dep in getattr(route, "dependencies", [])
        if hasattr(dep.dependency, "grant_scope")
    ]


def route_scopes(app: Any) -> list[tuple[str, Any, str, str]]:
    """(method, compiled path regex, scope, path template) for every API route.
    Raises ValueError for a route that declares no scope or more than one."""
    from fastapi.routing import APIRoute

    table = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        scopes = declared_scopes(route)
        if len(scopes) != 1:
            raise ValueError(
                f"route {sorted(route.methods)} {route.path} declares {len(scopes)} grant "
                "scopes; exactly one is required (authz.grant(...))"
            )
        for method in route.methods:
            table.append((method, route.path_regex, scopes[0], route.path))
    return table


_TABLES: dict[int, list[tuple[str, Any, str, str]]] = {}


def operation(app: Any, method: str, path: str) -> str:
    """The scope a task grant needs for this request, from the routes' own declarations.
    Public and unknown routes have none: a service credential there is refused."""
    table = _TABLES.get(id(app))
    if table is None:
        table = _TABLES[id(app)] = route_scopes(app)
    for m, regex, scope, _ in table:
        if m == method and regex.fullmatch(path) and scope != PUBLIC:
            return scope
    raise ValueError("No task scope for route")
