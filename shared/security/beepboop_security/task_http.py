"""Exact HTTP grant scopes and independent service authentication."""

import re
import time
from contextvars import ContextVar
from dataclasses import dataclass

import jwt

from . import revocations, tokens
from .delegation import verify_grant
from .workload import STATIC, authenticate_service, jwks_from_configuration


@dataclass(frozen=True)
class BoundTask:
    context: object
    alias: str
    issued_ns: int

    def check(self):
        if time.time() >= self.context.expires_at:
            raise ValueError("Task grant expired")
        revocations.require_current(self.context.principal_id, self.issued_ns)
        revocations.require_current(self.alias, self.issued_ns)


current_grant = ContextVar("task_grant", default=None)
# {id, tool, bind} from the verified grant, for routes that check what was approved.
current_approval = ContextVar("task_approval", default=None)


def operation(audience, method, path):
    """Closed route map. Unknown routes never inherit a nearby route's scope."""
    if audience == "ds-kernel":
        if path == "/exec" and method == "POST":
            return "execute"
        if path == "/sessions" and method == "GET":
            return "session.list"
        match = re.fullmatch(
            r"/sessions/[A-Za-z0-9_-]{1,64}(?:/(save|data|admission|members))?", path
        )
        if match:
            suffix = match[1]
            if (suffix, method) in {("save", "POST"), ("data", "POST"), ("admission", "POST")}:
                return "store"
            if suffix == "admission" and method == "GET":
                return "session.read"
            if (suffix, method) in {
                (None, "DELETE"),
                ("data", "DELETE"),
                ("members", "DELETE"),
                ("members", "PUT"),
            }:
                return "session.manage"
    elif audience == "docling-ingest":
        if method == "GET" and (
            path in {"/documents", "/jobs", "/work"}
            or re.fullmatch(r"/(documents|jobs|work)/[^/]+(?:/(chunks|markdown))?", path)
        ):
            return "read"
        if method == "POST" and path in {
            "/search",
            "/feeds/preview",
            "/extract",
            "/tickets/search",
        }:
            return "read"
        if method == "POST" and (
            path in {"/documents", "/documents/url", "/work"}
            or re.fullmatch(r"/work/[^/]+/(notes|close|reopen|close-proposal)", path)
        ):
            return "ingest"
        if method == "PUT" and re.fullmatch(r"/work/[^/]+/checkpoint", path):
            return "ingest"
        if method == "PUT" and re.fullmatch(r"/documents/[^/]+", path):
            return "reingest"
        if method == "DELETE" and re.fullmatch(r"/(documents|jobs)/[^/]+", path):
            return "delete"
        if method == "POST" and path in {"/admin/reconcile", "/admin/scan-backfill"}:
            return "admin"
        if method == "GET" and path == "/scan/status":
            return "read"
        # Malware-scan review: curator-admin only, minted as its own capability.
        if method == "GET" and (
            path == "/quarantine" or re.fullmatch(r"/quarantine/[0-9a-f]{64}", path)
        ):
            return "quarantine.read"
        if method == "POST" and re.fullmatch(r"/quarantine/[0-9a-f]{64}/(release|deny)", path):
            return "quarantine.release"
    elif audience == "rag-provisioner":
        if path == "/graphs" and method in {"GET", "POST"}:
            return "graph.list" if method == "GET" else "graph.create"
        if re.fullmatch(r"/graphs/[0-9a-f-]{36}", path) and method == "GET":
            return "graph.status"
        if re.fullmatch(r"/graphs/[0-9a-f-]{36}/recover", path) and method == "POST":
            return "graph.recover"
    elif audience == "managed-graph":
        match = re.fullmatch(r"/graphs/[0-9a-f-]{36}/(schema|query|mutate)", path)
        if match and method == "POST":
            return "graph." + match[1]
    elif audience == "neo4j-graph":
        # nginx routes each path to a separate MCP instance; the path IS the scope.
        if method in {"POST", "GET", "DELETE"} and path == "/graph/read/mcp":
            return "graph.read"
        if method in {"POST", "GET", "DELETE"} and path == "/graph/write/mcp":
            return "graph.write"
    raise ValueError("No task scope for route")


def require_bound(approval, observed):
    """A grant carrying an approval must be spent on the effect it names.

    `approval` is the verified grant's claim (request.state.task_approval, or
    current_approval where the route runs outside the verifying request). Every
    observed field it pins must agree, and it must pin at least one; no approval
    passes (the route's ordinary checks still apply).
    """
    if approval is None:
        return
    bind = approval.get("bind")
    if not isinstance(bind, dict):
        raise ValueError("Malformed approval")
    named = [field for field in observed if field in bind]
    if not named or any(bind[field] != observed[field] for field in named):
        raise ValueError("Request differs from the approved call")


ACTOR = "discord-bot"
# Workloads that may be a grant's authenticated actor, per receiving audience.
# rag-mcp acts for its one control-plane-configured principal on docling only,
# with a grant whose actor is rag-mcp (docs/workload-credentials.md). Fixed by
# design; never configuration.
ACTORS = {"docling-ingest": frozenset({ACTOR, "rag-mcp"})}


def actors_for(audience):
    return ACTORS.get(audience, frozenset({ACTOR}))


def verify_request(request, *, key, audience, actor_secret="", resource, action):
    """Workload token (or, during the transition, the configured static secret) plus grant.

    The workload token's client must be the grant's authenticated actor; the
    static secret (transition only) identifies the bot and nothing else.
    """
    jwks = jwks_from_configuration(key)
    client = authenticate_service(
        request.headers.get("x-service-token", ""),
        jwks=jwks,
        audience=audience,
        allowed_subs=actors_for(audience),
        static_secret=actor_secret or "",
        verifier=audience,
    )
    authenticated_actor = ACTOR if client == STATIC else client
    token = tokens.token_from(request)
    if not token:
        raise ValueError("Task grant required")
    # These values are used only to form the expected self-resource. Signature
    # verification below must succeed before they can identify a user or store.
    # Used only to form the expected resource name; verify_grant below checks the signature before
    # anything is trusted.
    # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode
    claims = jwt.decode(token, options={"verify_signature": False})
    expected = resource
    if resource in {"workspace:{principal}", "sessions:{principal}", "graphs:{principal}"}:
        expected = resource.replace("{principal}", str(claims.get("sub", "")))
    context = verify_grant(
        token,
        jwks=jwks,
        issuer="discord-link",
        audience=audience,
        authenticated_actor=authenticated_actor,
        operation=action,
        resource=expected,
        require_current=revocations.require_current,
    )
    alias = claims.get("storage_alias")
    if not isinstance(alias, str) or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", alias):
        raise ValueError("Missing signed storage identity")
    revocations.require_current(alias, claims["issued_ns"])
    request.state.task_principal = alias
    request.state.task_grant = BoundTask(context, alias, claims["issued_ns"])
    # Signed with the grant just verified: {id, tool, bind} when a human approved this call.
    approval = claims.get("approval")
    request.state.task_approval = approval if isinstance(approval, dict) else None
    request.state.credential_issued_ns = claims["issued_ns"]
    return context
