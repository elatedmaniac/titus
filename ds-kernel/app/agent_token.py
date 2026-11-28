"""Service adapter for the shared internal JWT verifier."""

from typing import Any

from beepboop_security.tokens import (  # noqa: F401 — compatibility exports
    ALGORITHM,
    ISSUER,
    TOKEN_TYPE,
    _keys,
    public_key,
    token_from,
    verify,
)


# ── service glue ───────────────────────────────────────────────────────────── Below this line
# is per-service and is NOT compared across copies: each reads its own settings and logs under
# its own name.

import logging  # noqa: E402

from .config import settings  # noqa: E402

log = logging.getLogger("ds-kernel.agent_token")


def enabled() -> bool:
    """True once the operator has supplied both values this needs."""
    return bool(settings.agent_token_public_key and settings.agent_token_audience)


def verified_principal(request: Any) -> str | None:
    """The acting user's email from a verified token, or None."""
    if hasattr(request, "state") and getattr(request.state, "task_principal", None):
        return request.state.task_principal
    if not enabled():
        return None
    token = token_from(request)
    if token is None:
        return None
    claims = verify(
        token,
        key=settings.agent_token_public_key,
        audience=settings.agent_token_audience,
    )
    log.info(
        "agent-token: accepted sub=%s jti=%s rid=%s svc=%s",
        claims["sub"],
        claims.get("jti", "-"),
        claims.get("rid", "-"),
        claims.get("svc", "-"),
    )
    if hasattr(request, "state"):
        request.state.credential_issued_ns = claims.get("issued_ns", claims["iat"] * 1_000_000_000)
    return claims["sub"]
