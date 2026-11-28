"""Who is running this code."""

from __future__ import annotations

import logging
import re

from fastapi import HTTPException, Request, status

from . import agent_token, authz, principals

log = logging.getLogger("ds-kernel.identity")

# Deliberately loose: this validates SHAPE, not deliverability. The allowlist
# does the deciding; this only rejects header junk before it reaches a log line.
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def principal(request: Request) -> str:
    """The human this request is on behalf of, or 401/403."""
    # Correlation only.
    rid = (request.headers.get("x-request-id") or "")[:32]

    # PRESENT-BUT-INVALID IS FATAL. Falling through to a plaintext header would
    # make presenting deliberate rubbish a way to select the weaker path.
    try:
        subject = agent_token.verified_principal(request)
    except Exception as exc:  # noqa: BLE001 — PyJWT raises a family of these
        log.warning("deny rid=%s reason=bad-token err=%s", rid, exc.__class__.__name__)
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "Identity token failed verification."
        ) from exc

    # X-ACTING-USER AND X-AUTH-EMAIL ARE GONE.
    if subject:
        raw = subject
    else:
        if request.headers.get("x-acting-user") or request.headers.get("x-auth-email"):
            log.warning("deny rid=%s reason=header-no-longer-read", rid)
        raw = ""

    if not raw:
        log.warning("deny rid=%s reason=no-principal %s %s", rid, request.method, request.url.path)
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "No verified identity. This service executes code on behalf of a "
            "named, Google-authenticated person; present a signed token.",
        )
    if not _EMAIL.match(raw):
        log.warning("deny rid=%s reason=malformed-principal %r", rid, raw[:64])
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Malformed acting user.")
    # Tier `operator` or above, from the roster -- not membership in a flat allowlist.
    if not authz.may(raw, "execute"):
        have = principals.tier_of(raw)
        log.warning(
            "deny rid=%s reason=%s email=%s tier=%s",
            rid,
            "not-on-roster" if have is None else "below-operator",
            raw,
            have or "-",
        )
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"{raw} may not execute code here (tier {have or 'none'}; operator required).",
        )
    # This service runs arbitrary code, so "whose code ran" deserves a positive
    # record and not just a trail of refusals.
    log.info("allow rid=%s email=%s %s %s", rid, raw, request.method, request.url.path)
    return raw
