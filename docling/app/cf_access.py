"""Cloudflare Access JWT verification."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

import jwt
from jwt import PyJWKClient

from .config import settings

log = logging.getLogger("docling.cf_access")

_HEADER = "cf-access-jwt-assertion"
_COOKIE = "CF_Authorization"

_jwks_client: PyJWKClient | None = None


def enabled() -> bool:
    """True when the operator has supplied both values this needs."""
    return bool(settings.cf_access_aud.strip() and settings.cf_access_team_domain.strip())


def test_identity_headers_enabled() -> bool:
    """Explicit isolated-test accommodation; never valid with production storage."""
    opted_in = os.environ.get("INGEST_ALLOW_TEST_IDENTITY_HEADERS", "").lower() == "true"
    return opted_in and Path(settings.data_dir).resolve().is_relative_to(Path("/tmp"))  # noqa: S108  -- a comparison; nothing is created


def require_configuration() -> None:
    """Reject a partially configured optional browser identity source."""
    domain = bool(settings.cf_access_team_domain.strip())
    audience = bool(settings.cf_access_aud.strip())
    if domain != audience:
        raise RuntimeError(
            "INGEST_CF_ACCESS_TEAM_DOMAIN and INGEST_CF_ACCESS_AUD must be set together"
        )


def _client() -> PyJWKClient:
    global _jwks_client
    if _jwks_client is None:
        url = f"https://{settings.cf_access_team_domain}/cdn-cgi/access/certs"
        # cache_keys keeps the fetched set in memory; PyJWKClient refetches on a
        # kid it has not seen, so rotation is handled without a timer.
        _jwks_client = PyJWKClient(url, cache_keys=True)
        log.info("cf-access: JWKS client bound to %s", url)
    return _jwks_client


def _token_from(request: Any) -> str | None:
    """Cloudflare puts the same token in two places and documents accepting either."""
    tok = request.headers.get(_HEADER, "").strip()
    if tok:
        return tok
    tok = (request.cookies.get(_COOKIE) or "").strip()
    return tok or None


def verified_claims(request: Any) -> dict | None:
    """The full, signature-verified claim set from the Access token."""
    if not enabled():
        if _token_from(request) is not None:
            raise jwt.InvalidTokenError("Access verification is not configured")
        return None

    token = _token_from(request)
    if token is None:
        return None

    signing_key = _client().get_signing_key_from_jwt(token).key
    try:
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience=settings.cf_access_aud,
            issuer=f"https://{settings.cf_access_team_domain}",
            options={"require": ["exp", "iat", "aud", "iss"]},
        )
    except (jwt.InvalidAudienceError, jwt.InvalidIssuerError):
        # A mismatch here is almost always a configuration error, not an attack, and the bare
        # exception ("Invalid audience") gives an operator nothing to act on.
        try:
            # Diagnostics for a token already rejected: the claims are logged for the operator and
            # never used.
            # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode
            seen = jwt.decode(token, options={"verify_signature": False})
            log.error(
                "cf-access: token rejected — configured aud=%r iss=%r, "
                "token carries aud=%r iss=%r. If the Access application does "
                "not cover this hostname, add it there or set the matching "
                "AUD tag.",
                settings.cf_access_aud,
                f"https://{settings.cf_access_team_domain}",
                seen.get("aud"),
                seen.get("iss"),
            )
        except Exception:  # noqa: BLE001, S110 - diagnostics must never mask the real error
            pass
        raise

    from . import revocations

    try:
        revocations.check_claims(claims, cloudflare=True)
    except ValueError as exc:
        raise jwt.InvalidTokenError(str(exc)) from None
    return claims


def verified_email(request: Any) -> str | None:
    """The email claim from a fully verified Access JWT, or None."""
    claims = verified_claims(request)
    if claims is None:
        return None

    email = (claims.get("email") or "").strip().lower()
    if not email:
        # A token with no email is structurally valid but useless here -- and returning None
        # would fall through to the header, which is the downgrade this module refuses to allow.
        raise jwt.InvalidTokenError("Access token carries no email claim")
    return email


def identity(request: Any) -> dict:
    """Full identity from Cloudflare's /cdn-cgi/access/get-identity."""
    if not enabled():
        return {}
    cookie = (request.cookies.get(_COOKIE) or "").strip()
    if not cookie:
        return {}
    try:
        import httpx

        r = httpx.get(
            f"https://{settings.cf_access_team_domain}/cdn-cgi/access/get-identity",
            cookies={_COOKIE: cookie},
            timeout=5.0,
        )
        r.raise_for_status()
        data = r.json()
        return data if isinstance(data, dict) else {}
    except Exception as exc:  # noqa: BLE001 - decoration must never break the ceremony
        log.info("cf-access: get-identity unavailable (%s); continuing without profile", exc)
        return {}
