"""Shared internal JWT verification. Service configuration stays in adapters."""

from __future__ import annotations

import base64
import json
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# Pinned, and part of the contract with the control plane's signer (control-plane/src/identity_signing.rs).
ISSUER = "discord-link"
ALGORITHM = "EdDSA"
TOKEN_TYPE = "strands+jwt"

# Standard bearer. Chosen over a bespoke header so the same event hook works
# when the bot speaks MCP, which uses exactly this.
_HEADER = "authorization"
_SCHEME = "bearer "

# Parsed public keys, keyed by their base64 text. The key is a 32-byte constant
# from config; this only avoids re-parsing it on every request.
_keys: dict[str, Ed25519PublicKey] = {}


def validate_key_configuration(configured: str) -> None:
    if not configured.lstrip().startswith("{"):
        public_key(configured)
        return
    from .delegation import public_jwk

    keys = json.loads(configured).get("keys")
    if not isinstance(keys, list) or not keys or len(keys) > 8:
        raise ValueError("Invalid trusted JWK set")
    seen = set()
    for key in keys:
        if not isinstance(key, dict):
            raise ValueError("Invalid public key")
        kid = key.get("kid")
        if not isinstance(kid, str) or not kid or kid in seen:
            raise ValueError("Missing or duplicate key ID")
        seen.add(kid)
        public_jwk(key)


def verification_key(token: str, configured: str, *, token_type: str = TOKEN_TYPE):
    """Use a configured raw legacy key or operator-controlled public JWK set."""
    if not configured.lstrip().startswith("{"):
        return public_key(configured)
    from .delegation import trusted_key

    # Both token profiles use the same pinned key type, with separate typ checks.
    validate_key_configuration(configured)
    return trusted_key(token, json.loads(configured), token_type=token_type)


def _b64decode(raw: str) -> bytes:
    """base64url without padding, as `pass` and `.env` carry it."""
    s = raw.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def public_key(raw: str) -> Ed25519PublicKey:
    if raw not in _keys:
        _keys[raw] = Ed25519PublicKey.from_public_bytes(_b64decode(raw))
    return _keys[raw]


def token_from(request: Any, header_name: str = _HEADER) -> str | None:
    """The bearer token, or None."""
    header = (request.headers.get(header_name) or "").strip()
    if header[: len(_SCHEME)].lower() != _SCHEME:
        return None
    return header[len(_SCHEME) :].strip() or None


def verify(token: str, *, key: str, audience: str) -> dict:
    """The claims of a fully verified token."""
    full = jwt.decode_complete(
        token,
        verification_key(token, key),
        algorithms=[ALGORITHM],
        audience=audience,
        issuer=ISSUER,
        options={"require": ["exp", "iat", "aud", "iss", "sub"]},
    )
    typ = (full["header"].get("typ") or "").lower()
    if typ != TOKEN_TYPE:
        raise jwt.InvalidTokenError(
            f"wrong token type {typ!r}: this endpoint accepts only {TOKEN_TYPE}"
        )
    claims = full["payload"]
    sub = (claims.get("sub") or "").strip().lower()
    if not sub:
        # Structurally valid and useless.
        raise jwt.InvalidTokenError("token carries no subject")
    claims["sub"] = sub
    from . import revocations

    try:
        revocations.check_claims(claims)
    except ValueError as exc:
        raise jwt.InvalidTokenError(str(exc)) from None
    return claims
