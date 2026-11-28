"""Task grants: verification is separate from live resource authorization."""

from dataclasses import dataclass
from collections.abc import Callable

import jwt

TYPE = "beepboop-task+jwt"
MAX_TTL = 300


@dataclass(frozen=True)
class PrincipalContext:
    principal_id: str
    actor: str
    task_id: str
    audience: str
    operations: frozenset[str]
    resource: str
    expires_at: int
    grant_id: str


def text(claims, name):
    value = claims.get(name)
    if not isinstance(value, str) or not value or len(value) > 512:
        raise jwt.InvalidTokenError(f"Invalid {name}")
    return value


def trusted_key(token: str, jwks: dict, *, token_type: str = TYPE):
    # Unverified header selects only a key from operator-controlled input.
    # Never follow jku/x5u URLs or accept an algorithm chosen by the sender.
    header = jwt.get_unverified_header(token)
    if header.get("alg") != "EdDSA" or header.get("typ") != token_type:
        raise jwt.InvalidTokenError("Wrong token profile")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise jwt.InvalidTokenError("Missing key ID")
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        raise jwt.InvalidTokenError("Invalid trusted key set")
    matches = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
    if len(matches) != 1:
        raise jwt.InvalidTokenError("Unknown or ambiguous key ID")
    return public_jwk(matches[0])


def public_jwk(key: dict):
    if (
        key.get("kty") != "OKP"
        or key.get("crv") != "Ed25519"
        or key.get("use", "sig") != "sig"
        or key.get("alg", "EdDSA") != "EdDSA"
        or "d" in key
        or key.get("key_ops", ["verify"]) != ["verify"]
    ):
        raise jwt.InvalidTokenError("Invalid verification key")
    return jwt.PyJWK.from_dict(key, algorithm="EdDSA").key


def verify_grant(
    token: str,
    *,
    jwks: dict,
    issuer: str,
    audience: str,
    authenticated_actor: str,
    operation: str,
    resource: str,
    require_current: Callable[[str, int], None],
) -> PrincipalContext:
    claims = jwt.decode(
        token,
        trusted_key(token, jwks),
        algorithms=["EdDSA"],
        issuer=issuer,
        audience=audience,
        options={"require": ["iss", "sub", "aud", "iat", "exp", "jti"], "strict_aud": True},
    )
    principal = text(claims, "sub")
    actor = text(claims, "actor")
    task = text(claims, "task_id")
    grant = text(claims, "jti")
    bound_resource = text(claims, "resource")
    issued, expires = claims["iat"], claims["exp"]
    deadline = claims.get("task_deadline")
    if (
        type(issued) is not int
        or type(expires) is not int
        or type(deadline) is not int
        or not 0 < expires - issued <= MAX_TTL
        or expires > deadline
    ):
        raise jwt.InvalidTokenError("Invalid grant lifetime")
    operations = claims.get("operations")
    if (
        not isinstance(operations, list)
        or not operations
        or len(operations) > 32
        or any(not isinstance(op, str) or not op or len(op) > 128 for op in operations)
        or len(operations) != len(set(operations))
        or "*" in operations
    ):
        raise jwt.InvalidTokenError("Invalid operations")
    if actor != authenticated_actor or resource != bound_resource or operation not in operations:
        raise jwt.InvalidTokenError("Delegation does not authorize this request")
    issued_ns = claims.get("issued_ns")
    if type(issued_ns) is not int or issued_ns // 1_000_000_000 != issued:
        raise jwt.InvalidTokenError("Invalid precise issuance time")
    try:
        require_current(principal, issued_ns)
    except ValueError as exc:
        raise jwt.InvalidTokenError("Revocation check failed") from exc
    return PrincipalContext(
        principal, actor, task, audience, frozenset(operations), bound_resource, expires, grant
    )
