"""authz.principal_of: the token is the identity; X-Acting-User never is.

The verifier itself (keys, audience, expiry, alg confusion) is shared/security/tests/test_tokens.py.
"""

import os
import sys

os.environ.setdefault("INGEST_QDRANT_URL", "http://qdrant.invalid:6333")

import base64  # noqa: E402

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from app import agent_token, authz  # noqa: E402
from app.config import settings  # noqa: E402
from _check import check, summary  # noqa: E402


class Req:
    def __init__(self, **headers):
        self.headers = {k.replace("_", "-").lower(): v for k, v in headers.items()}
        self.cookies = {}


KEY = Ed25519PrivateKey.generate()
PUB = base64.urlsafe_b64encode(KEY.public_key().public_bytes_raw()).decode().rstrip("=")


def mint(sub="max@x.io", aud="docling-ingest", key=KEY, **over):
    claims = {"iss": "discord-link", "sub": sub, "aud": aud, "iat": 1700000000, "exp": 4102444800}
    claims.update(over)
    return jwt.encode(claims, key, algorithm="EdDSA", headers={"typ": "strands+jwt", "kid": "k"})


def turn_on(on=True):
    settings.agent_token_public_key = PUB if on else ""
    settings.agent_token_audience = "docling-ingest"
    agent_token._keys.clear()


def main():
    print("docling principal resolution\n")

    turn_on()
    check("0. verification is configured for these cases", agent_token.enabled())

    # ── 2: the token is the identity; the header is present AND lying is present AND lying.
    check(
        "2. a forged X-Acting-User cannot override a valid token",
        authz.principal_of(
            Req(authorization=f"Bearer {mint()}", x_acting_user="attacker@evil.test")
        ),
        "max@x.io",
    )

    # ── 3: THE ONE THIS WAS ALL FOR ───────────────────────────────────────── Any container on
    # rag-net can set this header.
    check(
        "3. a forged X-Acting-User ALONE is anonymous — Cedar then denies it",
        authz.principal_of(Req(x_acting_user="attacker@evil.test")),
        "anonymous",
    )

    # ── 5b: a bad token is fatal, never a downgrade
    def raises_401(label, req):
        try:
            authz.principal_of(req)
            check(label, "ACCEPTED", "401")
        except HTTPException as exc:
            check(f"{label}  [{exc.status_code}]", exc.status_code, 401)

    # The downgrade this refuses: presenting deliberate rubbish must NOT drop the request onto
    # the header path.
    raises_401(
        "5b. a bad token does not fall through to a VALID-looking header",
        Req(authorization="Bearer rubbish", x_acting_user="max@x.io"),
    )

    # ── 6: THERE IS NO HEADER PATH LEFT ───────────────────────────────────── This used to
    # assert that with verification unconfigured the header worked exactly as before -- the
    # property that made the migration reversible.
    turn_on(False)
    check(
        "6. unconfigured is not a way back to the header — it is anonymous",
        authz.principal_of(Req(x_acting_user="Max@X.IO")),
        "anonymous",
    )
    turn_on()
    check(
        "6b. and configured, the same forged header is still anonymous",
        authz.principal_of(Req(x_acting_user="Max@X.IO")),
        "anonymous",
    )

    # ── 7: absence is still absence ─────────────────────────────────────────
    check("7. no credentials at all is anonymous", authz.principal_of(Req()), "anonymous")
    check(
        "7b. a non-bearer Authorization is treated as absent, not as a failure",
        authz.principal_of(Req(authorization="Basic abc")),
        "anonymous",
    )

    return summary()


if __name__ == "__main__":
    sys.exit(main())
