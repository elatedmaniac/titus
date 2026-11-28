"""Cloudflare Access JWT verification — app/cf_access.py."""

import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # /app, when run by path
import types

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from _check import check_true, summary  # noqa: E402
from app import cf_access
from app.config import settings

TEAM = "testteam.cloudflareaccess.com"
AUD = "aud-tag-for-this-application"
ISS = f"https://{TEAM}"
EMAIL = "operator@example.com"

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def mint(signing_key=None, *, aud=AUD, iss=ISS, email=EMAIL, ttl=300, drop=()):
    now = dt.datetime.now(tz=dt.UTC)
    claims = {
        "aud": aud,
        "iss": iss,
        "email": email,
        "iat": now,
        "exp": now + dt.timedelta(seconds=ttl),
    }
    for k in drop:
        claims.pop(k, None)
    return jwt.encode(claims, signing_key or key, algorithm="RS256")


class Req:
    """Minimal stand-in for starlette's Request: headers + cookies only."""

    def __init__(self, token=None, *, in_cookie=False):
        self.headers, self.cookies = {}, {}
        if token and in_cookie:
            self.cookies["CF_Authorization"] = token
        elif token:
            self.headers["cf-access-jwt-assertion"] = token


# Point the module at our keypair and application identity.
settings.cf_access_team_domain = TEAM
settings.cf_access_aud = AUD
cf_access._jwks_client = types.SimpleNamespace(
    get_signing_key_from_jwt=lambda tok: types.SimpleNamespace(key=key.public_key())
)


def expect_reject(token, why):
    """Only the verifier's own refusal counts: a TypeError or KeyError in the code under test is
    a bug, not a rejection."""
    try:
        cf_access.verified_email(Req(token))
    except jwt.PyJWTError:
        return
    raise AssertionError(f"accepted a token it should have rejected ({why})")


def expect_email(req, want=EMAIL):
    got = cf_access.verified_email(req)
    assert got == want, f"got {got!r}, wanted {want!r}"


def check(label, fn):
    """One case: `fn` asserts; any other exception is that case's failure, not the suite's."""
    try:
        fn()
    except Exception as e:  # noqa: BLE001 — reported and counted
        check_true(label, False, f"{type(e).__name__}: {e}")
    else:
        check_true(label, True)


print("cf-access verification")

check("valid token yields the email claim", lambda: expect_email(Req(mint())))

check(
    "token in the CF_Authorization cookie is accepted too",
    lambda: expect_email(Req(mint(), in_cookie=True)),
)

# The check that makes the whole exercise worthwhile: every Access application in a team is
# signed by the SAME keys, so a token for another app carries a genuine signature.
check(
    "token minted for a DIFFERENT Access application is rejected",
    lambda: expect_reject(mint(aud="some-other-application"), "wrong aud"),
)

check(
    "token from a different issuer is rejected",
    lambda: expect_reject(mint(iss="https://evil.cloudflareaccess.com"), "wrong iss"),
)

check("expired token is rejected", lambda: expect_reject(mint(ttl=-60), "expired"))

check(
    "token signed by an unknown key is rejected",
    lambda: expect_reject(mint(other_key), "bad signature"),
)

check(
    "token missing the aud claim is rejected", lambda: expect_reject(mint(drop=("aud",)), "no aud")
)

check("token missing exp is rejected", lambda: expect_reject(mint(drop=("exp",)), "no exp"))

# A signed token with no email is structurally fine but useless as a principal.
check(
    "valid signature with no email claim raises rather than returning None",
    lambda: expect_reject(mint(email=None, drop=("email",)), "no email claim"),
)

check(
    "no token present returns None (bot path carries none)", lambda: expect_email(Req(), want=None)
)


# Configuration loss cannot turn a presented token into a header fallback.
def _disabled():
    settings.cf_access_aud = ""
    try:
        assert cf_access.enabled() is False, "enabled() true with no aud"
        expect_reject(mint(), "unconfigured verifier")
        assert cf_access.verified_email(Req()) is None
    finally:
        settings.cf_access_aud = AUD


check("unconfigured rejects a presented token", _disabled)

sys.exit(summary())
