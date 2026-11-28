"""Invariants this service must satisfy to be worth starting."""

from __future__ import annotations

import logging

from . import agent_token
from .config import settings

PREFIX = "DS_"
log = logging.getLogger("ds-kernel.selfcheck")


def _public_key_parses() -> str | None:
    """The configured verification key must actually be a key."""
    if not agent_token.enabled():
        return None
    try:
        from beepboop_security.tokens import validate_key_configuration

        validate_key_configuration(settings.agent_token_public_key)
    except Exception as exc:  # noqa: BLE001
        return f"agent_token_public_key is not a usable Ed25519 key: {exc.__class__.__name__}"
    return None


def _identity_is_configured() -> str | None:
    """Refuse to run arbitrary code with no way to identify who asked for it."""
    import os

    if os.environ.get("DS_SELFCHECK_ALLOW_NO_IDENTITY", "").strip():
        return None
    if not agent_token.enabled():
        return (
            "no identity source: set DS_AGENT_TOKEN_PUBLIC_KEY. X-Acting-User is "
            "no longer read, so every request would be refused"
        )
    return None


def _audience_is_set() -> str | None:
    if agent_token.enabled() and not settings.agent_token_audience.strip():
        return "agent_token_audience is empty; audience binding would not be enforced"
    return None


def _revocation_is_configured() -> str | None:
    from . import revocations

    return revocations.configuration_problem()


CHECKS = (
    ("the revocation projection is configured", _revocation_is_configured),
    ("agent token public key parses", _public_key_parses),
    ("an identity source is configured", _identity_is_configured),
    ("agent token audience is set", _audience_is_set),
)


def run() -> None:
    failures = []
    for name, check in CHECKS:
        # A check that RAISES rather than reporting would hide every check after
        # it, turning a full diagnosis into one stack trace.
        try:
            problem = check()
        except Exception as exc:  # noqa: BLE001
            problem = f"check itself raised: {exc.__class__.__name__}: {exc}"
        if problem:
            failures.append(f"{name}: {problem}")
        else:
            log.info("selfcheck ok: %s", name)
    if failures:
        raise RuntimeError(
            "startup invariants failed, refusing to serve:\n  - " + "\n  - ".join(failures)
        )


# ── the independent restatements ───────────────────────────────────────────── Everything above
# proves this service agrees with itself.

from pathlib import Path  # noqa: E402

TESTS = Path(__file__).resolve().parents[1] / "tests"


def suites() -> dict:
    """Run tests/boot per `<PREFIX>SELFTEST`; return what /healthz reports."""
    from . import selftest

    return selftest.boot(TESTS / "boot", prefix=PREFIX)
