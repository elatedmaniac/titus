"""Invariants this service must satisfy to be worth starting."""

from __future__ import annotations

import logging

from . import agent_token
from .config import settings

PREFIX = "INGEST_"
log = logging.getLogger("docling.selfcheck")


def _public_key_parses() -> str | None:
    """The configured verification key must actually be a key."""
    if not agent_token.enabled():
        return None  # inert is a legitimate configuration, not a fault
    try:
        from beepboop_security.tokens import validate_key_configuration

        validate_key_configuration(settings.agent_token_public_key)
    except Exception as exc:  # noqa: BLE001
        return f"agent_token_public_key is not a usable Ed25519 key: {exc.__class__.__name__}"
    return None


def _audience_is_set() -> str | None:
    """An empty audience would accept a token minted for anyone."""
    if not agent_token.enabled():
        return None
    if not settings.agent_token_audience.strip():
        return "agent_token_audience is empty; audience binding would not be enforced"
    return None


def _no_identity_source_is_fatal() -> str | None:
    """Refuse to serve with no way to identify a caller at all."""
    import os

    if os.environ.get("INGEST_SELFCHECK_ALLOW_NO_IDENTITY", "").strip():
        return None
    from . import cf_access

    if not agent_token.enabled() and not cf_access.enabled():
        return (
            "no identity source configured: set INGEST_AGENT_TOKEN_PUBLIC_KEY "
            "or both INGEST_CF_ACCESS_* browser settings. "
            "X-Acting-User is no longer read, so every request would be anonymous"
        )
    return None


def _revocation_is_configured() -> str | None:
    from . import revocations

    return revocations.configuration_problem()


def scratch(path) -> bool:
    """True only for storage that really resolves under /tmp."""
    from pathlib import Path

    resolved = Path(path).resolve()
    # A comparison; nothing is created under /tmp here.
    return resolved.is_relative_to("/tmp") and resolved != Path("/tmp")  # noqa: S108


def _authz_is_enforced() -> str | None:
    """Disabling Cedar admits anonymous callers; only scratch test storage may do it."""
    if settings.authz_enabled or scratch(settings.data_dir):
        return None
    return "INGEST_AUTHZ_ENABLED=false outside /tmp storage would admit anonymous callers"


def _every_route_declares_one_scope() -> str | None:
    """Each route carries exactly one task-grant scope (authz.grant), and the bot's
    client-side table (task_http.operation, which it mints grants from) agrees with it."""
    import re

    from beepboop_security.task_http import operation as client_operation

    from . import authz
    from .main import app

    try:
        table = authz.route_scopes(app)
    except ValueError as exc:
        return str(exc)
    samples = {"doc_id": "d1", "item_id": "WI-0012", "job_id": "j1", "sha256": "a" * 64}
    drift = []
    for method, _, scope, template in table:
        path = re.sub(r"\{(\w+)\}", lambda m: samples.get(m[1], "x"), template)
        try:
            client = client_operation("docling-ingest", method, path)
        except ValueError:
            client = authz.PUBLIC
        if client != scope:
            drift.append(f"{method} {template}: route {scope}, task_http {client}")
    return "; ".join(drift) or None


CHECKS = (
    ("every route declares exactly one grant scope", _every_route_declares_one_scope),
    ("the revocation projection is configured", _revocation_is_configured),
    ("authorization is enforced outside scratch storage", _authz_is_enforced),
    ("agent token public key parses", _public_key_parses),
    ("agent token audience is set", _audience_is_set),
    ("at least one identity source is configured", _no_identity_source_is_fatal),
)


def run() -> None:
    """Raise if any invariant is broken. Logs what was verified either way."""
    failures = []
    for name, check in CHECKS:
        # A check that RAISES rather than reporting would abort the loop and hide
        # every check after it, turning a full diagnosis into one stack trace.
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
