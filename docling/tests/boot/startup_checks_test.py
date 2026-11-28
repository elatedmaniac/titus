"""Startup refuses configurations that would silently stop enforcing."""

from _check import check, summary  # noqa: E402

import os
import sys
from unittest.mock import patch


def revocation(selfcheck) -> None:
    for value in ("", "relative.json"):
        with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": value}):
            check(
                f"revocation path {value!r} refuses to start",
                selfcheck._revocation_is_configured() is not None,
            )
    with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": "/roster/revocations.json"}):
        check("an absolute revocation path passes", selfcheck._revocation_is_configured(), None)
    with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": ""}):
        try:
            selfcheck.run()
            refused = False
        except RuntimeError as exc:
            refused = "revocation projection is configured" in str(exc)
        check("startup as a whole refuses an unset revocation path", refused)


def main() -> int:
    from app import selfcheck
    from app.config import settings

    revocation(selfcheck)
    for path, want in (
        ("/tmp/selftest-docling", True),
        ("/tmp", False),
        ("/tmp/../data/docling", False),
        ("/data/docling", False),
    ):
        check(f"{path} {'is' if want else 'is not'} scratch storage", selfcheck.scratch(path), want)
    with (
        patch.object(settings, "authz_enabled", False),
        patch.object(settings, "data_dir", "/data/docling"),
    ):
        check(
            "authz disabled on real storage refuses to start",
            selfcheck._authz_is_enforced() is not None,
        )
    with (
        patch.object(settings, "authz_enabled", False),
        patch.object(settings, "data_dir", "/tmp/../data/docling"),
    ):
        check("...including through a /tmp/.. path", selfcheck._authz_is_enforced() is not None)
    with (
        patch.object(settings, "authz_enabled", False),
        patch.object(settings, "data_dir", "/tmp/selftest-docling"),
    ):
        check("authz may be disabled only in scratch storage", selfcheck._authz_is_enforced(), None)
    with (
        patch.object(settings, "authz_enabled", True),
        patch.object(settings, "data_dir", "/data/docling"),
    ):
        check("enforced authz passes", selfcheck._authz_is_enforced(), None)
    route_scopes()

    return summary()


def route_scopes() -> None:
    """Every route declares one grant scope; the task middleware's table is those routes."""
    from fastapi import Depends, FastAPI

    from app import authz, selfcheck
    from app.main import app

    check(
        "every route declares one scope, agreeing with task_http",
        selfcheck._every_route_declares_one_scope(),
        None,
    )
    check(
        "health is public: a service credential has no scope there",
        _raises(lambda: authz.operation(app, "GET", "/healthz")),
        True,
    )
    check("a representative read", authz.operation(app, "POST", "/search"), "read")
    check(
        "a representative write", authz.operation(app, "PUT", "/work/WI-0012/checkpoint"), "ingest"
    )
    check(
        "quarantine review has its own scope",
        authz.operation(app, "POST", f"/quarantine/{'a' * 64}/release"),
        "quarantine.release",
    )
    check(
        "an unknown route inherits nothing",
        _raises(lambda: authz.operation(app, "GET", "/documents/x/y/z")),
        True,
    )
    probe = FastAPI()

    @probe.get("/none")
    def none():
        return {}

    check("a route without a scope is refused", _raises(lambda: authz.route_scopes(probe)), True)
    probe = FastAPI()

    @probe.get("/two", dependencies=[Depends(authz.grant("read")), Depends(authz.grant("admin"))])
    def two():
        return {}

    check("a route with two scopes is refused", _raises(lambda: authz.route_scopes(probe)), True)


def _raises(fn) -> bool:
    try:
        fn()
    except ValueError:
        return True
    return False


if __name__ == "__main__":
    sys.exit(main())
