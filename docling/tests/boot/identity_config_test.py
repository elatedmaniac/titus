"""Configuration loss and unsigned identity must never weaken production auth."""

from _check import expect, ok, summary  # noqa: E402

import os
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from app import cf_access, authz
from app.config import settings


def request(token=None):
    headers = [(b"x-auth-email", b"owner@example.com")]
    if token is not None:
        headers.append((b"cf-access-jwt-assertion", token.encode()))
    return Request({"type": "http", "headers": headers})


def main():
    with (
        patch.object(settings, "cf_access_team_domain", ""),
        patch.object(settings, "cf_access_aud", ""),
        patch.dict(os.environ, {"INGEST_ALLOW_TEST_IDENTITY_HEADERS": "false"}),
        patch.object(settings, "data_dir", Path("/tmp/auth-test")),
    ):
        # Defaults reject unsigned headers even with the historical test directory.
        try:
            result = authz.principal_of(request())
        except HTTPException as exc:
            expect(exc.status_code == 401)
        else:
            expect(result == "anonymous")
        ok()
        authz.startup_warning()
        ok()
        with patch.dict(os.environ, {"INGEST_ALLOW_TEST_IDENTITY_HEADERS": "true"}):
            authz.startup_warning()
            expect(authz.principal_of(request()) == "owner@example.com")
            ok()
            # Even an explicit test switch cannot enable headers on production data.
            with patch.object(settings, "data_dir", Path("/data/production")):
                expect(not cf_access.test_identity_headers_enabled())
                authz.startup_warning()
                expect(authz.principal_of(request()) == "anonymous")
                ok()
            try:
                authz.principal_of(request("invalid-jwt"))
            except HTTPException as exc:
                expect(exc.status_code == 401)
                ok()
            else:
                raise AssertionError("presented invalid JWT downgraded to test header")
        with (
            patch.object(settings, "cf_access_team_domain", "test.cloudflareaccess.com"),
            patch.object(settings, "cf_access_aud", "application-aud"),
        ):
            authz.startup_warning()
            ok()
        with (
            patch.object(settings, "cf_access_team_domain", "test.cloudflareaccess.com"),
            patch.object(settings, "cf_access_aud", ""),
        ):
            try:
                authz.startup_warning()
            except RuntimeError:
                ok()
            else:
                raise AssertionError("partial Access configuration was accepted")
    raise SystemExit(summary())


if __name__ == "__main__":
    main()
