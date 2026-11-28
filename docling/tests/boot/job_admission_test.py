"""Actual HTTP admission persists verified identity, never caller ownership."""

from _check import check_true, expect, summary  # noqa: E402

import base64
import hashlib
import json
import tempfile
import time
from pathlib import Path
from unittest.mock import Mock, patch

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app import authz, main
from app.config import settings
from app.jobs import IngestPipeline
from app.registry import Registry

key = Ed25519PrivateKey.generate()
public = key.public_key().public_bytes_raw()
secret = "synthetic-service-credential-1234567890"
now = time.time_ns()


def headers(operation):
    grant = jwt.encode(
        {
            "iss": "discord-link",
            "sub": "stable-user",
            "storage_alias": "max@x.io",
            "aud": "docling-ingest",
            "actor": "discord-bot",
            "task_id": "task",
            "resource": "workspace:public",
            "operations": [operation],
            "iat": now // 10**9,
            "issued_ns": now,
            "exp": now // 10**9 + 300,
            "task_deadline": now // 10**9 + 900,
            "jti": "request",
        },
        key,
        algorithm="EdDSA",
        headers={"kid": hashlib.sha256(public).hexdigest()[:16], "typ": "beepboop-task+jwt"},
    )
    return {"Authorization": "Bearer " + grant, "X-Service-Token": secret}


with tempfile.TemporaryDirectory() as directory:
    registry = Registry(Path(directory))
    store = Mock(collection="research-docs")
    pipeline = IngestPipeline(Mock(), Mock(), store, registry)
    main.app.state.registry = registry
    main.app.dependency_overrides.update(
        {
            main.get_registry: lambda: registry,
            main.get_store: lambda: store,
            main.get_pipeline: lambda: pipeline,
        }
    )
    try:
        with (
            patch.object(settings, "task_grants_required", True),
            patch.object(settings, "task_actor_token", secret),
            patch.object(
                settings,
                "agent_token_public_key",
                base64.urlsafe_b64encode(public).decode().rstrip("="),
            ),
        ):
            authz.load_policy()
            client = TestClient(main.app)
            response = client.post(
                "/documents",
                headers=headers("ingest"),
                files={"file": ("test.txt", b"Synthetic", "text/plain")},
                data={"options": json.dumps({"metadata": {"ingested_by": "attacker@example.com"}})},
            )
            check_true(response.text, response.status_code == 202)
            job_id = response.json()["job_id"]
            manifest = registry.job_authorization(job_id)["manifest"]
            expect(manifest["actor"] == "max@x.io" and manifest["principal_id"] == "stable-user")
            expect(manifest["options"]["metadata"]["ingested_by"] == "max@x.io")
            expect("token" not in manifest and "grant" not in manifest)
            expect(client.delete("/jobs/" + job_id, headers=headers("ingest")).status_code == 401)
            cancelled = client.delete("/jobs/" + job_id, headers=headers("delete"))
            check_true(
                cancelled.text,
                cancelled.status_code == 200 and cancelled.json()["cancel_requested"],
            )
    finally:
        main.app.dependency_overrides.clear()
        registry._conn.close()


def merged_job_cancel():
    """Folded in from job_cancel_test.py: Human job cancellation checks ownership and preserves terminal jobs."""
    print("\n── job_cancel_test ──")
    from app.main import app, get_registry

    with tempfile.TemporaryDirectory() as directory:
        registry = Registry(Path(directory))
        registry.accept_job("one", "doc", "file.txt", {"actor": "owner@example.com"})
        app.dependency_overrides[get_registry] = lambda: registry
        try:
            with (
                patch.object(settings, "authz_enabled", False),
                patch("app.principals.is_at_least", return_value=False),
            ):
                client = TestClient(app)
                with patch("app.authz.principal_of", return_value="other@example.com"):
                    expect(client.delete("/jobs/one").status_code == 403)
                    expect(registry.get_job("one")["state"] == "queued")
                with patch("app.authz.principal_of", return_value="owner@example.com"):
                    expect(client.delete("/jobs/one").json()["cancel_requested"] is True)
                    expect(registry.get_job("one")["state"] == "cancel_requested")
                    registry.update_job("one", state="cancelled")
                    expect(client.delete("/jobs/one").json()["cancel_requested"] is False)
                    expect(client.delete("/jobs/missing").status_code == 404)
        finally:
            app.dependency_overrides.clear()
            registry._conn.close()


from _check import section as _section  # noqa: E402

_section(merged_job_cancel)
raise SystemExit(summary())
