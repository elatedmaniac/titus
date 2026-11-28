"""Exercise routing with known cross-user IDs, including non-vector state."""

from _check import expect, summary  # noqa: E402

import tempfile
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

from fastapi.testclient import TestClient
from app import main, authz
from app.config import settings
from app.registry import Registry

with tempfile.TemporaryDirectory() as root:
    public, alice, bob = [Registry(Path(root) / name) for name in ("public", "alice", "bob")]
    for reg, title in ((public, "shared"), (alice, "secret"), (bob, "mine")):
        reg.upsert_document(
            "same-id", filename="paper.md", title=title, metadata={"ingested_by": title + "@x.io"}
        )
        reg.save_parsed("same-id", title)
    alice.upsert_document("alice-only", filename="secret.md", title="secret", metadata={})
    alice.create_job("alice-job", "alice-only", "completed", "secret.md")

    class Spaces:
        async def get(self, email):
            return NS(
                registry={"alice@x.io": alice, "bob@x.io": bob}[email],
                store=NS(count_chunks=lambda _: 1),
            )

    main.app.state.registry = public
    main.app.state.store = NS(count_chunks=lambda _: 1)
    main.app.state.workspaces = Spaces()
    authz.load_policy()

    def identity(request):
        return request.headers.get("x-test-user", "anonymous")

    with (
        patch.object(settings, "provisioner_url", "http://unused"),
        patch.object(authz, "principal_of", identity),
        patch.object(authz.principals, "tier_of", return_value="admin"),
    ):
        client = TestClient(main.app)
        h = {"x-rag-scope": "private", "x-test-user": "bob@x.io"}
        expect(client.get("/documents/alice-only", headers=h).status_code == 404)
        expect(client.get("/jobs/alice-job", headers=h).status_code == 404)
        expect(client.get("/jobs", headers=h).json() == [])
        expect(client.get("/documents/same-id", headers=h).json()["title"] == "mine")
        expect(client.get("/documents/same-id/markdown", headers=h).text == "mine")
        expect(
            client.get("/documents/same-id", headers={"x-test-user": "bob@x.io"}).json()["title"]
            == "shared"
        )
        expect(
            client.get("/documents/same-id", headers={**h, "x-test-user": "alice@x.io"}).json()[
                "title"
            ]
            == "secret"
        )
        expect(client.get("/metrics", headers=h).status_code == 400)
        expect(client.get("/work", headers=h).status_code == 400)
        expect(client.get("/documents", headers={"x-rag-scope": "private"}).status_code == 401)
        expect(client.get("/documents", headers={"x-rag-scope": "private_bob"}).status_code == 400)
from app.tenancy import Credential
from fastapi import HTTPException
import time

credential = Credential("alice@x.io", "private", True)
credential.value = {"expires": time.time() + 1000, "token": "previously-valid"}
for tier in (None, "reader"):
    with patch.object(authz.principals, "tier_of", return_value=tier):
        try:
            credential()
        except HTTPException as exc:
            expect(exc.status_code == 403)
        else:
            raise AssertionError("cached credential bypassed revocation/demotion")
raise SystemExit(summary())
