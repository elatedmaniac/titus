"""An approved task grant is spent only on the effect its approval pins."""

from _check import check_true, expect, summary  # noqa: E402

import base64
import hashlib
import time
from unittest.mock import AsyncMock, Mock, patch

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app import authz
from app.config import settings
from app.main import app
from beepboop_security.delegation import TYPE

authz.load_policy()
app.state.registry = Mock()

key = Ed25519PrivateKey.generate()
raw = key.public_key().public_bytes_raw()
public = base64.urlsafe_b64encode(raw).decode().rstrip("=")
kid = hashlib.sha256(raw).hexdigest()[:16]
secret = "test-independent-service-proof-1234567890"
now = time.time_ns()


def grant(operation, approval=None):
    claims = {
        "iss": "discord-link",
        "sub": "stable-uuid",
        "storage_alias": "eval@example.com",
        "actor": "discord-bot",
        "aud": "docling-ingest",
        "task_id": "task-test",
        "resource": "workspace:public",
        "operations": [operation],
        "iat": now // 1000000000,
        "issued_ns": now,
        "exp": now // 1000000000 + 120,
        "task_deadline": now // 1000000000 + 900,
        "jti": "one",
    }
    if approval is not None:
        claims["approval"] = approval
    return {
        "Authorization": "Bearer "
        + jwt.encode(claims, key, algorithm="EdDSA", headers={"typ": TYPE, "kid": kid}),
        "X-Service-Token": secret,
    }


def approved(tool, **bind):
    return {"id": "APR-00000000000a", "tool": tool, "bind": bind}


with (
    patch.object(settings, "task_grants_required", True),
    patch.object(settings, "task_actor_token", secret),
    patch.object(settings, "agent_token_public_key", public),
    patch.object(settings, "public_corpus_owner", "eval@example.com"),
    patch.object(settings, "allow_url_ingest", True),
    patch("app.principals.tier_of", return_value="admin"),
):
    client = TestClient(app, raise_server_exceptions=False)
    refused = "Request differs from the approved call"

    def delete(doc_id, approval=None):
        return client.delete(f"/documents/{doc_id}", headers=grant("delete", approval))

    # Without an approval the binding check is silent (other gates still apply).
    expect(refused not in delete("d-91").text)
    expect(refused not in delete("d-91", approved("rag_delete", doc_id="d-91")).text)
    other = delete("d-92", approved("rag_delete", doc_id="d-91"))
    check_true(other.text, other.status_code == 403 and refused in other.text)
    # An approval for a different effect (a URL ingest) cannot delete anything.
    stray = delete("d-91", approved("rag_ingest_url", url="https://example.org/a"))
    check_true(stray.text, stray.status_code == 403 and refused in stray.text)

    # Nor is it accepted by a sibling route that never binds approvals at all:
    # an upload shares the ingest operation with /documents/url but pins nothing.
    def upload(approval=None):
        return client.post(
            "/documents",
            headers=grant("ingest", approval),
            files={"file": ("a.txt", b"hello", "text/plain")},
        )

    sibling = upload(approved("rag_ingest_url", url="https://example.org/a"))
    check_true(sibling.text, sibling.status_code == 403 and refused in sibling.text)
    expect(refused not in upload().text)

    def ingest(url, approval=None):
        return client.post("/documents/url", headers=grant("ingest", approval), json={"url": url})

    # The fetch is stubbed out: only the decision before it matters here.
    with patch("app.main._fetch_detailed_for_route", AsyncMock(side_effect=RuntimeError)):
        pinned = approved("rag_ingest_url", url="https://example.org/a")
        expect(refused not in ingest("https://example.org/a", pinned).text)
        swapped = ingest("https://example.org/b", pinned)
        check_true(swapped.text, swapped.status_code == 403 and refused in swapped.text)
        # The URL is compared as sent: a normalized spelling is a different call.
        spelled = ingest(
            "https://example.org", approved("rag_ingest_url", url="https://example.org/")
        )
        check_true(spelled.text, spelled.status_code == 403)
raise SystemExit(summary())
