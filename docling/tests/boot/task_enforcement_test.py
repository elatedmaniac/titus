"""Task enforcement at HTTP admission without workers or vector writes."""

from _check import check_true, expect, summary  # noqa: E402

import base64
import hashlib
import time
from unittest.mock import patch, Mock

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from app.main import app
from app.config import settings
from beepboop_security.delegation import TYPE

AUDIENCE = "docling-ingest"
RESOURCE = "workspace:public"
OPERATION = "read"
METHOD = "POST"
PATH = "/search"
BODY = {"query": "test"}

from app import authz

authz.load_policy()
app.state.registry = Mock()

key = Ed25519PrivateKey.generate()
raw = key.public_key().public_bytes_raw()
public = base64.urlsafe_b64encode(raw).decode().rstrip("=")
kid = hashlib.sha256(raw).hexdigest()[:16]
secret = "test-independent-service-proof-1234567890"
now = time.time_ns()
claims = {
    "iss": "discord-link",
    "sub": "stable-uuid",
    "storage_alias": "eval@example.com",
    "actor": "discord-bot",
    "aud": AUDIENCE,
    "task_id": "task-test",
    "resource": RESOURCE,
    "operations": [OPERATION],
    "iat": now // 1000000000,
    "issued_ns": now,
    "exp": now // 1000000000 + 120,
    "task_deadline": now // 1000000000 + 900,
    "jti": "one",
}


def token(**changes):
    return jwt.encode(
        {**claims, **changes}, key, algorithm="EdDSA", headers={"typ": TYPE, "kid": kid}
    )


with (
    patch.object(settings, "task_grants_required", True),
    patch.object(settings, "task_actor_token", secret),
    patch.object(settings, "agent_token_public_key", public),
):
    client = TestClient(app, raise_server_exceptions=False)

    def call(headers):
        return client.request(METHOD, PATH, headers=headers, json=BODY)

    expect(call({}).status_code in {401, 403})
    expect(call({"Authorization": "Bearer " + token()}).status_code == 401)
    for change in (
        {"actor": "rag-mcp"},
        {"aud": "other"},
        {"resource": "other"},
        {"operations": ["delete"]},
        {"exp": claims["iat"] - 1},
        {"storage_alias": ""},
    ):
        expect(
            call(
                {"Authorization": "Bearer " + token(**change), "X-Service-Token": secret}
            ).status_code
            == 401
        )
    # A correctly scoped token passes cryptographic admission, then encounters
    # the existing roster gate (synthetic user is intentionally not authorized).
    with patch("app.principals.tier_of", return_value=None):
        result = call({"Authorization": "Bearer " + token(), "X-Service-Token": secret})
        check_true(result.text, result.status_code == 403)

        # The bot's workload token replaces the static secret (docs/workload-credentials.md).
        def workload(**changes):
            t = int(time.time())
            body = {
                "iss": "urn:vulkan:workload-issuer",
                "sub": "discord-bot",
                "aud": AUDIENCE,
                "iat": t,
                "nbf": t,
                "exp": t + 300,
                "jti": "b" * 32,
                "gen": 1,
                **changes,
            }
            return jwt.encode(
                body, key, algorithm="EdDSA", headers={"typ": "workload+jwt", "kid": kid}
            )

        grant = {"Authorization": "Bearer " + token()}
        expect(call(grant | {"X-Service-Token": workload()}).status_code == 403)
        for change in ({"sub": "rag-mcp"}, {"aud": "ds-kernel"}, {"iss": "discord-link"}):
            expect(call(grant | {"X-Service-Token": workload(**change)}).status_code == 401)
        # A task grant is never accepted as a workload token.
        expect(call(grant | {"X-Service-Token": token()}).status_code == 401)
    # With the static secret retired, only workload tokens authenticate the bot.
    with (
        patch.object(settings, "task_actor_token", ""),
        patch("app.principals.tier_of", return_value=None),
    ):
        expect(call(grant | {"X-Service-Token": secret}).status_code == 401)
        expect(call(grant | {"X-Service-Token": workload()}).status_code == 403)
raise SystemExit(summary())
