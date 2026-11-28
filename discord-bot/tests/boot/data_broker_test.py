"""Trusted identity and signed broker requests, including denial without fallback."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
import hashlib
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import data_broker, tools, toolauthz, graph
from app.config import settings


async def run():
    toolauthz.load_policy()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        key = Ed25519PrivateKey.generate()
        (root / "key").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (root / "queries").write_text(json.dumps({"largest_filings": ["approved", {}]}))
        ctx = SimpleNamespace(discord_id="42", task_grant_lock=asyncio.Lock(), task_grants={})
        calls, proofs = [], []
        status = 200

        def handler(request):
            calls.append(request.url.path)
            if request.url.path == "/internal/broker-session":
                expect(json.loads(request.content) == {"discord_id": "42", "task_id": None})
                expect(request.headers["authorization"] == "Bearer " + settings.link_internal_token)
                return httpx.Response(
                    200,
                    json={
                        "expires_at": time.time() + 120,
                        "identity_expires_at": time.time() + 3600,
                        "task_id": "synthetic",
                        "identity_token": "synthetic-identity",
                        "grants": {"data-broker": "synthetic-grant"},
                    },
                )
            expect(request.url.path == "/invoke")
            expect(
                json.loads(request.content)
                == {
                    "operation": "graph.fincen",
                    "resource": "graph:fincen",
                    "arguments": {"case": "largest_filings"},
                }
            )
            claims = jwt.decode(
                request.headers["x-agent-proof"],
                key.public_key(),
                algorithms=["EdDSA"],
                audience="capability-broker",
                issuer="discord-bot",
            )
            expect(claims["body_sha256"] == hashlib.sha256(request.content).hexdigest())
            expect(claims["identity_sha256"] == hashlib.sha256(b"synthetic-identity").hexdigest())
            expect(claims["grant_sha256"] == hashlib.sha256(b"synthetic-grant").hexdigest())
            expect(claims["exp"] - claims["iat"] == 30)
            proofs.append(claims["jti"])
            return httpx.Response(status, json={"rows": [[1]]})

        original = httpx.AsyncClient

        def client(**kwargs):
            expect(kwargs["trust_env"] is False and kwargs["follow_redirects"] is False)
            return original(**kwargs, transport=httpx.MockTransport(handler))

        with (
            patch.object(settings, "data_broker_url", "http://127.0.0.1:8113"),
            patch.object(settings, "link_url", "http://127.0.0.1:8110"),
            patch.object(settings, "data_broker_key_file", root / "key"),
            patch.object(settings, "data_broker_queries_file", root / "queries"),
            patch.object(data_broker, "current", return_value=ctx),
            patch.object(httpx, "AsyncClient", side_effect=client),
        ):
            offered = {t["function"]["name"]: t["function"] for t in tools.build_tools("admin")}
            expect(
                set(offered) & {"graph_query", "graph_schema", "graph_write"}
                == {
                    "graph_query",
                    "graph_schema",
                    "graph_write",
                }
            )
            expect("cypher" in offered["graph_query"]["parameters"]["properties"])
            expect("query_id" not in offered["graph_query"]["parameters"]["properties"])
            expect(
                "graph_query" not in {t["function"]["name"] for t in tools.build_tools("reader")}
            )
            with patch.object(graph, "configured", return_value=False):
                expect(
                    not any(
                        t["function"]["name"] in {"graph_schema", "graph_query", "graph_write"}
                        for t in tools.build_tools("admin")
                    )
                )
            expect(json.loads(await data_broker.query("largest_filings")) == {"rows": [[1]]})
            await data_broker.query("largest_filings")
            expect(calls.count("/internal/broker-session") == 1 and len(set(proofs)) == 2)
            status = 403
            expect("denied" in await data_broker.query("largest_filings"))
            expect(calls[-1] == "/invoke")
            status = 401
            expect("Connect Google" in await data_broker.query("largest_filings"))
            expect("data-broker" not in ctx.task_grants)
            before = len(calls)
            expect("approved" in await data_broker.query("../../secret"))
            expect(len(calls) == before)
        with patch.object(settings, "data_broker_key_file", root / "key"):
            tampered_proof(key)
    raise SystemExit(summary())


def tampered_proof(key):
    """The proof binds the exact bytes sent: a tampered body or a rewritten body_sha256
    claim is detectable by a verifier holding the bot's public key."""
    import base64

    body = b'{"operation":"graph.fincen","arguments":{"case":"largest_filings"}}'
    token = data_broker.proof(body, "synthetic-identity", "synthetic-grant")
    claims = jwt.decode(token, key.public_key(), algorithms=["EdDSA"], audience="capability-broker")
    tampered = body.replace(b"largest_filings", b"all_filings_now")
    check_true(
        "tampered body: the signed body_sha256 no longer matches the bytes",
        claims["body_sha256"] != hashlib.sha256(tampered).hexdigest()
        and claims["body_sha256"] == hashlib.sha256(body).hexdigest(),
    )
    head, payload, sig = token.split(".")
    forged = dict(claims, body_sha256=hashlib.sha256(tampered).hexdigest())
    forged_payload = base64.urlsafe_b64encode(json.dumps(forged).encode()).rstrip(b"=").decode()
    rejected = False
    try:
        jwt.decode(
            f"{head}.{forged_payload}.{sig}",
            key.public_key(),
            algorithms=["EdDSA"],
            audience="capability-broker",
        )
    except jwt.InvalidSignatureError:
        rejected = True
    check_true("tampered proof: a rewritten body_sha256 claim fails the signature", rejected)
    other = Ed25519PrivateKey.generate()
    resigned = jwt.encode(forged, other, algorithm="EdDSA")
    rejected = False
    try:
        jwt.decode(resigned, key.public_key(), algorithms=["EdDSA"], audience="capability-broker")
    except jwt.InvalidSignatureError:
        rejected = True
    check_true("tampered proof: re-signing under another key fails too", rejected)


if __name__ == "__main__":
    asyncio.run(run())
