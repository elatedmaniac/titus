"""Approved graph calls with identity supplied exclusively by trusted request context."""

import asyncio
import hashlib
import json
import re
import secrets
import ssl
import time

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .config import settings
from .workload_identity import service_token
from .context import current


def configured():
    return bool(settings.data_broker_url)


def query_ids():
    with settings.data_broker_queries_file.open() as stream:
        registry = json.loads(stream.read(65537))
    if not isinstance(registry, dict) or not 0 < len(registry) <= 100:
        raise ValueError("Invalid graph query registry")
    if any(not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name) for name in registry):
        raise ValueError("Invalid graph query name")
    return sorted(registry)


def proof(body, identity, grant):
    with settings.data_broker_key_file.open("rb") as stream:
        key = serialization.load_pem_private_key(stream.read(8193), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Invalid graph agent key")
    kid = hashlib.sha256(key.public_key().public_bytes_raw()).hexdigest()[:16]
    now = int(time.time())
    return jwt.encode(
        {
            "iss": "discord-bot",
            "sub": "discord-bot",
            "aud": "capability-broker",
            "iat": now,
            "exp": now + 30,
            "jti": secrets.token_hex(16),
            "method": "POST",
            "path": "/invoke",
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "identity_sha256": hashlib.sha256(identity.encode()).hexdigest(),
            "grant_sha256": hashlib.sha256(grant.encode()).hexdigest(),
        },
        key,
        algorithm="EdDSA",
        headers={"kid": kid, "typ": "broker-agent-proof+jwt"},
    )


class BrokerRejected(Exception):
    def __init__(self, status):
        self.status = status


async def bounded_post(client, url, body, headers):
    # Both callers pass a URL from settings (link_url, data_broker_url) plus a literal path.
    # nosemgrep: project.python.httpx-url-not-fixed
    async with client.stream("POST", url, content=body, headers=headers) as response:
        if response.status_code != 200:
            raise BrokerRejected(response.status_code)
        payload = bytearray()
        async for chunk in response.aiter_bytes():
            payload.extend(chunk)
            if len(payload) > 65536:
                raise ValueError("Graph response exceeds limit")
        return json.loads(payload)


async def query(query_id):
    if not configured():
        return "Graph broker is not configured."
    ctx = current()
    try:
        if not isinstance(query_id, str) or query_id not in query_ids():
            return "Choose a query_id from the approved graph query list."
        verify = ssl.create_default_context(cafile=settings.data_broker_ca_file)
        async with (
            asyncio.timeout(20),
            httpx.AsyncClient(
                timeout=10, trust_env=False, follow_redirects=False, verify=verify
            ) as client,
        ):
            async with ctx.task_grant_lock:
                bundle = ctx.task_grants.get("data-broker")
                if (
                    bundle is None
                    or min(bundle["expires_at"], bundle["identity_expires_at"]) <= time.time() + 15
                ):
                    bundle = await bounded_post(
                        client,
                        settings.link_url.rstrip("/") + "/internal/broker-session",
                        json.dumps(
                            {
                                "discord_id": ctx.discord_id,
                                "task_id": bundle["task_id"] if bundle else None,
                            }
                        ).encode(),
                        {
                            "Authorization": "Bearer "
                            + await service_token(
                                "identity", settings.link_internal_token, minimum=16
                            ),
                            "Content-Type": "application/json",
                        },
                    )
                    ctx.task_grants["data-broker"] = bundle
            body = json.dumps(
                {
                    "operation": "graph.fincen",
                    "resource": "graph:fincen",
                    "arguments": {"case": query_id},
                },
                separators=(",", ":"),
            ).encode()
            identity, grant = bundle["identity_token"], bundle["grants"]["data-broker"]
            result = await bounded_post(
                client,
                settings.data_broker_url.rstrip("/") + "/invoke",
                body,
                {
                    "Authorization": "Bearer " + identity,
                    "X-Task-Grant": grant,
                    "X-Agent-Proof": proof(body, identity, grant),
                    "Content-Type": "application/json",
                },
            )
            text = json.dumps(result, ensure_ascii=False)
            return text if len(text) <= 12000 else text[:12000] + "\n[Graph output truncated]"
    except BrokerRejected as exc:
        if exc.status == 401:
            ctx.task_grants.pop("data-broker", None)
            return "Graph authentication expired or is missing. Connect Google on the account's /broker-google page and retry."
        if exc.status == 403:
            return "Graph access denied for this account or task."
        if exc.status == 429:
            return "Graph service is busy; try again shortly."
        return "Graph service is unavailable."
    except (httpx.HTTPError, TimeoutError, OSError, ValueError, TypeError, KeyError):
        return "Graph service is unavailable."
