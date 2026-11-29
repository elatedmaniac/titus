"""Workload assertions and user-bound inference tokens, never model-visible."""

import asyncio
import json
import logging
import secrets

import httpx
from beepboop_security import project_tls, workload
from beepboop_security.keyring import KeyRing

from .config import settings
from .context import current

TOKEN = "/oauth/inference/token"
KEYS = "/oauth/inference/keys"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
_lock = asyncio.Lock()


def ring():
    return KeyRing(
        settings.inference_key_dir / "workload.sqlite3",
        period=7 * 86400,
        propagation=600,
        overlap=120,
        require_registration=True,
    )


def assertion(path, keys=None):
    return workload.assertion(ring(), "discord-bot", path, keys)


# One publisher for this workload's keyring: inference and workload tokens share it,
# so a key acknowledged by either path is acknowledged for both.
PUBLISHER = workload.KeyPublisher(ring, "discord-bot", KEYS)


async def credential(scope):
    if settings.link_url.rstrip("/") != workload.ISSUER_URL:
        raise ValueError("Inference issuer must be the configured private identity service")
    async with (
        _lock,
        httpx.AsyncClient(
            base_url=settings.link_url,
            timeout=10,
            trust_env=False,
            follow_redirects=False,
            verify=project_tls.verify(settings.link_url),
        ) as client,
    ):
        # Registration acknowledgements gate local key activation, including after restart.
        await PUBLISHER.ensure(client)
        data = {
            "grant_type": "client_credentials",
            "client_id": "discord-bot",
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": assertion(TOKEN),
            "scope": scope,
        }
        if scope == "model.invoke":
            ctx = current()
            data.update(
                discord_id=settings.feed_owner_id
                if ctx.discord_id == "feed-poller"
                else ctx.discord_id,
                admitted_ns=str(ctx.admitted_ns),
            )
        response = await client.post(TOKEN, data=data)
        response.raise_for_status()
        result = response.json()
        if result.get("token_type") != "Bearer" or result.get("scope") != scope:
            raise ValueError("Invalid inference token response")
        return result["access_token"]


async def model_credential():
    if settings.model_base_url.rstrip("/") != "https://data-broker:8113/v1":
        raise ValueError("Inference model must use the private broker")
    return await credential("model.invoke")


async def attach(request):
    if (
        request.url.host != "data-broker"
        or request.url.port != 8113
        or request.url.scheme != "https"
    ):
        raise ValueError("Inference credentials cannot leave the private broker")
    scope = (
        "model.list"
        if request.method == "GET" and request.url.path == "/v1/models"
        else "model.invoke"
        if request.method == "POST" and request.url.path == "/v1/chat/completions"
        else None
    )
    if scope is None:
        raise ValueError("Unsupported inference operation")
    request.headers["Authorization"] = "Bearer " + await credential(scope)


def client():
    return httpx.AsyncClient(
        event_hooks={"request": [attach]},
        trust_env=False,
        follow_redirects=False,
        timeout=settings.request_timeout or None,
        verify=project_tls.verify(settings.model_base_url),
    )


async def worker():
    while True:
        try:
            await credential("model.list")
        except Exception as exc:  # noqa: BLE001 -- renewal failure never enables API-key fallback.
            logging.getLogger("inference.identity").error(
                "workload renewal failed: %s", type(exc).__name__
            )
        await asyncio.sleep(60 + secrets.randbelow(30))


if __name__ == "__main__":
    # Public enrollment material only; the private key stays on its service volume.
    print(json.dumps(ring().jwks()))
