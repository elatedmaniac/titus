"""This bot's workload credentials for internal services (docs/workload-credentials.md).

Short-lived, audience-bound tokens replace the static shared secrets. A static
secret is used only when workload issuance fails AND that secret is still
configured, and every such use is logged loudly so the fallback can be retired.
"""

from __future__ import annotations

import logging

import httpx
from beepboop_security import workload

from . import inference_auth

log = logging.getLogger("workload.identity")
_client: workload.WorkloadClient | None = None


def client() -> workload.WorkloadClient:
    global _client
    if _client is None:
        _client = workload.WorkloadClient(
            "discord-bot", inference_auth.ring, publisher=inference_auth.PUBLISHER
        )
    return _client


async def service_token(audience: str, static: str = "", *, minimum: int = 32) -> str:
    """The credential for one receiving service; never a broader or different one."""
    try:
        return await client().token(audience)
    except workload.WorkloadUnavailable as exc:
        if len(static) >= minimum:
            log.error(
                "workload credential unavailable audience=%s reason=%s; "
                "STATIC SERVICE SECRET FALLBACK USED",
                audience,
                exc,
            )
            return static
        raise ValueError("Destination service credential unavailable") from None


class IdentityAuth(httpx.Auth):
    """`Authorization: Bearer` for the identity service, fetched per request."""

    def __init__(self, static: str = "") -> None:
        self._static = static

    async def async_auth_flow(self, request):
        token = await service_token("identity", self._static, minimum=16)
        request.headers["Authorization"] = "Bearer " + token
        yield request

    def sync_auth_flow(self, request):
        raise RuntimeError("Identity requests are asynchronous")


if __name__ == "__main__":
    import json

    # Public enrollment material only; the private key stays on its service volume.
    print(json.dumps(inference_auth.ring().jwks()))
