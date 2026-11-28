"""The identity rag-mcp presents to docling (docs/workload-credentials.md).

rag-mcp acts for one operator principal that the control plane configures; it
never names that principal itself. Every docling request carries two proofs,
exactly like the agent's own docling requests:

- `Authorization: Bearer <task grant>`: a docling-ingest grant with actor
  `rag-mcp`, obtained from `POST /workload/acting-token` with a workload token
  for `identity`. Grants live at most 300 s; refreshed with 2 minutes left.
- `X-Service-Token: <workload token>`: rag-mcp's own workload token for
  `docling-ingest`, which docling binds to the grant's actor.

The pre-minted RAG_MCP_AGENT_TOKEN is only a loudly logged fallback while it is
still configured; docling's task path refuses it, so it is not a working route.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from pathlib import Path

import httpx
import jwt
from beepboop_security import workload

log = logging.getLogger("rag-mcp.workload")
ACTING_PATH = "/workload/acting-token"
AUDIENCE = "docling-ingest"
ACTOR = "rag-mcp"
MAX_LIFETIME = 15 * 60
REFRESH_BEFORE = 120


def key_dir() -> Path:
    return Path(os.environ.get("RAG_MCP_WORKLOAD_KEY_DIR", "/data/rag-mcp/workload-identity"))


def ring():
    return workload.ring(key_dir() / "workload.sqlite3")


class ActingIdentity:
    def __init__(self, *, static: str = "", transport=None, clock=time.time) -> None:
        self._static = static
        self._transport = transport
        self._clock = clock
        self._workload = workload.WorkloadClient("rag-mcp", ring, transport=transport)
        self._token: str | None = None
        self._expires = 0.0
        self._lock = asyncio.Lock()

    def _fresh(self) -> str | None:
        if self._token and self._expires - self._clock() > REFRESH_BEFORE:
            return self._token
        return None

    async def token(self) -> str:
        """The current acting task grant (or, while configured, the static fallback)."""
        fresh = self._fresh()
        if fresh:
            return fresh
        async with self._lock:
            fresh = self._fresh()
            if fresh:
                return fresh
            try:
                self._token, self._expires = await self._exchange()
            except Exception as exc:  # noqa: BLE001 -- every failure is fail-closed.
                self._token, self._expires = None, 0.0
                if self._static:
                    log.error(
                        "acting grant unavailable reason=%s; "
                        "STATIC RAG_MCP_AGENT_TOKEN FALLBACK USED",
                        type(exc).__name__,
                    )
                    return self._static
                raise workload.WorkloadUnavailable("acting grant unavailable") from None
            return self._token

    async def service(self) -> str:
        """rag-mcp's own workload token for docling-ingest."""
        return await self._workload.token(AUDIENCE)

    def is_grant(self, token: str) -> bool:
        return not self._static or token != self._static

    async def _exchange(self) -> tuple[str, float]:
        credential = await self._workload.token("identity")
        async with workload.issuer_client(transport=self._transport) as http:
            response = await http.post(
                ACTING_PATH,
                json={"audience": AUDIENCE},
                headers={"Authorization": "Bearer " + credential},
            )
        if response.status_code in (401, 403):
            self._workload.forget("identity")
            raise workload.WorkloadUnavailable(f"identity refused ({response.status_code})")
        response.raise_for_status()
        body = response.json()
        grant = body.get("grant")
        if not isinstance(grant, str) or grant.count(".") != 2:
            raise workload.WorkloadUnavailable("invalid acting grant response")
        # The grant's own claims bound the cache; docling verifies the signature.
        header = jwt.get_unverified_header(grant)
        # Read only to bound this client's cache of its own grant; docling verifies the signature
        # on every use.
        # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode
        claims = jwt.decode(grant, options={"verify_signature": False})
        if (
            header.get("typ") != "beepboop-task+jwt"
            or claims.get("aud") != AUDIENCE
            or claims.get("actor") != ACTOR
            or type(claims.get("exp")) is not int
        ):
            raise workload.WorkloadUnavailable("acting grant has the wrong profile")
        expires = min(float(claims["exp"]), self._clock() + MAX_LIFETIME)
        if expires <= self._clock():
            raise workload.WorkloadUnavailable("acting grant already expired")
        return grant, expires


class ActingAuth(httpx.Auth):
    """Task grant plus rag-mcp's workload token on every docling request."""

    def __init__(self, identity: ActingIdentity) -> None:
        self._identity = identity

    async def async_auth_flow(self, request):
        grant = await self._identity.token()
        request.headers["Authorization"] = "Bearer " + grant
        if self._identity.is_grant(grant):
            request.headers["X-Service-Token"] = await self._identity.service()
        yield request

    def sync_auth_flow(self, request):
        raise RuntimeError("docling requests are asynchronous")


if __name__ == "__main__":
    import json

    # Public enrollment material only; the private key stays on its service volume.
    print(json.dumps(ring().jwks()))
