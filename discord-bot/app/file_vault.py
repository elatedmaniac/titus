"""Client for the file vault (file-vault/, docs/file-vault.md): resumable uploads of files up
to 15 GB into a content-addressed store.

The bot never carries a file's bytes. It creates an upload for a person it has admitted,
the person's browser sends the chunks to the vault through nginx, and the bot registers the
finished upload on its ticket. These are the bot's four calls.
"""

from __future__ import annotations

import httpx

from .config import settings

TIMEOUT = httpx.Timeout(20.0, connect=5.0)
# Tests substitute an httpx.MockTransport.
_transport: httpx.AsyncBaseTransport | None = None


class Refused(Exception):
    """The vault answered and said no; the text is safe to show."""

    def __init__(self, message: str, status: int):
        super().__init__(message)
        self.status = status


def configured() -> bool:
    return bool(settings.file_vault_url)


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=settings.file_vault_url, timeout=TIMEOUT, trust_env=False, transport=_transport
    )


def _answer(response: httpx.Response, *ok: int) -> dict:
    try:
        data = response.json()
    except ValueError:
        data = {}
    if response.status_code not in (ok or (200,)):
        raise Refused(
            str(data.get("error") or f"HTTP {response.status_code}")[:300], response.status_code
        )
    return data


async def create(owner: str, ticket: str, name: str, size: int, declared: str = "") -> dict:
    """Open an upload for `owner` on `ticket`. Returns it: id, size, offset, chunk."""
    body = {"owner": owner, "ticket": ticket, "name": name, "size": size, "declared": declared}
    async with _client() as client:
        return _answer(await client.post("/v1/uploads", json=body), 201)


async def upload(upload_id: str) -> dict:
    async with _client() as client:
        return _answer(await client.get(f"/v1/uploads/{upload_id}"))


async def register(upload_id: str) -> dict:
    """The finished upload is on its ticket: the vault keeps it for a year. Returns the file."""
    async with _client() as client:
        return _answer(await client.post(f"/v1/uploads/{upload_id}/registered", json={}))


async def usage(owner: str) -> dict:
    async with _client() as client:
        return _answer(await client.get("/v1/usage", params={"owner": owner}))
