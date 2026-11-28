"""SSRF-guarded URL fetching."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx

from .config import settings
from public_http import UnsafeURLError, _checked_addresses, _pinned_request, assert_safe_url  # noqa: F401


@dataclass(frozen=True, slots=True)
class FetchResult:
    body: bytes
    filename: str
    content_type: str
    status_code: int
    final_url: str
    fetched_at: str
    etag: str | None = None
    last_modified: str | None = None

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()


async def fetch_document(url: str, max_bytes: int | None = None) -> tuple[bytes, str, str]:
    """Fetch a URL, returning (body, filename, content_type)."""
    result = await fetch_url(url, max_bytes=max_bytes)
    return result.body, result.filename, result.content_type


async def fetch_url(
    url: str,
    max_bytes: int | None = None,
    *,
    etag: str | None = None,
    last_modified: str | None = None,
) -> FetchResult:
    """Fetch bounded bytes and return the metadata needed to replay the fetch."""
    current = url
    conditional: dict[str, str] = {}
    if etag:
        conditional["If-None-Match"] = etag
    if last_modified:
        conditional["If-Modified-Since"] = last_modified
    async with httpx.AsyncClient(
        timeout=settings.fetch_timeout,
        follow_redirects=False,
        # No ambient proxy or netrc: every hop is pinned to an address checked here.
        trust_env=False,
        headers={"User-Agent": "strands-docling-ingest/1.0"},
    ) as client:
        for _hop in range(settings.max_redirects + 1):
            # Validate AND KEEP the addresses, then connect to one of them.
            addresses = _checked_addresses(current)
            response = await client.send(
                _pinned_request(client, current, addresses[0], headers=conditional), stream=True
            )

            if response.is_redirect and response.status_code != 304:
                location = response.headers.get("location")
                if not location:
                    raise UnsafeURLError("redirect without a Location header")
                current = str(httpx.URL(current).join(location))
                await response.aclose()
                continue

            fetched_at = datetime.now(UTC).isoformat()
            if response.status_code == 304:
                await response.aclose()
                return FetchResult(
                    b"",
                    "",
                    "",
                    304,
                    current,
                    fetched_at,
                    response.headers.get("etag") or etag,
                    response.headers.get("last-modified") or last_modified,
                )

            response.raise_for_status()
            limit = (
                settings.max_upload_bytes
                if max_bytes is None
                else min(max_bytes, settings.max_upload_bytes)
            )
            chunks: list[bytes] = []
            total = 0
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > limit:
                    await response.aclose()
                    raise ValueError(f"document exceeds {limit} bytes")
                chunks.append(chunk)
            body = b"".join(chunks)

            filename = _filename_from(response, current)
            content_type = response.headers.get("content-type", "").split(";")[0].strip()
            result = FetchResult(
                body,
                filename,
                content_type,
                response.status_code,
                current,
                fetched_at,
                response.headers.get("etag"),
                response.headers.get("last-modified"),
            )
            await response.aclose()
            return result

    raise UnsafeURLError(f"exceeded {settings.max_redirects} redirects")


def _filename_from(response: httpx.Response, url: str) -> str:
    """Best-effort filename. Never used as a filesystem path -- see storage.py,
    which names every artifact by doc_id -- so this is display metadata only."""
    disposition = response.headers.get("content-disposition", "")
    if "filename=" in disposition:
        candidate = disposition.split("filename=", 1)[1].strip().strip('"; ')
        if candidate:
            return candidate

    tail = urlparse(url).path.rsplit("/", 1)[-1]
    return tail or "document"
