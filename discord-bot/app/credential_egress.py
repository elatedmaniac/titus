"""Requests under a person's own API key, without the key (docs/byok.md, "Key substitution").

This process never holds a stored key. `user_credentials.get` hands a tool a placeholder; the
tool builds its request as it would with the key, and the transport here notices the
placeholder and has the control plane send the request instead
(`POST /internal/credentials/send`): the control plane puts the key in, sends to a host the
key is bound to, and returns the provider's answer. A request with no placeholder goes out
directly, as before (an operator fallback key, or no key).

A placeholder is `tkp_` and 40 hex digits, an HMAC under a per-process secret of the person,
the provider and when the key was stored: stable while the key is, so caches keyed on "which
key" keep working, and meaningless to any other process. It routes only for the person it was
made for (`_owner`): a placeholder that reaches another person's turn is refused here.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import math
import re
import secrets
from typing import TYPE_CHECKING, Any

import httpx
import requests
from requests.adapters import BaseAdapter  # type: ignore[import-untyped]
from requests.structures import CaseInsensitiveDict  # type: ignore[import-untyped]

from .context import current

if TYPE_CHECKING:
    from .identity import LinkClient

PLACEHOLDER = re.compile(r"tkp_[0-9a-f]{40}")
# The control plane's ceiling (credential_egress.rs RESPONSE_MAX); a longer answer is refused.
RESPONSE_MAX = 25 * 1024 * 1024
BODY_MAX = 32 * 1024

_secret = secrets.token_bytes(32)
_owners: dict[str, tuple[str, str]] = {}
_link: LinkClient | None = None
# The loop the bot runs on, for the one synchronous caller (the SerpApi client, in a thread).
_loop: asyncio.AbstractEventLoop | None = None


class Refused(httpx.TransportError):
    """The control plane would not send the request; the message says why."""


def placeholder(email: str, name: str, created_ns: int) -> str:
    """The stand-in for `email`'s key `name` as stored at `created_ns`."""
    digest = hmac.new(_secret, f"{email}\0{name}\0{created_ns}".encode(), hashlib.sha256)
    token = "tkp_" + digest.hexdigest()[:40]
    _owners[token] = (email, name)
    return token


def owner(value: str) -> tuple[str, str] | None:
    """`(email, name)` when `value` is a live placeholder, else None."""
    return _owners.get(value)


def forget(email: str) -> None:
    """Stop routing one person's placeholders (their keys changed)."""
    for token in [t for t, (who, _) in _owners.items() if who == email]:
        _owners.pop(token, None)


def note_loop() -> None:
    global _loop
    _loop = asyncio.get_running_loop()


def _client() -> LinkClient:
    global _link
    if _link is None:
        from .identity import LinkClient

        _link = LinkClient()
    return _link


def _owner(url: str, headers: Any) -> tuple[str, str, str] | None:
    """`(placeholder, email, name)` for the one placeholder a request carries, None for a
    request with none. Refused: two different ones, one this process did not issue, one
    issued for another person than the turn's."""
    found = set(PLACEHOLDER.findall(url))
    for value in headers.values():
        found.update(PLACEHOLDER.findall(value))
    if not found:
        return None
    if len(found) > 1:
        raise Refused("a request can run under one key")
    token = found.pop()
    held = _owners.get(token)
    if held is None:
        raise Refused("this key is no longer on file")
    try:
        acting = current().google_email
    except RuntimeError:
        acting = held[0]
    if acting != held[0]:
        raise Refused("this key belongs to another person")
    return token, held[0], held[1]


_WHY = {
    403: "the key is not available to this person or host",
    404: "this key is no longer on file",
    409: "this key was stored before keys were bound to hosts; store it again with /keys set",
    413: f"the answer is larger than the {RESPONSE_MAX >> 20} MiB a keyed request may carry",
}


async def send(
    token: str,
    email: str,
    name: str,
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None = None,
    timeout: float = 30.0,
    max_bytes: int = RESPONSE_MAX,
) -> tuple[int, dict[str, str], bytes]:
    """Have the control plane send one request under `email`'s key `name`:
    `(status, headers, body)` as the provider answered. Raises an httpx error otherwise."""
    seconds = max(1, min(120, math.ceil(timeout)))
    described: dict[str, Any] = {
        "email": email,
        "name": name,
        "placeholder": token,
        "method": method,
        "url": url,
        "headers": headers,
        "timeout": seconds,
        "max_bytes": max(1, min(RESPONSE_MAX, int(max_bytes))),
    }
    if body is not None:
        described["body"] = body
    try:
        r = await _client().credential_send(described, seconds + 10.0)
    except httpx.TimeoutException as exc:
        raise httpx.ReadTimeout("the provider did not answer in time") from exc
    except httpx.HTTPError as exc:
        raise httpx.ConnectError("the key service is unreachable") from exc
    if r.status_code == 200 and "x-upstream-status" in r.headers:
        passed = {k: r.headers[k] for k in ("content-type", "retry-after") if k in r.headers}
        return int(r.headers["x-upstream-status"]), passed, r.content
    if r.status_code == 502:
        raise httpx.ConnectError("the provider is unreachable")
    if r.status_code == 504:
        raise httpx.ReadTimeout("the provider did not answer in time")
    raise Refused(
        _WHY.get(r.status_code, f"the key service refused the request (HTTP {r.status_code})")
    )


_HOP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding"}


class Transport(httpx.AsyncBaseTransport):
    """An httpx transport: a request carrying a placeholder goes through the control plane,
    any other request through `inner`."""

    def __init__(self, inner: httpx.AsyncBaseTransport | None = None) -> None:
        self._inner = inner or httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        held = _owner(str(request.url), request.headers)
        if held is None:
            return await self._inner.handle_async_request(request)
        token, email, name = held
        content = await request.aread()
        if len(content) > BODY_MAX:
            raise Refused("the request body is too large for a keyed request")
        limits = request.extensions.get("timeout") or {}
        status, headers, body = await send(
            token,
            email,
            name,
            request.method,
            str(request.url),
            {k: v for k, v in request.headers.items() if k.lower() not in _HOP},
            content.decode() if content else None,
            float(limits.get("read") or 30.0),
        )
        return httpx.Response(status, headers=headers, content=body, request=request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def client(**options: Any) -> httpx.AsyncClient:
    """An `httpx.AsyncClient` whose keyed requests leave through the control plane."""
    return httpx.AsyncClient(transport=Transport(), **options)


class RequestsAdapter(BaseAdapter):
    """The same for a `requests` session used from a worker thread (the SerpApi client);
    mounted only on a session whose key is a placeholder."""

    def send(
        self, request: requests.PreparedRequest, timeout: Any = None, **_: Any
    ) -> requests.Response:
        url = request.url or ""
        try:
            held = _owner(url, request.headers)
            if held is None or _loop is None:
                raise Refused("a keyed session sent a request without its key")
            token, email, name = held
            body = request.body
            sent = asyncio.run_coroutine_threadsafe(
                send(
                    token,
                    email,
                    name,
                    request.method or "GET",
                    url,
                    {k: v for k, v in request.headers.items() if k.lower() not in _HOP},
                    body.decode() if isinstance(body, bytes) else body,
                    float(timeout[1] if isinstance(timeout, tuple) else timeout or 30.0),
                ),
                _loop,
            )
            status, headers, content = sent.result()
        except httpx.TimeoutException as exc:
            raise requests.exceptions.Timeout(str(exc)) from exc
        except httpx.HTTPError as exc:
            raise requests.exceptions.ConnectionError(str(exc)) from exc
        response = requests.Response()
        response.status_code = status
        response.headers = CaseInsensitiveDict(headers)
        response._content = content
        response.url = PLACEHOLDER.sub("***", url)
        response.request = request
        response.reason = httpx.codes.get_reason_phrase(status)
        return response

    def close(self) -> None:
        return None
