"""`/api/keys`: the VS Code extension's way to store or remove a person's own API keys
(app/user_credentials, docs/byok.md). Same admission as the session API (the verified Access
identity), per person rather than owner only: a key belongs to whoever registered it. The
value is forwarded to the control plane once and never echoed; responses carry names only.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import user_credentials

log = logging.getLogger("discord-bot.keys-api")


def _error(status: int, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": message, **extra}, status)


def _email(request: Request) -> str:
    from . import session_api

    email, _ns, _left = session_api._gate(request)
    return str(email).strip().lower()


async def _body(request: Request) -> dict[str, Any] | JSONResponse:
    try:
        body = await request.json()
    except ValueError:
        return _error(400, "the body must be a JSON object")
    if not isinstance(body, dict):
        return _error(400, "the body must be a JSON object")
    return body


def _view(rows: list[dict]) -> list[dict]:
    return [
        {
            "name": str(r.get("name", "")),
            "created_ns": int(r.get("created_ns") or 0),
            "verified_ns": r.get("verified_ns"),
            "status": str(r.get("status") or ("verified" if r.get("verified_ns") else "stored")),
        }
        for r in rows
    ]


async def list_keys(request: Request) -> JSONResponse:
    """GET /api/keys -> {keys: [{name, created_ns, verified_ns}], providers: [...]}"""
    email = _email(request)
    try:
        rows = await user_credentials.listing(email)
    except httpx.HTTPError:
        return _error(503, "credential store unavailable")
    providers = [
        {
            "name": p.name,
            "label": p.label,
            "where": p.where,
            "metered": p.name in user_credentials.METERED,
            "operator_fallback": bool(user_credentials.operator_fallback(p.name)),
        }
        for p in user_credentials.PROVIDERS.values()
    ]
    return JSONResponse({"keys": _view(rows), "providers": providers})


async def set_key(request: Request) -> JSONResponse:
    """POST /api/keys {name, value} -> {name, verified} (the API admits GET, POST and DELETE)"""
    email = _email(request)
    body = await _body(request)
    if isinstance(body, JSONResponse):
        return body
    name = str(body.get("name") or "")
    value = str(body.get("value") or "").strip()
    if set(body) - {"name", "value"} or not user_credentials.valid_name(name):
        return _error(400, "name must be a provider id or source:<id>")
    problem = user_credentials.valid_value(name, value)
    if problem:
        return _error(400, problem)
    try:
        user_credentials.bound_hosts(name)
    except ValueError as exc:
        return _error(400, str(exc))
    outcome = await user_credentials.checked_probe(email, name, value)
    if outcome == "refused":
        return _error(422, "the provider refused that key")
    try:
        await user_credentials.remember(email, name, value)
        if outcome == "ok":
            await user_credentials.set_status(email, name, "verified")
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (400, 403):
            return _error(403, "not a linked person, or the name is refused")
        return _error(503, "credential store unavailable")
    except httpx.HTTPError:
        return _error(503, "credential store unavailable")
    log.info("credential set email=%s name=%s probe=%s source=api", email, name, outcome)
    return JSONResponse({"name": name, "verified": outcome == "ok", "probe": outcome})


async def clear_key(request: Request) -> JSONResponse:
    """DELETE /api/keys/{name} (`*` removes all) -> {removed}"""
    email = _email(request)
    name = str(request.path_params.get("name") or "")
    if name != "*" and not user_credentials.valid_name(name):
        return _error(400, "name must be a provider id, source:<id> or *")
    try:
        removed = await user_credentials.clear(email, name)
    except httpx.HTTPError:
        return _error(503, "credential store unavailable")
    log.info("credential clear email=%s name=%s removed=%d source=api", email, name, removed)
    return JSONResponse({"removed": removed})


def routes() -> list[Route]:
    return [
        Route("/api/keys", list_keys, methods=["GET"]),
        Route("/api/keys", set_key, methods=["POST"]),
        Route("/api/keys/{name}", clear_key, methods=["DELETE"]),
    ]


_ERR = {"description": "Refused", "content": {"application/json": {"schema": {"type": "object"}}}}
_KEY = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "created_ns": {"type": "integer"},
        "verified_ns": {"type": ["integer", "null"]},
        "status": {"type": "string", "enum": ["stored", "verified", "invalid"]},
    },
}
PATHS: dict[str, Any] = {
    "/api/keys": {
        "get": {
            "summary": "Your stored API keys (names only) and the providers that take one",
            "responses": {
                "200": {
                    "description": "OK",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "keys": {"type": "array", "items": _KEY},
                                    "providers": {"type": "array", "items": {"type": "object"}},
                                },
                            }
                        }
                    },
                },
                "503": _ERR,
            },
        },
        "post": {
            "summary": "Store your own key for a provider; probed once, sealed per principal",
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "required": ["name", "value"],
                            "properties": {
                                "name": {"type": "string"},
                                "value": {"type": "string", "writeOnly": True},
                            },
                        }
                    }
                },
            },
            "responses": {
                "200": {
                    "description": "Stored",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string"},
                                    "verified": {"type": "boolean"},
                                    "probe": {
                                        "type": "string",
                                        "enum": ["ok", "refused", "unreachable", "budget"],
                                    },
                                },
                            }
                        }
                    },
                },
                "400": _ERR,
                "403": _ERR,
                "422": _ERR,
                "503": _ERR,
            },
        },
    },
    "/api/keys/{name}": {
        "delete": {
            "summary": "Remove one stored key (`*`: all of them)",
            "parameters": [
                {"name": "name", "in": "path", "required": True, "schema": {"type": "string"}}
            ],
            "responses": {
                "200": {
                    "description": "Removed",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"removed": {"type": "integer"}},
                            }
                        }
                    },
                },
                "400": _ERR,
                "503": _ERR,
            },
        }
    },
}
