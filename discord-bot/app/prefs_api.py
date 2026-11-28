"""`/api/prefs`: the person's stated preferences (app/preferences) from the settings page.

Preferences reach the system prompt, so the value rules are the store's own and apply here
unchanged: a fixed key set, a kind-typed value, short, no colon, no run of free text
(`preferences.Preference`), plus the hidden-character screen (`text_guard.guard`) before
anything is kept. Responses carry the rendered template line, never raw client text.
"""

from __future__ import annotations

import logging
from typing import Any

from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import preferences, text_guard

log = logging.getLogger("discord-bot.prefs-api")


def _email(request: Request) -> str:
    from . import session_api

    email, _ns, _left = session_api._gate(request)
    return str(email).strip().lower()


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status)


def _row(pref: preferences.Preference, at: float) -> dict[str, Any]:
    return {"key": pref.key, "value": pref.value, "rendered": pref.render(), "stated_at": at}


async def list_prefs(request: Request) -> JSONResponse:
    """GET /api/prefs -> {prefs: [{key, value, rendered, stated_at}], keys: [{key, kind, about}]}"""
    email = _email(request)
    return JSONResponse(
        {
            "prefs": [_row(p, at) for p, at in preferences.listing(email)],
            "keys": [
                {"key": k, "kind": kind, "about": about}
                for k, (kind, about) in preferences.KEYS.items()
            ],
        }
    )


async def set_pref(request: Request) -> JSONResponse:
    """POST /api/prefs {key, value} -> the stored row"""
    email = _email(request)
    try:
        body = await request.json()
    except ValueError:
        return _error(400, "the body must be a JSON object")
    if not isinstance(body, dict) or set(body) != {"key", "value"}:
        return _error(400, "the body is exactly {key, value}")
    value = body["value"]
    if isinstance(value, str):
        if len(value) > 240:
            return _error(400, "value too long")
        value = text_guard.guard(value, "user", "preference")
    elif not isinstance(value, (int, list)) or isinstance(value, bool):
        return _error(400, "value is a string, a whole number or a list of names")
    try:
        pref = preferences.Preference(key=body["key"], value=value)
    except (ValidationError, ValueError) as exc:
        reasons = (
            "; ".join(e.get("msg", "").removeprefix("Value error, ") for e in exc.errors())
            if isinstance(exc, ValidationError)
            else str(exc)
        )
        return _error(400, reasons[:200] or "refused")
    preferences.remember(email, pref, source="settings-page")
    log.info("preference set email=%s key=%s source=api", email, pref.key)
    rows = {p.key: (p, at) for p, at in preferences.listing(email)}
    stored, at = rows[pref.key]
    return JSONResponse(_row(stored, at))


async def clear_pref(request: Request) -> JSONResponse:
    """DELETE /api/prefs/{key} (`*` clears all) -> {removed}"""
    email = _email(request)
    key = str(request.path_params.get("key") or "")
    if key != "*" and key not in preferences.KEYS:
        return _error(400, "unknown preference")
    removed = preferences.forget(email, None if key == "*" else key)
    log.info("preference clear email=%s key=%s removed=%d source=api", email, key, removed)
    return JSONResponse({"removed": removed})


def routes() -> list[Route]:
    return [
        Route("/api/prefs", list_prefs, methods=["GET"]),
        Route("/api/prefs", set_pref, methods=["POST"]),
        Route("/api/prefs/{key}", clear_pref, methods=["DELETE"]),
    ]


_ERR = {"description": "Refused", "content": {"application/json": {"schema": {"type": "object"}}}}
_PREF = {
    "type": "object",
    "properties": {
        "key": {"type": "string", "enum": list(preferences.KEYS)},
        "value": {},
        "rendered": {"type": "string"},
        "stated_at": {"type": "number"},
    },
}
PATHS: dict[str, Any] = {
    "/api/prefs": {
        "get": {
            "summary": "Your stated preferences and the keys with their kinds",
            "responses": {
                "200": {
                    "description": "OK",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "prefs": {"type": "array", "items": _PREF},
                                    "keys": {"type": "array", "items": {"type": "object"}},
                                },
                            }
                        }
                    },
                }
            },
        },
        "post": {
            "summary": "State one preference; validated against its key's kind, never free text",
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "required": ["key", "value"],
                            "properties": {
                                "key": {"type": "string", "enum": list(preferences.KEYS)},
                                "value": {},
                            },
                        }
                    }
                },
            },
            "responses": {
                "200": {
                    "description": "Stored",
                    "content": {"application/json": {"schema": _PREF}},
                },
                "400": _ERR,
            },
        },
    },
    "/api/prefs/{key}": {
        "delete": {
            "summary": "Clear one preference (`*`: all)",
            "parameters": [
                {"name": "key", "in": "path", "required": True, "schema": {"type": "string"}}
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
            },
        }
    },
}
