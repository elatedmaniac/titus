"""`/api/account` and `/api/approvals`: what the settings page shows about the signed-in person
(docs/settings-spa-plan.md). Same admission as the session API; everything here is the
person's own and nothing is free text from a client."""

from __future__ import annotations

import logging
import re
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import principals
from .config import settings

log = logging.getLogger("discord-bot.account-api")
_NAME = re.compile(r"^[A-Za-z0-9 _.\-]{1,64}$")


def _gate(request: Request) -> tuple[str, float]:
    from . import session_api

    email, _ns, remaining = session_api._gate(request)
    return str(email).strip().lower(), float(remaining)


async def account(request: Request) -> JSONResponse:
    """GET /api/account -> {email, tier, owner, expires_in, discord: {linked, name}}"""
    email, remaining = _gate(request)
    owner = str(settings.public_corpus_owner or "").strip().lower()
    linked, name = False, None
    bot = request.state.shared.get("bot")
    if bot is not None:
        try:
            person = await bot.link.person(email)
            discord_id = str((person or {}).get("discord_id") or "")
            profile = await bot.link.resolve_profile(discord_id) if discord_id.isdigit() else None
        except Exception as exc:  # noqa: BLE001 -- the identity service is down; say unlinked
            log.warning("account_profile_failed kind=%s", type(exc).__name__)
            profile = None
        if profile and str(profile.get("google_email", "")).lower() == email:
            linked = True
            shown = str(profile.get("name") or "")
            name = shown if _NAME.match(shown) else None
    return JSONResponse(
        {
            "email": email,
            "tier": principals.tier_of(email),
            "owner": email == owner,
            "expires_in": max(0, int(remaining)),
            "discord": {"linked": linked, "name": name},
        }
    )


async def approvals(request: Request) -> JSONResponse:
    """GET /api/approvals -> {approvals: [{session, id, title, detail, kind}]}: what waits on
    this person across their API sessions. Decisions go through the session route."""
    email, _remaining = _gate(request)
    sessions = request.state.shared.setdefault("sessions", {})
    out: list[dict[str, Any]] = []
    for (owner, name), session in sessions.items():
        if owner != email:
            continue
        for item in session.snapshot().get("approvals", []):
            out.append(
                {"session": name, **{k: item.get(k) for k in ("id", "title", "detail", "kind")}}
            )
    return JSONResponse({"approvals": out})


def routes() -> list[Route]:
    return [
        Route("/api/account", account, methods=["GET"]),
        Route("/api/approvals", approvals, methods=["GET"]),
    ]


_OK = lambda schema: {"description": "OK", "content": {"application/json": {"schema": schema}}}  # noqa: E731
PATHS: dict[str, Any] = {
    "/api/account": {
        "get": {
            "summary": "The signed-in person: email, tier, owner flag, Access time left, Discord link",
            "responses": {
                "200": _OK(
                    {
                        "type": "object",
                        "properties": {
                            "email": {"type": "string"},
                            "tier": {"type": ["string", "null"]},
                            "owner": {"type": "boolean"},
                            "expires_in": {"type": "integer"},
                            "discord": {
                                "type": "object",
                                "properties": {
                                    "linked": {"type": "boolean"},
                                    "name": {"type": ["string", "null"]},
                                },
                            },
                        },
                    }
                )
            },
        }
    },
    "/api/approvals": {
        "get": {
            "summary": "Approvals waiting on this person across their API sessions",
            "responses": {
                "200": _OK(
                    {
                        "type": "object",
                        "properties": {
                            "approvals": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "session": {"type": "string"},
                                        "id": {"type": "string"},
                                        "title": {"type": "string"},
                                        "detail": {"type": "string"},
                                        "kind": {"type": ["string", "null"]},
                                    },
                                },
                            }
                        },
                    }
                )
            },
        }
    },
}
