"""Approval, audit and endpoint authentication for rag-mcp."""

from __future__ import annotations

import functools
import hmac
import logging
import os
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import BaseModel, Field

log = logging.getLogger("rag-mcp.guard")

ACTING = os.environ.get("RAG_MCP_ACTING_USER", "")

# THE SAME CLOSED VOCABULARY discord-bot uses.
OUTCOMES = (
    "ok",
    "empty",
    "unreachable",
    "refused",
    "invalid",
    "bad_args",
    "bad_json",
    "error",
    "unavailable",
    # Retain the shared outcome vocabulary.
    "busy",
    "declined",
    "throttled",
    # An ingest that outlived the poll cap and is STILL RUNNING.
    "pending",
)


class Failure(str):
    """A tool result that IS a failure, carrying its own classification."""

    __slots__ = ("outcome",)

    def __new__(cls, text: str, outcome: str) -> Failure:
        if outcome not in OUTCOMES:
            raise ValueError(f"unknown outcome {outcome!r}")
        obj = super().__new__(cls, text)
        obj.outcome = outcome
        return obj


def outcome_of(result: object) -> str:
    """The outcome of any tool return. Non-Failure means it succeeded."""
    return getattr(result, "outcome", "ok")


# ── approval ─────────────────────────────────────────────────────────────────
MUTATING = frozenset(
    {
        "rag_delete",
        "rag_ingest_url",
        "rag_ingest_arxiv",
        "rag_ingest_pmc",
    }
)

# Default ON. Turning it off is a deliberate, logged choice for a deployment
# whose client genuinely cannot elicit and that accepts an unattended corpus.
REQUIRE_APPROVAL = os.environ.get("RAG_MCP_REQUIRE_APPROVAL", "true").lower() not in (
    "0",
    "false",
    "no",
    "off",
)


class Confirm(BaseModel):
    """The elicitation schema. One primitive field -- the spec allows only
    primitives, and anything richer would invite the client to summarise rather
    than relay."""

    confirm: bool = Field(description="true to allow this action, false to refuse it")


async def approve(ctx: Any, name: str, title: str, detail: str) -> Failure | None:
    """None to proceed; a Failure to return to the caller instead."""
    if name not in MUTATING:
        return None
    if not REQUIRE_APPROVAL:
        log.warning(
            "approval bypassed name=%s reason=RAG_MCP_REQUIRE_APPROVAL=false acting=%s",
            name,
            ACTING,
        )
        return None

    caps = getattr(ctx, "client_capabilities", None)
    if ctx is None or not getattr(caps, "elicitation", None):
        log.warning("approval deny name=%s reason=client-cannot-elicit acting=%s", name, ACTING)
        return Failure(
            f"Refused: {name} changes the corpus and this server asks a human first, "
            f"but your MCP client did not offer the elicitation capability so there "
            f"is no way to ask. Use the Discord agent for this, or set "
            f"RAG_MCP_REQUIRE_APPROVAL=false if an unattended corpus is intended.",
            "declined",
        )

    try:
        result = await ctx.elicit(message=f"{title}\n\n{detail}", schema=Confirm)
    except Exception as exc:  # noqa: BLE001
        log.warning(
            "approval deny name=%s reason=elicit-failed err=%s acting=%s",
            name,
            exc.__class__.__name__,
            ACTING,
        )
        return Failure(
            f"Refused: {name} needs a human decision and the request for "
            f"one failed ({exc.__class__.__name__}).",
            "declined",
        )

    accepted = getattr(result, "data", None)
    if accepted is not None and getattr(accepted, "confirm", False):
        log.info("approval grant name=%s acting=%s detail=%.80s", name, ACTING, detail)
        return None

    # Two different declines land here and the log has to tell them apart: the client refused to
    # ASK (action=decline/cancel), or a human was asked and said no (action=accept,
    # confirm=false).
    action = getattr(result, "action", type(result).__name__)
    answer = "refused" if action == "accept" else action
    log.info(
        "approval declined name=%s answer=%s action=%s acting=%s", name, answer, action, ACTING
    )
    return Failure(
        f"The user declined to allow {name}. Do not retry it; ask what they would prefer.",
        "declined",
    )


# ── audit ────────────────────────────────────────────────────────────────────


def audited(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
    """One `tool_done` line per call, and the approval gate before the body."""

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        name = fn.__name__
        rid = uuid.uuid4().hex[:12]  # 12 hex: the collector's rid regex, and the
        started = time.monotonic()  # same width the bot mints per message

        def done(result: Any, outcome: str) -> Any:
            log.info(
                "tool_done rid=%s email=%s name=%s outcome=%s ms=%d",
                rid,
                ACTING,
                name,
                outcome,
                (time.monotonic() - started) * 1000,
            )
            return result

        # `ctx` is injected by MCPServer only for tools that declare it.
        ctx = kwargs.get("ctx")
        # `askable` records whether the CLIENT could have been asked for a human decision, on
        # every call rather than only on refused ones.
        caps = getattr(ctx, "client_capabilities", None) if ctx else None
        askable = "yes" if getattr(caps, "elicitation", None) else "no"
        log.info("tool rid=%s email=%s name=%s askable=%s", rid, ACTING, name, askable)
        if (refusal := await approve(ctx, name, *_prompt(name, kwargs))) is not None:
            return done(refusal, outcome_of(refusal))

        try:
            result = await fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            log.exception("tool failed rid=%s name=%s", rid, name)
            return done(
                Failure(f"{name} failed: {exc.__class__.__name__}: {exc}", "error"), "error"
            )
        return done(result, outcome_of(result))

    return wrapper


def _prompt(name: str, kwargs: dict[str, Any]) -> tuple[str, str]:
    """How to phrase the ask, per tool. Mirrors discord-bot's per-tool renderers
    so the two surfaces describe the same action the same way."""
    titles = {
        "rag_delete": "Delete this document from the corpus? This cannot be undone.",
        "rag_ingest_url": "Add this page to the corpus?",
        "rag_ingest_arxiv": "Add this arXiv paper to the corpus?",
        "rag_ingest_pmc": "Add this PubMed Central paper to the corpus?",
    }
    for key in ("doc_id", "url", "arxiv_id", "pmcid"):
        if value := kwargs.get(key):
            return titles.get(name, f"Allow {name}?"), f"{key}: {value}"
    return titles.get(name, f"Allow {name}?"), "(no arguments)"


# ── endpoint authentication ──────────────────────────────────────────────────

TOKEN = os.environ.get("RAG_MCP_TOKEN", "")


class BearerAuth:
    """Pure-ASGI bearer check in front of the MCP app."""

    def __init__(self, app: Any, token: str) -> None:
        self._app = app
        self._token = token

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        # partition, NOT removeprefix: removeprefix returns the string UNCHANGED when the prefix
        # is absent, so a bare token with no scheme authenticated successfully.
        scheme, _, supplied = headers.get("authorization", "").partition(" ")
        # compare_digest, not ==: a plain comparison leaks the shared secret's prefix through
        # timing, and this endpoint answers as fast as the caller can ask.
        if scheme.lower() != "bearer" or not hmac.compare_digest(supplied.strip(), self._token):
            log.warning(
                "endpoint deny path=%s reason=%s",
                scope.get("path", ""),
                "no-token" if not supplied else "bad-token",
            )
            # NO `WWW-Authenticate: Bearer`.
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send(
                {
                    "type": "http.response.body",
                    "body": b'{"error":"rag-mcp requires a static bearer token; this server does not implement OAuth. Set Authorization: Bearer $RAG_MCP_TOKEN in .mcp.json."}',
                }
            )
            return
        await self._app(scope, receive, send)
