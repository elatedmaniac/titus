"""What the bot actually puts on the wire for a downstream call."""

import asyncio
import os
import sys

import httpx

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import tools  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402

from _check import check, summary  # noqa: E402


def ctx(tokens=None, private=False):
    async def approve(_a):
        return True

    async def no_file(_n, _b):
        return None

    return RequestContext(
        google_email="max@x.io",
        discord_id="1",
        channel_id="1",
        thread_id="1",
        is_admin=True,
        exec_preapproved=False,
        request_approval=approve,
        emit_file=no_file,
        request_id="rid123",
        tier="admin",
        tokens=tokens or {},
        private_research=private,
    )


async def headers_for(audience, context=None, path="/x"):
    """Run the real hook over a real httpx.Request and return its headers."""
    req = httpx.Request("GET", "http://example.invalid" + path)
    hook = tools._acting_user(audience)
    if context is None:
        await hook(req)
    else:
        with bind(context):
            await hook(req)
    return req.headers


async def main():
    print("outbound identity headers\n")

    # ── 1-2: the identity and the correlation id ────────────────────────────
    h = await headers_for(tools.DOCLING_AUDIENCE, ctx())
    check(
        "1. no plaintext identity header is ever sent — X-Acting-User is gone",
        "x-acting-user" in h,
        False,
    )
    check("2. the correlation id rides along", h.get("x-request-id"), "rid123")
    check("2b. with no token minted, no Authorization header is sent", "authorization" in h, False)

    # ── 3-4: audience binding, from the SENDING side ────────────────────────
    both = ctx({tools.DOCLING_AUDIENCE: "TOK-DOCLING", tools.DS_KERNEL_AUDIENCE: "TOK-DSKERNEL"})
    hd = await headers_for(tools.DOCLING_AUDIENCE, both)
    hk = await headers_for(tools.DS_KERNEL_AUDIENCE, both)
    check(
        "3. each client sends the token for ITS audience",
        (hd.get("authorization"), hk.get("authorization")),
        ("Bearer TOK-DOCLING", "Bearer TOK-DSKERNEL"),
    )
    check(
        "4. the docling client NEVER sends ds-kernel's token",
        "TOK-DSKERNEL" in hd.get("authorization", ""),
        False,
    )

    only_docling = ctx({tools.DOCLING_AUDIENCE: "TOK-DOCLING"})
    hk2 = await headers_for(tools.DS_KERNEL_AUDIENCE, only_docling)
    check("4b. a missing audience sends no token, not the wrong one", "authorization" in hk2, False)
    check(
        "4c. and carries no identity at all — there is no unsigned fallback",
        "x-acting-user" in hk2,
        False,
    )

    # ── 5: unbound ──────────────────────────────────────────────────────────
    h0 = await headers_for(tools.DOCLING_AUDIENCE, None)
    check(
        "5. unbound sends NO identity headers at all",
        [k for k in ("x-request-id", "authorization") if k in h0],
        [],
    )

    # ── 6: the real clients are wired to the right audiences ────────────────
    check(
        "6. both downstream clients carry exactly one request hook",
        [len(c.event_hooks["request"]) for c in (tools._docling, tools._ds)],
        [1, 1],
    )
    check(
        "6b. and Tavily carries none -- it is a third party, not our identity",
        len(tools._tavily.event_hooks["request"]),
        0,
    )

    # ── 7: a private-research (DM) turn scopes docling to the private corpus ─
    hp = await headers_for(
        tools.DOCLING_AUDIENCE, ctx({tools.DOCLING_AUDIENCE: "signed"}, private=True), "/search"
    )
    check(
        "7. a private-research turn sends x-rag-scope: private with its own bearer",
        (hp.get("x-rag-scope"), hp.get("authorization")),
        ("private", "Bearer signed"),
    )
    hn = await headers_for(
        tools.DOCLING_AUDIENCE, ctx({tools.DOCLING_AUDIENCE: "signed"}), "/search"
    )
    check("7b. an ordinary turn sends no x-rag-scope at all", "x-rag-scope" in hn, False)

    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
