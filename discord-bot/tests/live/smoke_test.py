"""Tests for discord-bot that need neither Discord nor an Anthropic key."""

import asyncio
import json
import os
import re
import sys

# The OpenAI client needs a key present but vLLM ignores its value.
os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import agent, bot as bot_mod, render, tools  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind, current  # noqa: E402

passed, failed, skipped = 0, 0, 0


def check(label, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {label}" + (f" — {detail}" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {label}" + (f" — {detail}" if detail else ""))


def skip(label, why):
    global skipped
    skipped += 1
    print(f"  [SKIP] {label} — {why}")


async def _noop_file(name, data):  # pragma: no cover
    pass


async def _deny(ask):
    """Refuse every gated tool. The smoke test must not mutate the corpus."""
    return False


SMOKE_TOKENS: dict[str, dict[str, str]] = json.loads(os.environ.get("SMOKE_TOKENS", "{}") or "{}")

if "test" not in settings.docling_url and not os.environ.get("SMOKE_ALLOW_PROD"):
    sys.exit(
        f"refusing to run against {settings.docling_url}: this suite ingests and deletes. "
        "Point DISCORD_DOCLING_URL at docling-test, or set SMOKE_ALLOW_PROD=1 deliberately."
    )


def ctx_for(email, *, admin=False, preapproved=False):
    return RequestContext(
        google_email=email,
        discord_id="1",
        channel_id="c",
        thread_id="t",
        is_admin=admin,
        exec_preapproved=preapproved,
        request_approval=_deny,
        emit_file=_noop_file,
        tier="admin",  # the suite exercises the full surface against live docling
        tokens=SMOKE_TOKENS.get(email, {}),
    )


def serialize(tool_list):
    """Exactly what goes on the wire, in order — the cached prefix."""
    return json.dumps(tool_list, sort_keys=True)


async def main():
    print("\n── configuration ────────────────────────────────────────")
    from app import channels

    check("allowed channels parsed", len(channels.allowed()) > 0, f"{sorted(channels.allowed())}")
    check(
        "authorized emails normalized",
        all(e == e.lower().strip() for e in settings.authorized),
        f"{sorted(settings.authorized)}",
    )
    check(
        "exec channels are a subset of allowed",
        channels.exec_allowed() <= channels.allowed(),
        f"exec={sorted(channels.exec_allowed())}",
    )

    print("\n── cached prefix is stable ──────────────────────────────")
    # Caching is a prefix match and tools render BEFORE the system prompt, so a
    # tool list that varies between requests silently costs ~10x.
    a, b = serialize(tools.build_tools()), serialize(tools.build_tools())
    check("tool list is byte-identical across builds", a == b)
    names = [t["function"]["name"] for t in tools.build_tools()]
    check(
        "every tool is a valid OpenAI function schema",
        all(t.get("type") == "function" and "name" in t["function"] for t in tools.build_tools()),
        f"{len(names)} tools: {names}",
    )
    check(
        "system prompt has no un-interpolated placeholders",
        "{" not in agent.SYSTEM and "}" not in agent.SYSTEM,
        f"{len(agent.SYSTEM)} chars",
    )
    check(
        "system prompt is a frozen module constant",
        isinstance(agent.SYSTEM, str) and len(agent.SYSTEM) > 200,
        f"{len(agent.SYSTEM)} chars",
    )

    registered = [t["function"]["name"] for t in tools.build_tools()]  # admin surface
    if settings.ds_kernel_url:
        check("ds tools registered when the sandbox exists", "run_python" in registered)
    else:
        check(
            "ds tools omitted when the sandbox is absent",
            "run_python" not in registered,
            f"registered={registered}",
        )

    print("\n── identity is unreachable from the model ───────────────")
    schemas = json.dumps(tools.build_tools("admin"))
    check(
        "no tool takes an identity parameter",
        not any(k in schemas for k in ("google_email", "caller", "ingested_by", "discord_id")),
    )
    try:
        current()
        check("current() refuses to default when unbound", False, "returned instead of raising")
    except RuntimeError:
        check("current() refuses to default when unbound", True)

    print("\n── message rendering ────────────────────────────────────")
    fenced = "intro\n\n```python\n" + "\n".join(f"x{i}={i}" for i in range(400)) + "\n```\ntail"
    cs = render.chunks(fenced)
    check(
        "long answers split under the 2000-char cap",
        all(len(c) <= 2000 for c in cs),
        f"{len(cs)} chunks",
    )
    check("code fences stay balanced across the split", all(c.count("```") % 2 == 0 for c in cs))
    check("short answers pass through untouched", render.chunks("hi") == ["hi"])
    check("empty answers produce no message", render.chunks("") == [])

    print("\n── RAG tools against the live service ───────────────────")
    with bind(ctx_for("owner@example.com")):
        listing = await tools.rag_list(**{"limit": 5})
        # _down() now distinguishes refusal from outage, so skip on either.
        if "unreachable" in listing or "refused this request" in listing:
            skip("live RAG tools", "docling-ingest not reachable from here")
            listing = None

        if listing is not None:
            check(
                "rag_list returns a corpus summary",
                "document" in listing or "empty" in listing,
                listing.splitlines()[0][:70],
            )

            found = await tools.rag_search(**{"query": "methodology", "limit": 2})
            check(
                "rag_search wraps results as untrusted",
                "<untrusted_content>" in found or "Nothing in the library" in found,
                found.splitlines()[0][:70],
            )

            missing = await tools.rag_delete(**{"doc_id": "0000000000000000"})
            check(
                "rag_delete: non-admin is refused, even for a missing doc",
                "Refused" in missing,
                missing[:70],
            )

    print("\n── ownership rule (enforced by docling, relayed by the bot) ───")
    with bind(ctx_for("owner@example.com")):
        outcome = await tools.rag_ingest_url(url="https://example.com")
    m = re.search(r"\b([0-9a-f]{16})\b", outcome)
    if not m:
        skip("ownership refusal", f"fixture ingest did not yield a doc id: {outcome[:80]}")
    else:
        doc_id = m.group(1)
        check(
            "fixture ingested as owner", "Indexed" in outcome or "Already" in outcome, outcome[:70]
        )
        with bind(ctx_for("eval@example.com")):
            verdict = await tools.rag_delete(**{"doc_id": doc_id})
        check(
            "an authorized NON-owner is refused by the service", "Refused" in verdict, verdict[:80]
        )
        with bind(ctx_for("stranger@nowhere.test")):
            verdict = await tools.rag_delete(**{"doc_id": doc_id})
        check("an unauthorized identity is refused", "Refused" in verdict, verdict[:80])
        with bind(ctx_for("owner@example.com")):
            verdict = await tools.rag_delete(**{"doc_id": doc_id})
        check("the owner may delete", verdict.startswith("Deleted"), verdict[:60])

    print("\n── _down() tells outage apart from refusal ──────────────")

    def _status_err(code):
        req = httpx.Request("GET", "http://svc/x")
        return httpx.HTTPStatusError(
            "boom", request=req, response=httpx.Response(code, request=req, json={"detail": "nope"})
        )

    forbidden = tools._down("The research corpus", _status_err(403))
    check(
        "403 reads as authorization, not an outage",
        "not permitted" in forbidden and "unreachable" not in forbidden,
        forbidden[:64],
    )
    check("403 says the service is up", "is UP" in forbidden)
    check("401 is treated the same as 403", "not permitted" in tools._down("X", _status_err(401)))
    bad = tools._down("The research corpus", _status_err(422))
    check(
        "422 is a correctable request, not an outage",
        "invalid" in bad and "unreachable" not in bad,
        bad[:64],
    )
    for code in (500, 503):
        check(f"{code} is a real outage", "unreachable" in tools._down("X", _status_err(code)))
    check(
        "a transport error is a real outage",
        "unreachable" in tools._down("X", httpx.ConnectError("no route")),
    )

    print("\n── thread titles carry no raw mention ───────────────────")

    class _U:
        def __init__(s_, i):
            s_.id = i

    class _M:
        def __init__(s_, c, m=()):
            s_.content, s_.mentions, s_.role_mentions = c, list(m), []

    _me = bot_mod.bot.user
    _bot_id = getattr(_me, "id", None) or 1540866852987600997
    import types as _types

    _saved = bot_mod.bot
    bot_mod.bot = _types.SimpleNamespace(user=_U(_bot_id))
    try:
        for _raw, _want in (
            (f"<@{_bot_id}> what is a mango", "what is a mango"),
            (f"<@!{_bot_id}>   summarise the corpus", "summarise the corpus"),
        ):
            _name = bot_mod._strip_mention(_M(_raw, m=[_U(_bot_id)]))[:80]
            check("thread title drops the bot mention", _name == _want, f"{_raw!r} -> {_name!r}")
            check("  … and leaves no angle brackets", "<@" not in _name, _name)
        # A message that is ONLY a mention must still make a usable title.
        _bare = bot_mod._strip_mention(_M(f"<@{_bot_id}>", m=[_U(_bot_id)]))[:80] or "research"
        check("a bare mention falls back to a default title", _bare == "research", _bare)
    finally:
        bot_mod.bot = _saved

    print("\n── threat-intel tools ───────────────────────────────────")
    for bad in ("CVE-2024-3094/../../etc/passwd", "http://ds-kernel:8100/exec", "'; DROP TABLE--"):
        check(
            f"a malformed id does not route to NVD: {bad[:30]!r}",
            not tools._CVE_ID.match(bad.upper()),
        )
        with bind(ctx_for("owner@example.com")):
            verdict = await tools.threat_lookup(query=bad)
        check(
            "  … and threat_lookup still answers rather than raising",
            isinstance(verdict, str) and len(verdict) > 0,
            verdict[:52],
        )
    check("an ATT&CK id is not mistaken for a CVE", not tools._CVE_ID.match("T1055"))
    with bind(ctx_for("owner@example.com")):
        verdict = await tools.threat_lookup(query="")
    check(
        "an empty query asks for one rather than searching",
        "Give a CVE id" in verdict,
        verdict[:56],
    )

    for field, bad in (("severity", "'; DROP--"), ("since", "yesterday"), ("until", "2026/01/01")):
        with bind(ctx_for("owner@example.com")):
            verdict = await tools.threat_export(**{"dataset": "cves", field: bad})
        check(f"threat_export refuses {field}={bad!r}", "must be" in verdict, verdict[:56])
    with bind(ctx_for("owner@example.com")):
        verdict = await tools.threat_export(**{"dataset": "cves", "since": "2026-01-01"})
    check("threat_export refuses a half-open date range", "given together" in verdict, verdict[:56])
    with bind(ctx_for("owner@example.com")):
        verdict = await tools.threat_export(**{"dataset": "everything"})
    check(
        "threat_export refuses an unknown dataset rather than guessing",
        "must be 'cves' or 'kev'" in verdict,
        verdict[:56],
    )

    import inspect as _inspect

    _content = {"_cve_lookup", "_attack_lookup"}
    _files = {"_cve_search", "_kev_catalog"}
    _impl = _content | _files
    _routers = {"threat_lookup", "threat_export"}
    check(
        "both intel routers are registered in DISPATCH",
        _routers <= set(tools.DISPATCH),
        str(_routers - set(tools.DISPATCH)),
    )
    check(
        "every implementation the routers delegate to exists",
        all(hasattr(tools, n) for n in _impl),
        str([n for n in _impl if not hasattr(tools, n)]),
    )
    # And each router really reaches them, or the checks below are about dead code.
    for router, impls in (("threat_lookup", _content), ("threat_export", _files)):
        src = _inspect.getsource(getattr(tools, router))
        check(
            f"{router} delegates to {sorted(impls)}",
            all(n in src for n in impls),
            f"missing: {sorted(n for n in impls if n not in src)}",
        )
    _wraps = {n for n in _impl if "_untrusted" in _inspect.getsource(getattr(tools, n))}
    check(
        "content-returning intel tools wrap their output",
        _content <= _wraps,
        f"missing: {sorted(_content - _wraps)}",
    )
    check(
        "file-writing intel tools return a path, not rows",
        all("_stash" in _inspect.getsource(getattr(tools, n)) for n in _files),
    )
    check(
        "intel tools are offered to the model",
        _routers <= {t["function"]["name"] for t in tools.build_tools()},
    )

    print("\n── graceful degradation ─────────────────────────────────")
    with bind(ctx_for("owner@example.com")):
        answer = await tools.web_search(query="ping", max_results=1)
    check(
        "web_search degrades instead of raising",
        any(
            k in answer
            for k in (
                "unreachable",
                "refused this request",
                "rejected the request",
                "not configured",
                "<untrusted_content>",
                "No results",
            )
        ),
        answer[:64],
    )

    print(f"\n{'─' * 58}\n{passed} passed, {failed} failed, {skipped} skipped\n")
    return 1 if failed else 0


sys.exit(asyncio.run(main()))
