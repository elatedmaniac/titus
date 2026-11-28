"""Cited sources in work notes are checked against what the harness actually read."""

from _check import check, summary  # noqa: E402

import asyncio
import json
import os
import time

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import agent, toolauthz, tools  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402
from app.config import settings  # noqa: E402

toolauthz.load_policy()


def context():
    async def approve(_item):
        return True

    async def emit(_name, _data):
        return None

    return RequestContext(
        google_email="eval@example.com",
        discord_id="1",
        channel_id="1",
        thread_id="thread-1",
        is_admin=True,
        exec_preapproved=True,
        request_approval=approve,
        emit_file=emit,
        request_id="provenance-test",
        tier="admin",
    )


PYPI = "https://pypistats.org/api/packages/sglang/recent"


def api_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path.endswith("/sglang/recent"):
        return httpx.Response(200, json={"data": {"last_month": 2556024}, "package": "sglang"})
    if path.endswith("/litellm/recent"):
        return httpx.Response(429, text="429 RATE LIMIT EXCEEDED")
    if path.endswith("/html/recent"):
        return httpx.Response(200, text="<html>not json</html>")
    if path.endswith("/huge/recent"):
        return httpx.Response(200, content=b"[" + b"1," * 400_000 + b"1]")
    return httpx.Response(404)


async def main():
    print("allowlisted JSON API fetcher")
    for url, ok in (
        (PYPI, True),
        ("https://api.github.com/repos/vllm-project/vllm", True),
        ("https://api.npmjs.org/downloads/point/last-month/@openai/agents", True),
        ("https://hub.docker.com/v2/repositories/ollama/ollama/", True),
        ("http://pypistats.org/api/packages/x/recent", False),
        ("https://pypistats.org:8443/api/packages/x/recent", False),
        ("https://user@api.github.com/repos/a/b", False),
        ("https://api.github.com/user", False),
        ("https://evil.example/api/packages/x/recent", False),
        ("https://pypistats.org.evil.example/api/packages/x/recent", False),
        ("https://169.254.169.254/latest/meta-data/", False),
    ):
        check(f"1. allowlist {url[:60]} -> {ok}", tools._api_target(url) is None, ok)

    original_api = tools._api
    tools._api = httpx.AsyncClient(transport=httpx.MockTransport(api_handler))
    try:
        got = await tools.data_api_get(PYPI, ["data.last_month", "data.nope"])
        check("2. JSON is returned, wrapped as untrusted", got.startswith("<untrusted_content>"))
        check("2b. selected field present", '"data.last_month":2556024' in got)
        check("2c. a missing path says so", '"data.nope":"<missing>"' in got)
        check("2d. the retrieval time is stamped", "retrieved 20" in got)
        limited = await tools.data_api_get("https://pypistats.org/api/packages/litellm/recent")
        check("3. 429 is a failure", tools.outcome_of(limited), "unavailable")
        check("3b. and forbids substituting a figure", "not substitute" in limited)
        html = await tools.data_api_get("https://pypistats.org/api/packages/html/recent")
        check("4. non-JSON is refused", tools.outcome_of(html), "invalid")
        huge = await tools.data_api_get("https://pypistats.org/api/packages/huge/recent")
        check("5. oversized bodies are refused", tools.outcome_of(huge), "invalid")
        refused = await tools.data_api_get("https://evil.example/x")
        check(
            "6. a disallowed host never reaches the network", tools.outcome_of(refused), "invalid"
        )

        print("\nthe harness ledger")
        ctx = context()
        with bind(ctx):
            result = await agent._run_tool("data_api_get", {"url": PYPI})
            check("7. a successful source call is recorded", PYPI in ctx.loop.fetched)
            await agent._run_tool(
                "data_api_get", {"url": "https://pypistats.org/api/packages/litellm/recent"}
            )
            check(
                "7b. a failed source call is not",
                "https://pypistats.org/api/packages/litellm/recent" in ctx.loop.fetched,
                False,
            )
            check("7c. result came back", "2556024" in result)
    finally:
        await tools._api.aclose()
        tools._api = original_api

    print("\nticket log entries and handoffs")
    sent = []

    def vault(request: httpx.Request) -> httpx.Response:
        sent.append((request.url.path, json.loads(request.content)))
        return httpx.Response(200, json={"id": "WI-0011", "commits": []})

    original_docling, original_item = tools._docling, tools._ticket_for_thread
    previous = {"checkpoint": ""}

    async def open_item():
        return {"id": "WI-0011", "checkpoint": previous["checkpoint"]}

    tools._docling = httpx.AsyncClient(
        base_url="http://docling.test", transport=httpx.MockTransport(vault)
    )
    tools._ticket_for_thread = open_item
    # The provenance marking is what is under test; the vault transport is the simplest seam.
    backend, settings.ticket_backend = settings.ticket_backend, "docling"
    try:
        ctx = context()
        ctx.loop.fetched[PYPI] = "2026-09-26T19:50:00+00:00"
        with bind(ctx):
            reply = await tools.ticket_log("note", f"sglang = 2,556,024 last month ({PYPI})")
            check("8. a fetched source passes untouched", UNVERIFIED not in sent[-1][1]["text"])
            check("8b. and the reply is plain", reply, "Logged note on WI-0011.")

            reply = await tools.ticket_log(
                "note",
                "sglang = 32,357,286 (https://pypistats.org/packages/sglang), "
                "litellm per pypistats.org/packages/litellm.",
            )
            text = sent[-1][1]["text"]
            check("9. a snippet-laundered source is flagged in the log", UNVERIFIED in text)
            check("9b. with the URL named", "pypistats.org/packages/sglang" in text)
            check("9c. bare-domain citations count too", "pypistats.org/packages/litellm" in text)
            check("9d. the model is told why", "web_search snippet" in reply)

            check(
                "10. trailing punctuation and slashes do not matter",
                tools.unverified_sources(f"see {PYPI}/."),
                [],
            )
            check("10b. text without citations is not flagged", tools.unverified_sources("42"), [])
            # 400,000 characters with no dot: about six minutes before the pattern was bounded.
            began = time.monotonic()
            found = [tools._CITED.findall(s) for s in ("a" * 400_000, "a." * 200_000)]
            check("10c. a long run with no URL is scanned in linear time", found, [[], []])
            check("10d. ... in well under a second's worth of work", time.monotonic() - began < 5)

            await tools.ticket_handoff(
                done="3 packages",
                state="sglang 2,556,024",
                next="GitHub stars",
                evidence=[PYPI, "https://pypistats.org/packages/vllm"],
            )
            evidence = sent[-1][1]["evidence"]
            check("11. checkpoint keeps real evidence", PYPI in evidence)
            check(
                "11b. and flags the unread source",
                any(UNVERIFIED in e and "packages/vllm" in e for e in evidence),
            )

        # A later message has an empty ledger; what the last checkpoint checked
        # carries forward, what it flagged does not.
        previous["checkpoint"] = (
            f"- Evidence: {PYPI}; {UNVERIFIED}: https://pypistats.org/packages/vllm"
        )
        with bind(context()):
            await tools.ticket_handoff(
                done="continued",
                state="as before",
                next="stars",
                evidence=[PYPI, "https://pypistats.org/packages/vllm"],
            )
            evidence = sent[-1][1]["evidence"]
            flagged = " ".join(e for e in evidence if UNVERIFIED in e)
            check("12. a checked source carries forward", PYPI in flagged, False)
            check("12b. a flagged source stays flagged", "packages/vllm" in flagged)
    finally:
        await tools._docling.aclose()
        tools._docling, tools._ticket_for_thread = original_docling, original_item
        settings.ticket_backend = backend

    return summary()


UNVERIFIED = tools.UNVERIFIED

if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
