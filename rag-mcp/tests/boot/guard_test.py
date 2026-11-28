"""rag-mcp's approval gate, audit line and endpoint authentication."""

from _check import check, summary  # noqa: E402

import asyncio
import inspect
import io
import logging
import os
import re
import sys
import types

os.environ.setdefault("RAG_MCP_ACTING_USER", "eval@example.com")
os.environ.setdefault("RAG_MCP_AUTHORIZED_EMAILS", "eval@example.com")

from app import guard  # noqa: E402
from app import server as srv  # noqa: E402


# The policy restated by hand. Deriving it from guard.MUTATING would make this
# test unable to detect an omission in guard.MUTATING, which is its whole job.
READ_ONLY = {"rag_search", "rag_list", "rag_read", "rag_job", "arxiv_search", "pmc_search"}
MUTATING = {"rag_delete", "rag_ingest_url", "rag_ingest_arxiv", "rag_ingest_pmc"}


# ── stand-ins for an MCP client ──────────────────────────────────────────────
class Caps:
    def __init__(self, elicitation):
        self.elicitation = elicitation


class Ctx:
    """A client that answers however the test says."""

    def __init__(self, *, elicitation=True, answer=True, raises=False):
        self.client_capabilities = Caps(elicitation)
        self._answer, self._raises = answer, raises
        self.asked = []

    async def elicit(self, message, schema):
        self.asked.append(message)
        if self._raises:
            raise RuntimeError("back-channel closed")
        if self._answer is None:  # declined / cancelled
            return types.SimpleNamespace(action="decline", data=None)
        return types.SimpleNamespace(
            action="accept", data=types.SimpleNamespace(confirm=self._answer)
        )


async def main():
    print("rag-mcp guard")

    tools = {t.name for t in await srv.server.list_tools()}
    check("every registered tool is classified", sorted(tools - READ_ONLY - MUTATING), [])
    check(
        "no policy entry names a tool that does not exist",
        sorted((READ_ONLY | MUTATING) - tools),
        [],
    )
    check(
        "guard.MUTATING agrees with the policy stated here",
        sorted(guard.MUTATING),
        sorted(MUTATING),
    )

    # `ctx` must be injected, never asked of the model: a model-supplied ctx
    # would be a client capability the model could claim it had.
    schemas = {
        t.name: (t.input_schema.get("properties") or {}) for t in await srv.server.list_tools()
    }
    check(
        "ctx never appears in a tool's JSON schema",
        sorted(n for n, p in schemas.items() if "ctx" in p),
        [],
    )
    missing = sorted(
        n for n in MUTATING if "ctx" not in inspect.signature(getattr(srv, n)).parameters
    )
    check("every mutating tool declares ctx: Context", missing, [])

    # ── fail-closed, four ways ───────────────────────────────────────────────
    r = await guard.approve(None, "rag_delete", "t", "d")
    check("no ctx at all -> refused", guard.outcome_of(r), "declined")

    c = Ctx(elicitation=None)
    r = await guard.approve(c, "rag_delete", "t", "d")
    check("client without the elicitation capability -> refused", guard.outcome_of(r), "declined")
    check("and it is not even asked", c.asked, [])

    c = Ctx(raises=True)
    r = await guard.approve(c, "rag_delete", "t", "d")
    check("elicit raising -> refused", guard.outcome_of(r), "declined")

    c = Ctx(answer=None)
    r = await guard.approve(c, "rag_delete", "t", "d")
    check("client declining -> refused", guard.outcome_of(r), "declined")

    c = Ctx(answer=False)
    r = await guard.approve(c, "rag_delete", "t", "d")
    check("confirm=false -> refused", guard.outcome_of(r), "declined")

    c = Ctx(answer=True)
    check("confirm=true -> proceeds", await guard.approve(c, "rag_delete", "t", "d"), None)
    check("the prompt carries the detail", "d" in c.asked[0], True)

    c = Ctx(answer=False)
    check("a read-only tool is never asked", await guard.approve(c, "rag_search", "t", "d"), None)
    check("and really was not asked", c.asked, [])

    # ── the audit line ───────────────────────────────────────────────────────
    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.getLogger("rag-mcp.guard").addHandler(h)
    logging.getLogger("rag-mcp.guard").setLevel(logging.INFO)

    @guard.audited
    async def rag_search(query: str) -> str:
        return "hit"

    @guard.audited
    async def rag_list() -> str:
        return guard.Failure("nothing", "empty")

    @guard.audited
    async def rag_job(job_id: str) -> str:
        raise ValueError("boom")

    @guard.audited
    async def rag_read(doc_id: str, ctx=None) -> str:
        return "text"

    await rag_search(query="q")
    await rag_list()
    await rag_job(job_id="j")
    # askable is an AUDIT field: it must be recorded on every call, not only on refused ones,
    # because "could the client that changed the corpus have been asked" is a question raised
    # after the session is gone.
    await rag_read(doc_id="d", ctx=Ctx(elicitation=True))
    await rag_read(doc_id="d", ctx=Ctx(elicitation=None))
    lines = [ln for ln in buf.getvalue().splitlines() if "tool_done" in ln]

    check("one tool_done per call", len(lines), 5)
    check(
        "outcomes follow the code path",
        [re.search(r"outcome=(\w+)", ln).group(1) for ln in lines],
        ["ok", "empty", "error", "ok", "ok"],
    )
    # Byte-compatible with discord-bot's line, so one Loki query covers both.
    fmt = re.compile(
        r"tool_done rid=[0-9a-f]{12} email=\S+ name=(\S+) "
        r"outcome=\w+ ms=\d+"
    )
    check(
        "the line matches discord-bot's tool_done shape",
        sum(bool(fmt.search(ln)) for ln in lines),
        5,
    )
    check(
        "the collector's rid regex matches every line",
        sum(bool(re.search(r"rid=[0-9a-f]{6,32}", ln)) for ln in lines),
        5,
    )
    check(
        "an exception is caught, not propagated (the client must see it)",
        "boom" in buf.getvalue(),
        True,
    )

    starts = [ln for ln in buf.getvalue().splitlines() if "tool rid=" in ln]
    check(
        "every call records whether the client is askable",
        all("askable=" in ln for ln in starts),
        True,
    )
    check(
        "askable reflects the client's declared capability",
        [re.search(r"askable=(\w+)", ln).group(1) for ln in starts[-2:]],
        ["yes", "no"],
    )

    # The outcome vocabulary is compared with discord-bot's on the host
    # (tests/cross/contracts_test.py): that needs both services' source, and this image holds
    # only its own.

    # ── endpoint authentication ──────────────────────────────────────────────
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"through"})

    async def probe(header, want_headers=False):
        sent = []
        scope = {
            "type": "http",
            "path": "/mcp",
            "headers": [(b"authorization", header.encode())] if header else [],
        }

        async def send(m):
            sent.append(m)

        async def receive():
            return {"type": "http.request", "body": b""}

        await guard.BearerAuth(inner, "s3cret-token-of-sufficient-length")(scope, receive, send)
        return sent[0].get("headers", []) if want_headers else sent[0]["status"]

    check("no Authorization header -> 401", await probe(None), 401)
    check("wrong token -> 401", await probe("Bearer nope"), 401)
    check(
        "token without the Bearer prefix -> 401",
        await probe("s3cret-token-of-sufficient-length"),
        401,
    )
    check(
        "correct token -> passes through",
        await probe("Bearer s3cret-token-of-sufficient-length"),
        200,
    )

    # A 401 must NOT advertise an OAuth challenge.
    hdrs = [k.decode().lower() for k, _ in await probe(None, want_headers=True)]
    check("a 401 does not send www-authenticate", "www-authenticate" in hdrs, False)

    # A non-http scope (lifespan) must pass, or the server never starts.
    lifespan_ok = []

    async def inner2(scope, receive, send):
        lifespan_ok.append(scope["type"])

    await guard.BearerAuth(inner2, "t" * 30)({"type": "lifespan"}, None, None)
    check("lifespan scope is not gated", lifespan_ok, ["lifespan"])

    sys.exit(summary())


asyncio.run(main())
