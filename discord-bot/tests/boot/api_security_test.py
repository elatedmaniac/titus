"""Cross-site writes, GET side effects and cross-person access, over every `/api` route.

Each check walks the app's own route table, so a route added later is covered without
anyone remembering to test it:

1. CSRF: every write route, sent the requests another site's page could make (wrong or
   missing Origin, a cross-site Sec-Fetch-Site, no X-Requested-With, a form body), is
   refused by the admission layer (app/mcp_api.py) before its handler runs; the request
   the page itself sends gets through. Every route is in the OpenAPI contract.
2. GET has no side effects: a link on another site can make a GET carry the Access cookie
   (SameSite=Lax allows top-level navigations), so no GET route may send anything but GETs
   upstream, apart from minting the caller's own grant.
3. Cross-person: every ticket call a route makes upstream runs as the caller, never as an
   earlier caller (the control plane then applies owner/admin rules; its own matrix is in
   control-plane/tests/tickets_record.rs).
"""

from _check import run_unittest  # noqa: E402

import os
import re
import time
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402
from fakes import setting  # noqa: E402
from starlette.routing import Route  # noqa: E402

from app import mcp_api, session_api, ticket_client, tickets_api  # noqa: E402
from app.context import current  # noqa: E402

SITE = "https://agent.example.com"
ALICE, BOB = "alice@example.com", "bob@example.com"
SHA = "ab" * 32
PAGE = {"Origin": SITE, "Sec-Fetch-Site": "same-origin", "X-Requested-With": "titus-settings"}
# What another site's page can make a browser send with the Access cookie attached.
FORGED = {
    "another origin": ({**PAGE, "Origin": "https://evil.example"}, "json"),
    "a null origin": ({**PAGE, "Origin": "null"}, "json"),
    "cross-site fetch": ({**PAGE, "Sec-Fetch-Site": "cross-site"}, "json"),
    "same-site, other host": ({**PAGE, "Sec-Fetch-Site": "same-site"}, "json"),
    "no client header": ({k: v for k, v in PAGE.items() if k != "X-Requested-With"}, "json"),
    "a form post": (PAGE, "form"),
    "only Sec-Fetch-Site": ({"Sec-Fetch-Site": "cross-site"}, "json"),
}
# Outbound non-GETs a GET may make, none of them a change a person's request causes:
# minting the caller's own grant at the identity service; the bot's own workload
# authentication (a token, and publishing its signing keys before the first one, whatever
# request comes first); and listing the caller's keys (a POST so the email is in the body,
# not the URL).
READS_BY_POST = re.compile(
    r"/(task-bundles|tokens)$|^/oauth/(workload/token|inference/keys)$|^/internal/credentials$"
)
FILLERS = {"ref": "TKT-0001", "sha256": SHA, "rid": "7c1e9a02", "name": "s1"}


def api_routes() -> list[tuple[str, str]]:
    """(method, path template) of every /api route the app serves."""
    out = []
    for r in session_api.create_app().routes:
        if isinstance(r, Route) and r.path.startswith("/api/"):
            out += [(m, r.path) for m in sorted(r.methods or ()) if m not in ("HEAD", "OPTIONS")]
    return out


def concrete(path: str) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: FILLERS.get(m.group(1), "x1"), path)


def bot() -> SimpleNamespace:
    person = AsyncMock(return_value={"discord_id": "100000000000001", "tier": "admin"})
    return SimpleNamespace(
        link=SimpleNamespace(approval_list=AsyncMock(return_value=[]), person=person),
        get_guild=lambda _id: None,
    )


def admitted(stack: ExitStack) -> None:
    for p in (
        setting("agent_api_enabled", True),
        setting("agent_api_proxy", "127.0.0.1"),
        setting("feed_owner_id", "123"),
        setting("public_corpus_owner", ALICE),
        patch("app.local_api._identity", new=AsyncMock(return_value="100000000000001")),
        patch("app.revocations.require_current"),
        # The most a caller can be: a route's widest path (an operator's triage start, an
        # admin's reads) is the one that must still not write on a GET.
        patch("app.principals.tier_of", lambda _email: "admin"),
        # Every upstream configured, so a route goes as far as it would live; the transport
        # below answers them all.
        setting("graph_provisioner_url", "http://control-plane.test"),
        setting("binary_analysis_url", "http://sandbox.test"),
        setting("file_vault_url", "http://vault.test"),
        patch("app.ticket_client.service_token", AsyncMock(return_value="service")),
    ):
        stack.enter_context(p)


def client(app, email: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        # A route that fails on the fakes' thin answers is a 500 here, not a test error:
        # what is checked is what reached the handler or went upstream.
        transport=httpx.ASGITransport(
            app=app, client=("127.0.0.1", 1234), raise_app_exceptions=False
        ),
        base_url="http://agent.example.com",
        headers={
            "Host": "agent.example.com",
            "X-Auth-Email": email,
            "X-Access-Expires": str(int(time.time()) + 600),
        },
    )


class Csrf(unittest.IsolatedAsyncioTestCase):
    async def test_every_write_route_refuses_another_sites_requests(self):
        routes = api_routes()
        writes = [(m, p) for m, p in routes if m in ("POST", "PUT", "PATCH", "DELETE")]
        self.assertGreater(len(writes), 10, "the route table was not read")
        reached: list[str] = []

        async def handler(scope, receive, send):  # stands in for every /api route
            reached.append(scope["path"])
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        with ExitStack() as stack:
            admitted(stack)
            stack.enter_context(patch.object(session_api, "create_app", lambda: handler))
            c = client(mcp_api.create_app(bot()), ALICE)
            for method, path in writes:
                url = concrete(path)
                for why, (headers, shape) in FORGED.items():
                    if shape == "form" and method != "POST":
                        continue  # an HTML form only GETs or POSTs; other methods preflight
                    reached.clear()
                    if shape == "form":
                        r = await c.request(method, url, headers=headers, data={"a": "1"})
                    else:
                        r = await c.request(method, url, headers=headers, json={})
                    with self.subTest(route=f"{method} {path}", forged=why):
                        self.assertEqual(r.status_code, 403, r.text)
                        self.assertEqual(reached, [], "the handler ran")
                # The page's own request does reach the route: the refusals are not
                # some other failure.
                reached.clear()
                r = await c.request(method, url, headers=PAGE, json={})
                with self.subTest(route=f"{method} {path}", forged="the page itself"):
                    self.assertEqual(reached, [url], r.text)

    def test_every_route_is_in_the_contract(self):
        paths = session_api.OPENAPI["paths"]
        for method, path in api_routes():
            with self.subTest(route=f"{method} {path}"):
                self.assertIn(path, paths)
                self.assertIn(method.lower(), paths[path])


class GetIsReadOnly(unittest.IsolatedAsyncioTestCase):
    async def test_no_get_route_writes_upstream(self):
        sent: list[tuple[str, str]] = []
        ticket = {
            "id": "TKT-0001",
            "status": "open",
            "summary": "s",
            "requester": ALICE,
            "record": {
                "questions": [],
                "feedback": [],
                "answers": [],
                "files": [{"sha256": SHA, "name": "f.bin", "size": 1, "state": "registered"}],
                "turns": 0,
                "last_turn": None,
            },
        }

        async def upstream(_transport, request: httpx.Request) -> httpx.Response:
            """Every service the bot calls, answering enough for a route to go on: a ticket
            with a file left mid-triage, and triage never run (what tempted a GET to act)."""
            sent.append((request.method, request.url.path))
            path = request.url.path
            if request.method == "GET" and re.search(r"/v1/tickets/[^/]+$", path):
                body: object = ticket
            elif path.endswith("/task-bundles"):
                body = {"grants": {"control-plane": "g"}, "expires_at": time.time() + 600}
            elif "/triage/" in path or "/analysis/" in path:
                body = {"state": "absent"}
            else:
                body = {}
            return httpx.Response(200, json=body, request=request)

        gets = [p for m, p in api_routes() if m == "GET"]
        self.assertGreater(len(gets), 10, "the route table was not read")
        with ExitStack() as stack:
            admitted(stack)
            stack.enter_context(
                patch.object(httpx.AsyncHTTPTransport, "handle_async_request", upstream)
            )
            stack.enter_context(patch.object(ticket_client, "backend", lambda: "control-plane"))
            c = client(mcp_api.create_app(bot()), ALICE)
            touched = 0
            for path in gets:
                sent.clear()
                tickets_api._contexts.clear()
                await c.get(concrete(path))
                touched += bool(sent)
                wrote = [(m, p) for m, p in sent if m != "GET" and not READS_BY_POST.search(p)]
                with self.subTest(route=path):
                    self.assertEqual(wrote, [])
            # The check is not vacuous: most routes did reach a service.
            self.assertGreater(touched, len(gets) // 3, (touched, len(gets)))


class CrossPerson(unittest.IsolatedAsyncioTestCase):
    async def test_ticket_calls_run_as_the_caller_never_an_earlier_one(self):
        ran_as: list[str] = []

        async def store(method, path, *, json=None, params=None):  # noqa: A002
            ran_as.append(current().google_email)
            return httpx.Response(404, json={"detail": "no such item"})

        ticket_routes = [(m, p) for m, p in api_routes() if p.startswith("/api/tickets")]
        self.assertGreater(len(ticket_routes), 8)
        with ExitStack() as stack:
            admitted(stack)
            stack.enter_context(patch.object(ticket_client, "request", store))
            stack.enter_context(patch.object(ticket_client, "backend", lambda: "control-plane"))
            app = mcp_api.create_app(bot())
            reached = 0
            for method, path in ticket_routes:
                for who in (ALICE, BOB, ALICE):
                    ran_as.clear()
                    await client(app, who).request(
                        method,
                        concrete(path),
                        headers=PAGE,
                        **({} if method == "GET" else {"json": {}}),
                    )
                    reached += bool(ran_as)
                    with self.subTest(route=f"{method} {path}", caller=who):
                        self.assertEqual(set(ran_as) - {who}, set())
            # Not vacuous: most ticket routes did call the store.
            self.assertGreater(reached, len(ticket_routes) * 3 // 2, (reached, len(ticket_routes)))


raise SystemExit(run_unittest(Csrf, GetIsReadOnly, CrossPerson))
