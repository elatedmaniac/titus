"""Cookie-authenticated writes to /api (the settings page) must show same-origin evidence:
Origin, Sec-Fetch-Site and the custom client header. A request with neither browser header
is an API client (the extension, the bridge) and keeps its contract; reads are untouched
(app/mcp_api._csrf_problem)."""

from _check import run_unittest  # noqa: E402

import os
import time
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402
from fakes import setting  # noqa: E402

from app import mcp_api  # noqa: E402

OWNER = "owner@example.com"
SITE = "https://agent.example.com"


def client_for(stack: ExitStack, **extra: str) -> httpx.AsyncClient:
    bot = SimpleNamespace(link=SimpleNamespace(tokens=AsyncMock(return_value={})))
    for p in (
        setting("agent_api_enabled", True),
        setting("agent_api_proxy", "127.0.0.1"),
        setting("feed_owner_id", "123"),
        setting("public_corpus_owner", OWNER),
        patch("app.local_api._identity", new_callable=AsyncMock),
        patch("app.revocations.require_current"),
    ):
        stack.enter_context(p)
    transport = httpx.ASGITransport(app=mcp_api.create_app(bot), client=("127.0.0.1", 1234))
    headers = {
        "Host": "agent.example.com",
        "X-Auth-Email": OWNER,
        "X-Access-Expires": str(int(time.time()) + 600),
        **extra,
    }
    return httpx.AsyncClient(
        transport=transport, base_url="http://agent.example.com", headers=headers
    )


BROWSER = {"Origin": SITE, "Sec-Fetch-Site": "same-origin", "X-Requested-With": "titus-settings"}


class Csrf(unittest.IsolatedAsyncioTestCase):
    async def test_cookie_writes_need_origin_metadata_and_the_client_header(self):
        cases = [
            ({}, 400, "no browser header: an API client, admitted (the route refuses {})"),
            ({"Origin": SITE}, 403, "origin alone"),
            ({"Sec-Fetch-Site": "cross-site"}, 403, "fetch metadata alone, cross-site"),
            ({"Sec-Fetch-Site": "same-origin"}, 403, "fetch metadata without an origin"),
            ({**BROWSER, "Sec-Fetch-Site": "cross-site"}, 403, "cross-site fetch metadata"),
            (
                {"Origin": "https://evil.example", "X-Requested-With": "titus-settings"},
                403,
                "foreign origin",
            ),
            ({"Origin": "null", "X-Requested-With": "titus-settings"}, 403, "opaque origin"),
            ({**BROWSER, "X-Requested-With": "XMLHttpRequest"}, 403, "another client header"),
            (BROWSER, 400, "browser path admitted (route then refuses the empty body)"),
            (
                {"Origin": SITE, "X-Requested-With": "titus-settings"},
                400,
                "no fetch metadata is fine",
            ),
        ]
        for headers, want, why in cases:
            with ExitStack() as stack:
                c = client_for(stack, **headers)
                r = await c.post(
                    "/api/prefs", content=b"{}", headers={"Content-Type": "application/json"}
                )
                self.assertEqual(r.status_code, want, why)
                r = await c.request("DELETE", "/api/prefs/tone")
                self.assertEqual(r.status_code, 403 if want == 403 else 200, why)

    async def test_form_posts_and_reads(self):
        with ExitStack() as stack:
            c = client_for(stack, **BROWSER)
            r = await c.post(
                "/api/prefs",
                content=b"key=tone",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            self.assertEqual(r.status_code, 403)
            r = await c.get("/api/prefs")  # reads need none of it
            self.assertEqual(r.status_code, 200)
        with ExitStack() as stack:
            c = client_for(stack)
            self.assertEqual((await c.get("/api/account")).status_code, 200)


if __name__ == "__main__":
    raise SystemExit(run_unittest(Csrf))
