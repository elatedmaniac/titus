"""Key substitution (app/credential_egress, docs/byok.md): a request carrying a person's
placeholder leaves through the control plane and no other request does; a placeholder
routes only for the person it was issued to; the control plane's refusals become httpx
errors a tool already reports; the SerpApi client's requests session takes the same path.
"""

from _check import run_unittest  # noqa: E402

import asyncio
import os
import unittest
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import credential_egress as egress  # noqa: E402
from app import tools, user_credentials as uc  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402

REAL = "the-real-key-never-here"


def context(**over):
    base = {
        "google_email": "person@example.com",
        "discord_id": "100000000000001",
        "channel_id": "1",
        "thread_id": "t-1",
        "is_admin": False,
        "exec_preapproved": False,
        "request_approval": AsyncMock(return_value=True),
        "emit_file": AsyncMock(),
        "request_id": "req-1",
        "tier": "operator",
    }
    return RequestContext(**{**base, **over})


class ControlPlane:
    """`/internal/credentials/send`: records what it was asked to send and answers as told."""

    def __init__(self) -> None:
        self.sent: list[dict] = []
        self.timeouts: list[float] = []
        self.answer = httpx.Response(
            200,
            headers={"x-upstream-status": "200", "content-type": "application/json"},
            content=b'{"ok": true}',
        )
        self.error: Exception | None = None

    async def credential_send(self, described, timeout):
        self.sent.append(described)
        self.timeouts.append(timeout)
        if self.error is not None:
            raise self.error
        return self.answer

    async def credentials_list(self, email):
        return [
            {"name": n, "created_ns": 7, "verified_ns": None, "hosts": None}
            for n in ("fred", "serpapi", "tavily")
        ]


class Direct(httpx.AsyncBaseTransport):
    """Stands in for the network: a request that reaches it left this process directly."""

    def __init__(self) -> None:
        self.seen: list[httpx.Request] = []

    async def handle_async_request(self, request):
        self.seen.append(request)
        return httpx.Response(200, content=b"direct", request=request)


class Routing(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        egress._owners.clear()
        self.plane = ControlPlane()
        p = patch.object(egress, "_link", self.plane)
        p.start()
        self.addCleanup(p.stop)
        self.direct = Direct()
        self.client = httpx.AsyncClient(
            transport=egress.Transport(self.direct), base_url="https://api.example.com/v1/"
        )
        self.token = egress.placeholder("person@example.com", "fred", 7)

    async def asyncTearDown(self):
        await self.client.aclose()

    async def test_a_request_without_a_placeholder_goes_out_directly(self):
        r = await self.client.get("series", params={"api_key": "an-operator-key"})
        self.assertEqual(r.content, b"direct")
        self.assertEqual(self.plane.sent, [])
        self.assertEqual(len(self.direct.seen), 1)

    async def test_a_placeholder_in_the_query_goes_through_the_control_plane(self):
        with bind(context()):
            r = await self.client.get(
                "series", params={"series_id": "GDP", "api_key": self.token}, timeout=20
            )
        self.assertEqual((r.status_code, r.json()), (200, {"ok": True}))
        self.assertEqual(self.direct.seen, [])
        (described,) = self.plane.sent
        self.assertEqual(
            {k: described[k] for k in ("email", "name", "placeholder", "method", "timeout")},
            {
                "email": "person@example.com",
                "name": "fred",
                "placeholder": self.token,
                "method": "GET",
                "timeout": 20,
            },
        )
        self.assertEqual(
            described["url"],
            f"https://api.example.com/v1/series?series_id=GDP&api_key={self.token}",
        )
        self.assertNotIn("body", described)
        # The transport's own headers are the control plane's to set.
        self.assertFalse({"host", "accept-encoding", "content-length"} & set(described["headers"]))
        # The call to the control plane outlasts the provider's own time limit.
        self.assertEqual(self.plane.timeouts, [30.0])

    async def test_a_placeholder_in_a_header_carries_the_body_too(self):
        with bind(context()):
            await self.client.post(
                "search", headers={"Authorization": f"Bearer {self.token}"}, json={"query": "x"}
            )
        (described,) = self.plane.sent
        self.assertEqual(described["method"], "POST")
        self.assertEqual(described["headers"]["authorization"], f"Bearer {self.token}")
        self.assertEqual(described["body"], '{"query":"x"}')

    async def test_the_providers_status_and_retry_after_come_back(self):
        self.plane.answer = httpx.Response(
            200, headers={"x-upstream-status": "429", "retry-after": "30"}, content=b"slow down"
        )
        with bind(context()):
            r = await self.client.get("series", params={"api_key": self.token})
        self.assertEqual((r.status_code, r.headers["retry-after"]), (429, "30"))
        self.assertEqual(r.content, b"slow down")

    async def test_a_placeholder_routes_only_for_its_person(self):
        with (
            bind(context(google_email="other@example.com")),
            self.assertRaisesRegex(egress.Refused, "another person"),
        ):
            await self.client.get("series", params={"api_key": self.token})
        with bind(context()):
            # One this process did not issue (or that was forgotten).
            with self.assertRaisesRegex(egress.Refused, "no longer on file"):
                await self.client.get("series", params={"api_key": "tkp_" + "0" * 40})
            other = egress.placeholder("person@example.com", "tavily", 7)
            with self.assertRaisesRegex(egress.Refused, "one key"):
                await self.client.get(
                    "series", params={"api_key": self.token}, headers={"x-api-key": other}
                )
            egress.forget("person@example.com")
            with self.assertRaisesRegex(egress.Refused, "no longer on file"):
                await self.client.get("series", params={"api_key": self.token})
        self.assertEqual(self.plane.sent, [])
        self.assertEqual(self.direct.seen, [])

    async def test_refusals_are_httpx_errors_a_tool_reports(self):
        cases = [
            (502, httpx.ConnectError, "unreachable"),
            (504, httpx.ReadTimeout, "in time"),
            (409, egress.Refused, "store it again"),
            (404, egress.Refused, "no longer on file"),
            (403, egress.Refused, "not available"),
            (413, egress.Refused, "larger than"),
            (400, egress.Refused, "HTTP 400"),
        ]
        with bind(context()):
            for status, error, text in cases:
                self.plane.answer = httpx.Response(status, json={"detail": "x"})
                with self.subTest(status=status), self.assertRaisesRegex(error, text):
                    await self.client.get("series", params={"api_key": self.token})
            # A 200 that is not the route's own answer is not taken for the provider's.
            self.plane.answer = httpx.Response(200, content=b"{}")
            with self.assertRaises(egress.Refused):
                await self.client.get("series", params={"api_key": self.token})
            self.plane.error = httpx.ConnectError("down")
            with self.assertRaisesRegex(httpx.ConnectError, "key service"):
                await self.client.get("series", params={"api_key": self.token})
        # Each is an httpx.HTTPError, which every tool already turns into "unreachable".
        self.assertTrue(issubclass(egress.Refused, httpx.HTTPError))

    async def test_a_large_request_body_is_refused_here(self):
        with bind(context()), self.assertRaises(egress.Refused):
            await self.client.post(
                "search",
                headers={"Authorization": f"Bearer {self.token}"},
                content=b"x" * (egress.BODY_MAX + 1),
            )
        self.assertEqual(self.plane.sent, [])


class Tools(unittest.IsolatedAsyncioTestCase):
    """The provider clients in app/tools carry the transport, so a tool that resolves a
    person's key sends a placeholder and nothing else."""

    def setUp(self):
        egress._owners.clear()
        self.plane = ControlPlane()
        for target in (egress, uc):
            p = patch.object(target, "_link", self.plane)
            p.start()
            self.addCleanup(p.stop)

    def test_every_keyed_client_leaves_through_the_transport(self):
        for name in ("_tavily", "_quiver", "_fred", "_lda", "_fec", "_congress"):
            self.assertIsInstance(getattr(tools, name)._transport, egress.Transport, name)

    async def test_web_search_sends_the_placeholder_in_a_header(self):
        self.plane.answer = httpx.Response(
            200,
            headers={"x-upstream-status": "200", "content-type": "application/json"},
            content=b'{"answer": "forty-two", "results": []}',
        )
        with bind(context()):
            out = await tools.web_search("what is six times seven")
            token = await uc.resolve("tavily")
        self.assertIn("forty-two", str(out))
        (described,) = self.plane.sent
        self.assertEqual(described["url"], "https://api.tavily.com/search")
        self.assertEqual(described["headers"]["authorization"], f"Bearer {token}")
        self.assertEqual(described["name"], "tavily")

    async def test_the_serpapi_session_takes_the_same_path_from_its_thread(self):
        self.plane.answer = httpx.Response(
            200,
            headers={"x-upstream-status": "200", "content-type": "application/json"},
            content=b'{"search_metadata": {"status": "Success"}, "local_results": []}',
        )
        with (
            patch.object(tools, "_serp_client", None),
            patch.object(tools, "_serp_clients", {}),
            bind(context()),
        ):
            token = await uc.resolve("serpapi")
            egress.note_loop()
            client = tools._serp(token)
            found = await asyncio.to_thread(
                lambda: dict(client.search({"engine": "google_maps", "q": "coffee"}))
            )
            # An operator key's session is left alone.
            plain = tools._serp("an-operator-key-1234")
            self.assertNotIsInstance(
                plain.session.get_adapter("https://serpapi.com/"), egress.RequestsAdapter
            )
        self.assertEqual(found["search_metadata"]["status"], "Success")
        (described,) = self.plane.sent
        self.assertEqual(described["name"], "serpapi")
        self.assertTrue(described["url"].startswith("https://serpapi.com/search?"))
        self.assertIn(f"api_key={token}", described["url"])

    async def test_a_refused_serpapi_send_is_a_connection_error_to_the_client(self):
        import serpapi

        self.plane.answer = httpx.Response(502, json={"detail": "provider unreachable"})
        with (
            patch.object(tools, "_serp_client", None),
            patch.object(tools, "_serp_clients", {}),
            bind(context()),
        ):
            token = await uc.resolve("serpapi")
            egress.note_loop()
            client = tools._serp(token)
            with self.assertRaises(serpapi.HTTPConnectionError):
                await asyncio.to_thread(lambda: client.search({"engine": "google", "q": "x"}))


if __name__ == "__main__":
    raise SystemExit(run_unittest(Routing, Tools))
