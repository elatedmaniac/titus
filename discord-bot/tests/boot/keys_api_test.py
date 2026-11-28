"""`/api/keys` (app/keys_api): admitted people manage their own keys; values are never
echoed; a refused key is 422; the store's absence is 503; it is in the OpenAPI contract."""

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

from app import mcp_api, session_api  # noqa: E402
from app import user_credentials as uc  # noqa: E402

PERSON = "person@example.com"


def client_for(stack: ExitStack, email: str = PERSON) -> httpx.AsyncClient:
    bot = SimpleNamespace(link=SimpleNamespace(tokens=AsyncMock(return_value={})))
    for p in (
        setting("agent_api_enabled", True),
        setting("agent_api_proxy", "127.0.0.1"),
        setting("feed_owner_id", "123"),
        setting("public_corpus_owner", "owner@example.com"),
        patch("app.local_api._identity", new_callable=AsyncMock),
        patch("app.revocations.require_current"),
    ):
        stack.enter_context(p)
    transport = httpx.ASGITransport(app=mcp_api.create_app(bot), client=("127.0.0.1", 1234))
    headers = {
        "Host": "agent.example.com",
        "X-Auth-Email": email,
        "X-Access-Expires": str(int(time.time()) + 600),
    }
    return httpx.AsyncClient(
        transport=transport, base_url="http://agent.example.com", headers=headers, timeout=30
    )


class Store:
    def __init__(self):
        self.rows: dict[tuple[str, str], str] = {}
        self.down = False

    def _check(self):
        if self.down:
            raise httpx.ConnectError("down")

    async def credentials_list(self, email):
        self._check()
        return [
            {"name": n, "created_ns": 5, "verified_ns": None} for (e, n) in self.rows if e == email
        ]

    async def credential_set(self, email, name, value):
        self._check()
        self.rows[(email, name)] = value
        return {"name": name}

    async def credential_status(self, email, name, status):
        return {}

    async def credential_clear(self, email, name="*"):
        self._check()
        gone = [k for k in self.rows if k[0] == email and (name == "*" or k[1] == name)]
        for k in gone:
            del self.rows[k]
        return {"removed": len(gone)}

    async def credential_open(self, email, name):
        return self.rows[(email, name)]


class KeysApi(unittest.IsolatedAsyncioTestCase):
    async def test_round_trip_per_person(self):
        store = Store()
        with ExitStack() as stack:
            stack.enter_context(patch.object(uc, "_link", store))
            stack.enter_context(patch.object(uc, "probe", AsyncMock(return_value=True)))
            stack.enter_context(patch.object(uc, "probe_allowed", lambda e, n, now=None: True))
            c = client_for(stack)
            r = await c.get("/api/keys")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["keys"], [])
            names = {p["name"]: p for p in r.json()["providers"]}
            self.assertTrue(names["serpapi"]["metered"])
            self.assertFalse(names["fred"]["metered"])

            r = await c.post("/api/keys", json={"name": "fred", "value": "fred-key-123456"})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json(), {"name": "fred", "verified": True, "probe": "ok"})
            self.assertEqual(store.rows, {(PERSON, "fred"): "fred-key-123456"})
            r = await c.get("/api/keys")
            self.assertEqual([k["name"] for k in r.json()["keys"]], ["fred"])
            self.assertNotIn("fred-key-123456", r.text)

            # Another admitted person sees their own (empty) list, not this one.
            other = client_for(stack, "other@example.com")
            self.assertEqual((await other.get("/api/keys")).json()["keys"], [])

            r = await c.delete("/api/keys/fred")
            self.assertEqual(r.json(), {"removed": 1})
            self.assertEqual(store.rows, {})

    async def test_shape_refusals_and_store_outage(self):
        store = Store()
        with ExitStack() as stack:
            stack.enter_context(patch.object(uc, "_link", store))
            stack.enter_context(patch.object(uc, "probe_allowed", lambda e, n, now=None: True))
            c = client_for(stack)
            r = await c.post("/api/keys", json={"name": "openai", "value": "sk-abcdefghij"})
            self.assertEqual(r.status_code, 400)
            r = await c.post("/api/keys", json={"name": "fred", "value": "short"})
            self.assertEqual(r.status_code, 400)
            r = await c.post("/api/keys", json={"name": "fred", "value": "k" * 12, "x": 1})
            self.assertEqual(r.status_code, 400)
            with patch.object(uc, "probe", AsyncMock(return_value=False)):
                r = await c.post("/api/keys", json={"name": "fred", "value": "fred-refused-1"})
            self.assertEqual(r.status_code, 422)
            self.assertEqual(store.rows, {})
            r = await c.delete("/api/keys/OPENAI")
            self.assertEqual(r.status_code, 400)
            store.down = True
            self.assertEqual((await c.get("/api/keys")).status_code, 503)
            self.assertEqual((await c.delete("/api/keys/*")).status_code, 503)

    async def test_unadmitted_requests_are_refused_and_the_contract_lists_the_routes(self):
        with ExitStack() as stack:
            c = client_for(stack)
            c.headers.pop("X-Auth-Email")
            r = await c.get("/api/keys")
            self.assertIn(r.status_code, (401, 403))
        paths = session_api.OPENAPI["paths"]
        self.assertIn("post", paths["/api/keys"])
        self.assertIn("delete", paths["/api/keys/{name}"])
        self.assertTrue(
            paths["/api/keys"]["post"]["requestBody"]["content"]["application/json"]["schema"][
                "properties"
            ]["value"]["writeOnly"]
        )


if __name__ == "__main__":
    raise SystemExit(run_unittest(KeysApi))
