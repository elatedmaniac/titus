"""The debugger's log route: a fixed selector, allow-listed and escaped parameters, capped
window and count, parsed lines; the store's absence is a 503, never a crash."""

import os
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import logs_api, mcp_api  # noqa: E402
from app.config import settings  # noqa: E402

NOW = 1_800_000_000.0
TOOL_DONE = (
    "2026-11-02T03:36:47+0000 INFO    discord-bot.agent | tool_done rid=732aa0b32da8 "
    "email=owner@example.com name=goal_milestone outcome=ok ms=812"
)
APPROVAL = (
    "2026-11-02T03:36:47+0000 INFO    discord-bot.session-api | approval granted rid=ab12cd34ef56 "
    "email=owner@example.com title=Run Python in the sandbox subject=run_python sha=0123456789ab "
    "record=APR-1a2b3c4d5e6f source=api"
)
VERDICT = (
    "2026-11-02T03:36:48+0000 INFO    discord-bot.reasoning | verdict rid=732aa0b32da8 claim=c0 "
    "verdict=proved predicate=cvss rule='something on file supports the claim' "
    "derived_by=- sources=S3 threat_lookup(…)"
)
REDACTED = (
    "2026-11-02T03:36:49+0000 INFO    httpx | HTTP Request: GET https://api.example/v1?api_key=[redacted] "
    '"HTTP/1.1 200 OK"'
)


class Query(unittest.TestCase):
    def test_the_selector_is_fixed_and_parameters_are_allow_listed(self):
        q, window, echo = logs_api.build_query({}, NOW)
        self.assertEqual(q, '{container="discord-bot"}')
        self.assertEqual(echo["limit"], 200)
        self.assertEqual(window["direction"], "backward")
        self.assertEqual(int(window["end"]) - int(window["start"]), 15 * 60 * 10**9)
        q, _w, echo = logs_api.build_query(
            {
                "since": "2h",
                "rid": "ab12cd",
                "logger": "discord-bot.agent",
                "level": "warning",
                "text": 'say "hi" \\ there',
                "limit": "5",
                "direction": "forward",
            },
            NOW,
        )
        self.assertEqual(
            q,
            '{container="discord-bot"} | rid="ab12cd" |= " WARNING " |= " discord-bot.agent" |= "say \\"hi\\" \\\\ there"',
        )
        self.assertEqual(echo["level"], "WARNING")
        for params, why in [
            ({"selector": "x"}, "unknown parameter"),
            ({"query": "{job=x}"}, "unknown parameter"),
            ({"since": "1h", "until": "2h"}, "since must be before"),
            ({"since": "100d"}, "wider than"),
            ({"rid": "ZZ"}, "rid must be"),
            ({"rid": "abc"}, "rid must be"),
            ({"logger": "a b"}, "logger must be"),
            ({"level": "loud"}, "level must be"),
            ({"text": "x" * 201}, "at most 200"),
            ({"text": "a\nb"}, "printable"),
            ({"limit": "0"}, "limit must be"),
            ({"limit": "99999"}, "limit must be"),
            ({"limit": "ten"}, "limit must be"),
            ({"direction": "sideways"}, "direction must be"),
            ({"since": "yesterday"}, "not a time"),
        ]:
            with self.assertRaises(ValueError, msg=params) as caught:
                logs_api.build_query(params, NOW)
            self.assertIn(why, str(caught.exception), params)
        self.assertEqual(logs_api.parse_when("2026-11-02T00:00:00Z", NOW), 1793577600 * 10**9)

    def test_lines_are_parsed_into_kind_fields_and_rid(self):
        line = logs_api.parse_line(
            TOOL_DONE, ts="2026-11-02T03:36:47.371943Z", labels={"rid": "732aa0b32da8"}
        )
        self.assertEqual(
            (line["level"], line["logger"], line["kind"], line["rid"]),
            ("INFO", "discord-bot.agent", "tool_done", "732aa0b32da8"),
        )
        self.assertEqual(line["fields"]["ms"], "812")
        self.assertEqual(line["fields"]["name"], "goal_milestone")
        line = logs_api.parse_line(APPROVAL)
        self.assertEqual(line["kind"], "approval granted")
        self.assertEqual(line["fields"]["title"], "Run Python in the sandbox")
        self.assertEqual(line["fields"]["record"], "APR-1a2b3c4d5e6f")
        self.assertEqual(line["rid"], "ab12cd34ef56")  # from the line when no label says
        line = logs_api.parse_line(VERDICT)
        self.assertEqual(line["fields"]["rule"], "something on file supports the claim")
        self.assertEqual(line["fields"]["sources"], "S3 threat_lookup(…)")
        self.assertEqual(line["rid"], "732aa0b32da8")
        line = logs_api.parse_line(REDACTED)
        self.assertEqual(line["logger"], "httpx")
        self.assertNotIn("api_key=sk", line["message"])
        self.assertIsNone(line["rid"])
        line = logs_api.parse_line("not a bot line at all")
        self.assertEqual((line["level"], line["kind"]), ("", "not a bot line at all"))
        self.assertIsNone(logs_api.parse_line("x rid=zz", labels={"rid": "ZZ"})["rid"])


class Route(unittest.IsolatedAsyncioTestCase):
    async def test_the_route_queries_the_store_behind_the_gate(self):
        calls = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(dict(request.url.params))
            body = {
                "status": "success",
                "data": {
                    "resultType": "streams",
                    "result": [
                        {
                            "stream": {"container": "discord-bot", "rid": "732aa0b32da8"},
                            "values": [
                                ["1793590607371943779", TOOL_DONE],
                                ["1793590604943175540", VERDICT],
                            ],
                        }
                    ],
                },
            }
            return httpx.Response(200, json=body)

        bot = SimpleNamespace(link=SimpleNamespace(tokens=AsyncMock(return_value={})))
        headers = {
            "Host": "agent.example.com",
            "X-Auth-Email": "owner@example.com",
            "X-Access-Expires": str(int(time.time()) + 600),
        }
        with (
            patch.object(settings, "agent_api_enabled", True),
            patch.object(settings, "agent_api_proxy", "127.0.0.1"),
            patch.object(settings, "feed_owner_id", "123"),
            patch.object(settings, "public_corpus_owner", "owner@example.com"),
            patch("app.local_api._identity", new_callable=AsyncMock),
            patch("app.revocations.require_current"),
            patch.object(
                logs_api, "_client", httpx.AsyncClient(transport=httpx.MockTransport(handler))
            ),
        ):
            app = mcp_api.create_app(bot)
            transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 1234))
            async with httpx.AsyncClient(
                transport=transport, base_url="http://agent.example.com", headers=headers
            ) as client:
                r = await client.get("/api/logs", params={"rid": "732aa0b32da8", "limit": "5"})
                self.assertEqual(r.status_code, 200, r.text)
                self.assertEqual(r.headers["cache-control"], "no-store")
                body = r.json()
                self.assertEqual(
                    calls[0]["query"], '{container="discord-bot"} | rid="732aa0b32da8"'
                )
                self.assertEqual(calls[0]["limit"], "5")
                self.assertEqual(
                    [x["kind"] for x in body["lines"]], ["tool_done", "verdict"]
                )  # newest first
                self.assertFalse(body["truncated"])
                self.assertEqual(body["query"]["rid"], "732aa0b32da8")
                r = await client.get("/api/logs", params={"selector": "{job=x}"})
                self.assertEqual(r.status_code, 400)
                self.assertEqual((await client.put("/api/logs")).status_code, 405)
                r = await client.get("/api/traces/732aa0b32da8", params={"source": "logs"})
                self.assertEqual(r.status_code, 200, r.text)
                trace = r.json()
                self.assertEqual(trace["source"], "logs")
                self.assertEqual([t["name"] for t in trace["tools"]], ["goal_milestone"])
                self.assertEqual(trace["tools"][0]["ms"], 812)
                self.assertEqual(trace["verdicts"][0]["verdict"], "proved")
                self.assertEqual((await client.get("/api/traces/ZZ")).status_code, 400)
                r = await client.get("/api/traces")
                self.assertEqual(r.status_code, 200)
                self.assertIsInstance(r.json()["traces"], list)
                # Owner only, checked here as well as at admission: another admitted identity
                # (should admission ever widen) gets nothing from these routes.
                with patch.object(settings, "public_corpus_owner", "someone-else@example.com"):
                    for path in (
                        "/api/logs",
                        "/api/traces",
                        "/api/traces/732aa0b32da8",
                        "/api/sessions/x/trace",
                    ):
                        r = await client.get(path)
                        self.assertEqual(r.status_code, 403, path)
                        self.assertEqual(r.json(), {"error": "Owner only"})
                    self.assertEqual(
                        (await client.get("/api/identity")).status_code, 200
                    )  # the API itself is unchanged

            def down(request: httpx.Request) -> httpx.Response:
                raise httpx.ConnectError("refused")

            with patch.object(
                logs_api, "_client", httpx.AsyncClient(transport=httpx.MockTransport(down))
            ):
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://agent.example.com", headers=headers
                ) as client:
                    r = await client.get("/api/logs")
                    self.assertEqual(r.status_code, 503)
                    self.assertEqual(r.json(), {"error": "Log store unavailable"})
                    r = await client.get("/api/traces/732aa0b32da8")
                    self.assertEqual(r.status_code, 503)


if __name__ == "__main__":
    suite = unittest.TestSuite()
    for cls in (Query, Route):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(cls))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    failed = len(result.failures) + len(result.errors)
    print(f"{result.testsRun - failed} passed, {failed} failed")
    raise SystemExit(bool(failed))
