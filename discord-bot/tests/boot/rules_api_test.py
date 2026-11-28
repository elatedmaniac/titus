"""The rules workbench's routes (app/rules_api.py): owner only on every route, size caps,
the sealed test split, a baseline diff with proofs, rid replay only for kept facts, and one
engine job at a time."""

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

from app import mcp_api, rules_api, traces  # noqa: E402

OWNER = "owner@example.com"
ROUTES = [
    ("GET", "/api/rules/programs"),
    ("POST", "/api/rules/check"),
    ("GET", "/api/rules/facts?rid=abcdef123456"),
    ("POST", "/api/rules/eval"),
    ("POST", "/api/rules/score"),
    ("POST", "/api/rules/propose"),
    ("POST", "/api/rules/source/check"),
    ("POST", "/api/rules/source/send"),
    ("POST", "/api/rules/source/project"),
    ("POST", "/api/rules/source/register"),
    ("DELETE", "/api/rules/source/register/demo_src"),
]
TOY = "# toy one\nzz_one(X) :- cvss(X, S).\n# toy two\nzz_two(X) :- zz_one(X).\n"
FACTS = [["cvss", ["CVE-2024-0001", 9.8], "S1 threat_lookup(query=CVE-2024-0001)"]]


def client_for(stack: ExitStack) -> httpx.AsyncClient:
    """An API client admitted as the owner, through mcp_api.Admission."""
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
    }
    return httpx.AsyncClient(
        transport=transport, base_url="http://agent.example.com", headers=headers, timeout=60
    )


class Routes(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        traces._index.clear()

    async def test_every_route_is_owner_only(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                with setting("public_corpus_owner", "someone-else@example.com"):
                    for method, path in ROUTES:
                        r = await client.request(method, path, json={})
                        self.assertEqual(r.status_code, 403, path)
                        self.assertEqual(r.json(), {"error": "Owner only"}, path)

    async def test_programs_lists_six_with_lines(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                r = await client.get("/api/rules/programs")
                self.assertEqual(r.status_code, 200, r.text)
                body = r.json()
                self.assertEqual([p["name"] for p in body["programs"]], list(rules_api.PROGRAMS))
                research = body["programs"][0]
                self.assertEqual(research["file"], "rules.mg")
                self.assertTrue(research["rules"])
                lines = research["source"].splitlines()
                for rule in research["rules"]:
                    self.assertEqual(rule["origin"], "core")
                    self.assertTrue(lines[rule["line"] - 1].strip(), rule)
                self.assertEqual(body["vocabulary"]["cvss"]["args"], ["cve", "score"])
                self.assertIn("cve", body["arg_kind"])
                self.assertIsInstance(body["approved_rules"], str)

    async def test_caps_unknown_program_and_check_lines(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                r = await client.post("/api/rules/check", json={"program_text": "x" * 24_001})
                self.assertEqual(
                    (r.status_code, r.json()), (413, {"error": "program_text too large"})
                )
                r = await client.post("/api/rules/check", json={"rules": "x" * 8_001})
                self.assertEqual(r.status_code, 413)
                r = await client.post(
                    "/api/rules/eval", json={"facts": [["cvss", ["c", 1], ""]] * 201}
                )
                self.assertEqual((r.status_code, r.json()), (413, {"error": "facts too large"}))
                r = await client.post("/api/rules/check", json={"program": "nope"})
                self.assertEqual((r.status_code, r.json()), (400, {"error": "unknown program"}))
                r = await client.post("/api/rules/check", json={"rules": TOY})
                body = r.json()
                self.assertEqual(r.status_code, 200, r.text)
                toy = [x for x in body["rules"] if x["origin"] == "request"]
                self.assertEqual([x["name"] for x in toy], ["toy one", "toy two"])
                self.assertFalse(body["override"])
                # An engine refusal is ok:false with the line in the rules box, not the
                # composed program.
                r = await client.post(
                    "/api/rules/check",
                    json={"rules": "# fine\nzz_a(X) :- cvss(X, S).\nzz_b(X) :- cvss(X, S)."},
                )
                body = r.json()
                self.assertEqual(r.status_code, 200)
                self.assertFalse(body["ok"])
                engine = [d for d in body["diagnostics"] if d["source"] == "engine"]
                self.assertEqual(len(engine), 1, body)
                self.assertEqual(engine[0]["line"], 3, engine)
                # target=program: an override is checked and reported as one.
                text = "Decl a(X).\n# r\nb(X) :- a(X).\n"
                r = await client.post(
                    "/api/rules/check", json={"program_text": text, "target": "program"}
                )
                body = r.json()
                self.assertTrue(body["override"])
                self.assertEqual(body["rules"][0]["origin"], "override")
                self.assertEqual(body["rules"][0]["line"], 3)

    async def test_score_refuses_the_test_split(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                r = await client.post(
                    "/api/rules/score", json={"program": "verdicts", "split": "test"}
                )
                self.assertEqual(
                    (r.status_code, r.json()), (400, {"error": "test split is sealed"})
                )
                r = await client.post("/api/rules/score", json={"corpus": "joern"})
                self.assertEqual(r.status_code, 400)
                r = await client.post("/api/rules/score", json={"limit": 61})
                self.assertEqual(r.status_code, 400)
                r = await client.post(
                    "/api/rules/score", json={"program": "verdicts", "split": "dev", "limit": 2}
                )
                self.assertEqual(r.status_code, 200, r.text)
                body = r.json()
                self.assertEqual(body["n"], 2)
                self.assertEqual(body["confusion"]["baseline"], body["confusion"]["candidate"])
                self.assertEqual(body["changed"], [])

    async def test_eval_diffs_a_toy_program_against_the_baseline(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                r = await client.post("/api/rules/eval", json={"facts": FACTS, "rules": TOY})
                self.assertEqual(r.status_code, 200, r.text)
                body = r.json()
                got = {d["p"]: d for d in body["derived"]}
                self.assertEqual(got["zz_one"]["rule"], "toy one")
                self.assertEqual(got["zz_one"]["origin"], "request")
                self.assertEqual(
                    got["zz_one"]["premises"],
                    [["cvss", ["CVE-2024-0001", 9.8], "S1 threat_lookup(query=CVE-2024-0001)"]],
                )
                self.assertEqual(got["zz_two"]["premises"], [["zz_one", ["CVE-2024-0001"], ""]])
                self.assertEqual(
                    sorted(body["diff"]["added"]),
                    [["zz_one", ["CVE-2024-0001"]], ["zz_two", ["CVE-2024-0001"]]],
                )
                self.assertEqual(body["diff"]["removed"], [])
                self.assertEqual(
                    body["diff"]["by_rule"],
                    {"toy one": {"added": 1, "removed": 0}, "toy two": {"added": 1, "removed": 0}},
                )
                self.assertEqual(body["rules_fired"]["toy one"], 1)
                self.assertFalse(body["timing"]["baseline_skipped"])
                self.assertEqual(body["facts_used"], 1)
                # An override replaces the core: its rules are "override", the core's
                # derivations are the removed side.
                override = "Decl cvss(Cve, Score).\n" + TOY
                r = await client.post(
                    "/api/rules/eval", json={"facts": FACTS, "program_text": override}
                )
                body = r.json()
                self.assertEqual(r.status_code, 200, r.text)
                self.assertTrue(body["override"])
                self.assertEqual({d["origin"] for d in body["derived"]}, {"override"})
                r = await client.post(
                    "/api/rules/eval", json={"facts": FACTS, "rules": TOY, "baseline": False}
                )
                body = r.json()
                self.assertIsNone(body["diff"])
                self.assertTrue(body["timing"]["baseline_skipped"])
                r = await client.post(
                    "/api/rules/eval", json={"facts": FACTS, "source": {"rid": "abcdef123456"}}
                )
                self.assertEqual(r.status_code, 400)

    async def test_rid_replay_needs_kept_facts(self):
        rid = "abcdef123456"
        lines = [
            {"rid": rid, "kind": "tool_done", "fields": {"name": "x", "outcome": "ok", "ms": "3"}}
        ]
        traces._put(traces.from_lines(rid, lines))
        live = traces.started("0123456789ab", origin="api")
        live.facts = [list(FACTS[0])]
        live.facts_count = 1
        with ExitStack() as stack:
            async with client_for(stack) as client:
                r = await client.get("/api/rules/facts", params={"rid": rid})
                self.assertEqual(
                    (r.status_code, r.json()), (404, {"error": "facts not kept for this rid"})
                )
                r = await client.get("/api/rules/facts", params={"rid": "0123456789ab"})
                self.assertEqual(r.status_code, 200, r.text)
                body = r.json()
                self.assertEqual(body["facts"], FACTS)
                self.assertEqual(body["ref"], {"kind": "rid", "value": "0123456789ab"})
                r = await client.get("/api/rules/facts")
                self.assertEqual(r.status_code, 400)
                r = await client.get("/api/rules/facts", params={"rid": rid, "ticket": "TKT-0001"})
                self.assertEqual(r.status_code, 400)
                r = await client.get("/api/rules/facts", params={"ticket": "TKT-9999"})
                self.assertEqual((r.status_code, r.json()), (404, {"error": "no such ticket"}))
                r = await client.get("/api/rules/eval")
                self.assertEqual(r.status_code, 405)
                r = await client.post(
                    "/api/rules/eval", json={"source": {"rid": "0123456789ab"}, "rules": TOY}
                )
                self.assertEqual(r.status_code, 200, r.text)
                self.assertIn("zz_one", {d["p"] for d in r.json()["derived"]})

    async def test_a_second_engine_job_is_refused_while_one_runs(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                await rules_api._busy.acquire()
                try:
                    r = await client.post("/api/rules/eval", json={"facts": FACTS})
                    self.assertEqual(
                        (r.status_code, r.json()), (429, {"error": "busy", "retry_after": 2})
                    )
                finally:
                    rules_api._busy.release()
                r = await client.post("/api/rules/eval", json={"facts": FACTS})
                self.assertEqual(r.status_code, 200, r.text)

    async def test_propose_refusal_is_a_400(self):
        with ExitStack() as stack:
            async with client_for(stack) as client:
                r = await client.post(
                    "/api/rules/propose",
                    json={"name": "x", "rule": "nope", "meaning": "m", "args": [], "kinds": {}},
                )
                self.assertEqual(r.status_code, 400)
                self.assertIn("error", r.json())


class Contract(unittest.TestCase):
    def test_every_route_is_in_the_openapi_document(self):
        from app import session_api

        for method, path in ROUTES:
            path = path.split("?")[0].replace("demo_src", "{id}")
            self.assertIn(method.lower(), session_api.OPENAPI["paths"][path], path)


if __name__ == "__main__":
    raise SystemExit(run_unittest(Routes, Contract))
