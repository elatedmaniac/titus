"""graph_write loads rows from a sandbox file as $rows under one approval, and refuses
inline statements too large to review."""

import json
import os
import unittest
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import tools  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402
from app.tools import Failure  # noqa: E402

GRAPH = "11111111-1111-4111-8111-111111111111"
ROWS = [
    {"r": "36", "p": "156", "year": "2014", "kg": "12.5"},
    {"r": "76", "p": "156", "year": "2014", "kg": "7"},
]
UNWIND = "UNWIND $rows AS row MERGE (a:Country {key:row.r}) RETURN count(a) AS n"


def context():
    return RequestContext(
        "owner@example.com",
        "7",
        "11",
        "11",
        False,
        False,
        AsyncMock(return_value=True),
        AsyncMock(),
        request_id="r",
        tier="admin",
    )


def sandbox(stdout):
    return AsyncMock(
        return_value=httpx.Response(200, json={"stdout": stdout, "stderr": "", "truncated": False})
    )


class InlineCap(unittest.IsolatedAsyncioTestCase):
    async def test_a_statement_over_the_clause_cap_is_refused_with_the_file_route(self):
        cypher = " ".join(f"MERGE (n{i}:X {{k:{i}}})" for i in range(26))
        found = await tools._precheck_graph_write({"cypher": cypher, "graph_id": GRAPH})
        self.assertIsInstance(found, Failure)
        self.assertEqual(found.outcome, "invalid")
        self.assertIn("26 MERGE/CREATE clauses", str(found))
        self.assertIn("rows_from", str(found))

    async def test_a_reviewable_statement_passes(self):
        cypher = " ".join(f"MERGE (n{i}:X {{k:{i}}})" for i in range(25)) + " RETURN 1"
        self.assertIsNone(await tools._precheck_graph_write({"cypher": cypher, "graph_id": GRAPH}))


class FileLoad(unittest.IsolatedAsyncioTestCase):
    async def test_rows_ride_as_the_pinned_parameter_and_the_card_shows_a_sample(self):
        args = {
            "cypher": UNWIND,
            "graph_id": GRAPH,
            "rows_from": "/workspace/flows.csv",
            "request_id": GRAPH,
        }
        post = sandbox(json.dumps(ROWS))
        with bind(context()), patch.object(tools._ds, "post", post):
            self.assertIsNone(await tools._precheck_graph_write(args))
            recorded, pinned = await tools._approval_subject("graph_write", args)
        self.assertEqual(args["params"]["rows"], ROWS, "the handler sends exactly these rows")
        self.assertEqual(pinned["parameters"]["rows"], ROWS, "the approval pins them")
        self.assertEqual(pinned["cypher"], UNWIND)
        code = post.call_args.kwargs["json"]["code"]
        self.assertIn('"/workspace/flows.csv"', code)
        card = tools._ask_graph_write(args)
        self.assertIn("Rows: 2 from /workspace/flows.csv", card.detail)
        self.assertNotIn('"year": "2014"}, {"kg": "7"', card.detail[-50:], "no row dump at the end")

    def test_a_model_supplied_rows_parameter_is_shown_in_full(self):
        card = tools._ask_graph_write(
            {"cypher": UNWIND, "graph_id": GRAPH, "params": {"rows": [{"r": "hidden-marker"}]}}
        )
        self.assertIn("hidden-marker", card.detail)

    async def test_the_cypher_must_consume_rows(self):
        found = await tools._precheck_graph_write(
            {
                "cypher": "MERGE (a:X) RETURN 1",
                "graph_id": GRAPH,
                "rows_from": "/workspace/flows.csv",
            }
        )
        self.assertIsInstance(found, Failure)
        self.assertIn("$rows", str(found))

    async def test_paths_outside_the_sandbox_never_reach_it(self):
        post = sandbox("[]")
        with bind(context()), patch.object(tools._ds, "post", post):
            for path in ("/etc/passwd", "/workspace/../etc/x.csv", "/workspace/notes.txt"):
                found = await tools._rows_from_file(path)
                self.assertIsInstance(found, Failure, path)
        post.assert_not_called()

    async def test_oversized_and_empty_files_are_refused(self):
        with (
            bind(context()),
            patch.object(tools._ds, "post", sandbox(json.dumps({"too_large": 999999}))),
        ):
            found = await tools._rows_from_file("/workspace/big.csv")
        self.assertIn("cap is", str(found))
        with bind(context()), patch.object(tools._ds, "post", sandbox("[]")):
            found = await tools._rows_from_file("/workspace/empty.csv")
        self.assertIn("no records", str(found))

    async def test_the_handler_loads_rows_itself_when_no_gate_ran(self):
        write = AsyncMock(return_value="ok")
        with (
            bind(context()),
            patch.object(tools._ds, "post", sandbox(json.dumps(ROWS))),
            patch.object(tools.graph, "write", write),
        ):
            await tools.graph_write(
                UNWIND, graph_id=GRAPH, rows_from="/workspace/flows.json", request_id=GRAPH
            )
        self.assertEqual(write.call_args.kwargs["params"]["rows"], ROWS)


if __name__ == "__main__":
    suite = unittest.TestSuite()
    for case in (InlineCap, FileLoad):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(case))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    failed = len(result.failures) + len(result.errors)
    print(f"{result.testsRun - failed} passed, {failed} failed")
    raise SystemExit(bool(failed))
