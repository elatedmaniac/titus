"""The dispatch bridge names every tool the bot registers, and is kept regenerated."""

import ast
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bridge_gen


class BridgeTests(unittest.TestCase):
    def test_every_registered_tool_resolves_to_a_function_in_source(self):
        table, unresolved = bridge_gen.build()
        self.assertEqual(unresolved, [])
        self.assertEqual(set(table), set(bridge_gen.specs()))
        self.assertGreater(len(table), 50)
        # A handler named by a `handler=` field, and a resource tool from another module.
        self.assertEqual(table["resource_list"]["call"], "resource_tools.listing")
        self.assertIn("url", table["web_fetch"]["params"])

    def test_the_bridge_is_python_that_calls_each_handler_once(self):
        table, _ = bridge_gen.build()
        tree = ast.parse(bridge_gen.render(table))
        dispatch, model = (n for n in tree.body if isinstance(n, ast.AsyncFunctionDef))
        self.assertEqual((dispatch.name, model.name), ("dispatch", "model"))
        branches = [n for n in dispatch.body if isinstance(n, ast.If)]
        self.assertEqual(len(branches), len(table))
        self.assertEqual(len(model.body), len(table))

    def test_the_committed_bridge_matches_the_bot(self):
        table, unresolved = bridge_gen.build()
        self.assertEqual(
            bridge_gen.BRIDGE.read_text(), bridge_gen.render(table), "run bridge_gen.py"
        )


if __name__ == "__main__":
    unittest.main()
