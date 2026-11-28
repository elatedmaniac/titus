"""Maintenance orchestration failures, using subprocess doubles, no daemon."""

import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

spec = importlib.util.spec_from_file_location(
    "privacy_runner", Path(__file__).resolve().parents[1] / "privacy.py"
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTest(unittest.TestCase):
    def test_unapproved_never_stops_services(self):
        with (
            patch.object(runner, "control", side_effect=PermissionError),
            patch.object(runner, "run") as run,
        ):
            with self.assertRaises(PermissionError):
                runner.execute("a" * 32, "b" * 64)
            run.assert_not_called()

    def test_changed_inventory_requires_new_approval(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".privacy-maintenance").mkdir()
            row = {
                "sha": "a" * 64,
                "state": "approved",
                "plan": '{"version": 2, "remove_shared": false, "graph_nodes": []}',
            }
            with (
                patch.object(runner, "ROOT", root),
                patch.object(runner, "control", return_value=row) as control,
                patch.object(runner, "running", return_value={"discord-bot"}),
                patch.object(runner, "no_workers"),
                patch.object(runner, "inventory", return_value={}),
                patch.object(runner, "run") as run,
                patch.object(runner, "adapter") as adapter,
            ):
                with self.assertRaises(ValueError):
                    runner.execute("a" * 32, "a" * 64)
                self.assertEqual(control.call_count, 1)
                adapter.assert_not_called()
                self.assertEqual(run.call_count, 2)  # stop, then restore

    def test_interrupted_apply_retains_resume_services(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".privacy-maintenance").mkdir()
            plan = {
                "version": 2,
                "remove_shared": False,
                "graph_nodes": [],
                "qdrant": {"uid": None},
                "docling": {"documents": [], "tickets": []},
            }
            row = {
                "sha": "a" * 64,
                "state": "applying",
                "email": "target@example.com",
                "plan": json.dumps(plan),
            }
            with (
                patch.object(runner, "ROOT", root),
                patch.object(runner, "control", return_value=row) as control,
                patch.object(runner, "running", return_value={"discord-bot"}),
                patch.object(runner, "no_workers"),
                patch.object(runner, "run"),
                patch.object(runner, "adapter", side_effect=RuntimeError),
            ):
                with self.assertRaises(RuntimeError):
                    runner.execute("a" * 32, "a" * 64)
                self.assertEqual(
                    json.loads((root / ".privacy-maintenance" / ("a" * 32 + ".json")).read_text()),
                    ["discord-bot"],
                )
                self.assertFalse(any(c.args[0] == "finish" for c in control.call_args_list))


if __name__ == "__main__":
    unittest.main()
