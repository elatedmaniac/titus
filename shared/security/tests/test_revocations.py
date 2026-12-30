import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from beepboop_security import revocations


class ProjectionConfiguration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "revocations.json"

    def write(self, data) -> None:
        self.path.write_text(json.dumps(data))

    def env(self, value: str):
        return patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": value})

    def test_unset_denies_instead_of_revoking_nothing(self):
        for value in ("", "   ", "relative/revocations.json"):
            with self.subTest(value=value), self.env(value):
                self.assertIsNotNone(revocations.configuration_problem())
                with self.assertRaises(ValueError):
                    revocations.snapshot()
                with self.assertRaises(ValueError):
                    revocations.require_current("user@example.com", time.time_ns())

    def test_variable_absent_entirely(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNotNone(revocations.configuration_problem())
            with self.assertRaises(ValueError):
                revocations.require_current("user@example.com", time.time_ns())

    def test_configured_empty_projection_admits(self):
        self.write({"version": 1, "cutoffs": {}})
        with self.env(str(self.path)):
            self.assertIsNone(revocations.configuration_problem())
            revocations.require_current("user@example.com", time.time_ns())

    def test_missing_or_corrupt_projection_denies(self):
        for label, prepare in (
            ("missing", lambda: None),
            ("not json", lambda: self.path.write_text("{")),
            ("empty object", lambda: self.write({})),
            ("wrong version", lambda: self.write({"version": 2, "cutoffs": {}})),
            ("bad entry", lambda: self.write({"version": 1, "cutoffs": {"short": 1}})),
        ):
            with self.subTest(label), self.env(str(self.path)):
                self.path.unlink(missing_ok=True)
                prepare()
                with self.assertRaises(ValueError):
                    revocations.require_current("user@example.com", time.time_ns())

    def test_cutoff_revokes_older_credentials_only(self):
        now = time.time_ns()
        key = revocations.subject_key("User@Example.com ")
        self.write({"version": 1, "cutoffs": {key: now}})
        with self.env(str(self.path)):
            with self.assertRaises(ValueError):
                revocations.require_current("user@example.com", now)
            revocations.require_current("user@example.com", now + 1)

    def test_workload_generation_and_enablement(self):
        self.write({"version": 1, "cutoffs": {}})
        with self.env(str(self.path)):
            revocations.require_workload_current("discord-bot", 1)
            with self.assertRaises(ValueError):
                revocations.require_workload_current("discord-bot", 0)
        self.write(
            {
                "version": 1,
                "cutoffs": {},
                "workloads": {"discord-bot": {"enabled": True, "generation": 2}},
            }
        )
        with self.env(str(self.path)):
            with self.assertRaises(ValueError):
                revocations.require_workload_current("discord-bot", 1)
            revocations.require_workload_current("discord-bot", 2)
            revocations.require_workload_current("docling-ingest", 1)
        self.write(
            {
                "version": 1,
                "cutoffs": {},
                "workloads": {"discord-bot": {"enabled": False, "generation": 2}},
            }
        )
        with self.env(str(self.path)), self.assertRaises(ValueError):
            revocations.require_workload_current("discord-bot", 2)
        for bad in (
            {"version": 1, "cutoffs": {}, "workloads": []},
            {
                "version": 1,
                "cutoffs": {},
                "workloads": {"discord-bot": {"enabled": "yes", "generation": 1}},
            },
            {
                "version": 1,
                "cutoffs": {},
                "workloads": {"discord-bot": {"enabled": True, "generation": 0}},
            },
        ):
            self.write(bad)
            with self.subTest(bad=bad), self.env(str(self.path)), self.assertRaises(ValueError):
                revocations.require_workload_current("discord-bot", 1)


if __name__ == "__main__":
    unittest.main()
