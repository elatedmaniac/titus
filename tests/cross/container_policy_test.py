"""Scanner normalization and failure controls. Explicit invocation; requires Conftest image."""

import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "container_policy", ROOT / "scripts/container-policy.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class Normalization(unittest.TestCase):
    def test_image_only_services_resolve_repository_build_users(self):
        services = {row["id"]: row for row in policy.inputs()["services"]}
        for consumer, producer in (
            ("docker-compose.yml:docling-test", "docker-compose.yml:docling-ingest"),
        ):
            with self.subTest(consumer=consumer):
                expected = services[producer]["user"]
                self.assertTrue(expected)
                self.assertNotIn(expected.split(":")[0], ("root", "0"))
                self.assertEqual(services[consumer]["user"], expected)

    def test_bases_skip_build_stages_and_scratch(self):
        rows = [
            {"Cmd": "from", "Value": ["rust:1.90@sha256:" + "0" * 64, "AS", "Build"]},
            {"Cmd": "from", "Value": ["build"]},
            {"Cmd": "from", "Value": ["scratch"]},
            {"Cmd": "from", "Value": ["python:3.12-slim"]},
        ]
        self.assertEqual(policy.bases(rows), ["rust:1.90@sha256:" + "0" * 64, "python:3.12-slim"])

    def test_every_registry_image_is_pinned_in_source(self):
        data = policy.inputs()
        for row in data["dockerfiles"]:
            for base in row["bases"]:
                with self.subTest(dockerfile=row["path"]):
                    self.assertRegex(base, r"@sha256:[0-9a-f]{64}$")
        for row in data["services"]:
            if not row["dockerfile"]:
                with self.subTest(service=row["id"]):
                    self.assertRegex(row["image"], r"@sha256:[0-9a-f]{64}$")

    def test_multistage_and_build_override(self):
        import json

        parsed = json.loads(
            policy.conftest(
                ["parse", "--parser", "dockerfile", "-"],
                "FROM python AS build\nUSER root\nFROM debian AS runtime\nARG UID=10004\nUSER ${UID}:1000\n",
            )
        )
        rows = [row for group in parsed for row in group]
        self.assertEqual(policy.runtime_user(rows), "10004:1000")
        self.assertEqual(policy.runtime_user(rows, {"UID": "0"}), "0:1000")
        self.assertEqual(policy.runtime_user(rows, target="build"), "root")
        with self.assertRaises(ValueError):
            policy.runtime_user(rows, target="missing")

    def test_mount_forms_and_traversal(self):
        first = policy.mount("./monitoring:/config:ro", ROOT)
        second = policy.mount(
            {"type": "bind", "source": "./monitoring", "target": "/config", "read_only": True}, ROOT
        )
        self.assertEqual(first, second)
        self.assertEqual(policy.mount("data:/safe/../app", ROOT)["target"], "/app")
        self.assertTrue(policy.mount(".:/repo:ro", ROOT)["escapes_repository"])
        self.assertTrue(policy.mount("../:/outside:ro", ROOT)["escapes_repository"])
        self.assertEqual(policy.mount("data:/data", ROOT)["type"], "volume")
        for value in ("./file:/config:ro,rw", "${HOST}:/data", "data:relative"):
            with self.assertRaises(ValueError):
                policy.mount(value, ROOT)

    def test_scanner_error_fails(self):
        with (
            patch.object(
                policy.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 127, "", "missing scanner"),
            ),
            self.assertRaisesRegex(RuntimeError, "missing scanner"),
        ):
            policy.conftest(["verify"])


if __name__ == "__main__":
    unittest.main()
