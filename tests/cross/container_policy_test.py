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

    def test_inventory_users_are_the_images_own(self):
        # Against the images on this host: an entry is the default a service gets when the
        # compose file sets no user, so it must be what the image says, not what was typed.
        import json

        users = json.loads((policy.POLICY / "inventory.json").read_text())["image_users"]
        absent = policy.verify_image_users(users)
        self.assertLess(len(absent), len(users), "no inventory image is on this host")

    def test_inventory_user_that_differs_from_the_image_fails(self):
        reference = "example/app:1@sha256:" + "0" * 64
        with patch.object(policy, "image_default_user", return_value=policy.ROOT_USER):
            self.assertEqual(policy.verify_image_users({reference: "root"}), [])
            with self.assertRaisesRegex(ValueError, "inventory says '1000:1000'.*'root'"):
                policy.verify_image_users({reference: "1000:1000"})
        # An image that is not here is reported, not passed and not failed.
        with patch.object(policy, "image_default_user", return_value=None):
            self.assertEqual(policy.verify_image_users({reference: "1000:1000"}), [reference])
        with self.assertRaisesRegex(ValueError, "pinned by digest"):
            policy.image_default_user("example/app:1")

    def test_image_without_a_user_is_read_as_root(self):
        done = subprocess.CompletedProcess([], 0, '""\n', "")
        with patch.object(policy.subprocess, "run", return_value=done) as run:
            self.assertEqual(
                policy.image_default_user("example/app:1@sha256:" + "0" * 64), policy.ROOT_USER
            )
        # Looked up by digest alone: the tag is dropped.
        self.assertEqual(run.call_args.args[0][-1], "example/app@sha256:" + "0" * 64)

    def test_unlisted_third_party_image_is_refused(self):
        import json
        import shutil
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "container-policy"
            shutil.copytree(policy.POLICY, copy)
            config = json.loads((copy / "inventory.json").read_text())
            dropped = next(k for k in config["image_users"] if "cloudflared" in k)
            del config["image_users"][dropped]
            (copy / "inventory.json").write_text(json.dumps(config))
            with (
                patch.object(policy, "POLICY", copy),
                self.assertRaisesRegex(ValueError, "cloudflared.*not in the inventory"),
            ):
                policy.inputs()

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
