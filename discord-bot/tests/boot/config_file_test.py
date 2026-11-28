"""Non-secret settings come from config.yaml; the environment overrides it; and every key
in the file is a real setting, so a typo fails here instead of silently using a default."""

from _check import run_unittest  # noqa: E402

import os
import re
import unittest
from unittest.mock import patch

import yaml

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import config  # noqa: E402

SECRET = re.compile(r"(^|_)(token|key|password|secret)$")


class ConfigFile(unittest.TestCase):
    def test_every_key_is_a_setting_and_none_is_a_secret(self):
        raw = yaml.safe_load(config.DEFAULT_CONFIG_FILE.read_text())
        fields = config.Settings.model_fields
        unknown = sorted(set(raw) - set(fields))
        self.assertEqual(unknown, [], "config.yaml keys must be Settings fields")
        self.assertEqual([k for k in raw if SECRET.search(k)], [], "no secrets in the file")
        self.assertGreaterEqual(len(raw), 30)

    def test_file_values_apply_and_the_environment_wins(self):
        raw = yaml.safe_load(config.DEFAULT_CONFIG_FILE.read_text())
        with patch.dict(
            os.environ,
            {
                "DISCORD_CONFIG_FILE": str(config.DEFAULT_CONFIG_FILE),
                "DISCORD_GOAL_APPROVALS_PER_RUN": "7",
            },
        ):
            os.environ.pop("DISCORD_TOOL_SURFACE", None)
            loaded = config.Settings()
        # tool_surface: the suite overlay pins "flat"; the file says "tiered".
        self.assertNotEqual(raw["tool_surface"], config.Settings().tool_surface)
        self.assertEqual(loaded.tool_surface, raw["tool_surface"], "file value applies")
        self.assertEqual(loaded.goal_approvals_per_run, 7, "environment overrides the file")
        self.assertEqual(
            loaded.model_base_url,
            os.environ["DISCORD_MODEL_BASE_URL"],
            "the test overlay still wins",
        )


if __name__ == "__main__":
    raise SystemExit(run_unittest(ConfigFile))
