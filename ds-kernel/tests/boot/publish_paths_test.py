"""Artifact publication refuses paths that leave the session directory, malformed exports and
an over-quota workspace (moved from security/tests/unit_security.py)."""

import base64
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("DS_AUTHORIZED_EMAILS", "eval@example.com")

from _check import run_unittest  # noqa: E402

from app.config import settings  # noqa: E402
from app.kernels import publish_files  # noqa: E402


class Boundaries(unittest.TestCase):
    def test_untrusted_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.write_text("keep")
            (root / "link").symlink_to(root, target_is_directory=True)
            for name in (
                "../outside",
                "/etc/passwd",
                "link/outside",
                "./outside",
                "a/../../outside",
            ):
                with self.assertRaises((ValueError, OSError)):
                    publish_files(
                        root,
                        {
                            "files": [
                                {"name": name, "data": base64.b64encode(b"overwrite").decode()}
                            ]
                        },
                    )
                self.assertEqual(outside.read_text(), "keep")
            publish_files(root, {"files": [{"name": "safe/result.txt", "data": "NDI="}]})
            self.assertEqual((root / "safe/result.txt").read_text(), "42")

    def test_malformed_export_and_quota(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                publish_files(Path(tmp), {"files": [{"name": "x", "data": "!not-base64!"}]})
            with patch.object(settings, "max_workspace_bytes", 1), self.assertRaises(OSError):
                publish_files(Path(tmp), {"files": [{"name": "x", "data": "NDI="}]})


if __name__ == "__main__":
    raise SystemExit(run_unittest(Boundaries))
