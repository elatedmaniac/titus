"""A ban's durable job cutoff survives unban and a later fresh admission."""

from _check import ok, summary  # noqa: E402

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from app.job_authority import JobCancelled, check
from app.registry import Registry
from app.revocations import subject_key


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    registry = Registry(root)
    projection = root / "revocations.json"
    alias = "operator@example.com"
    manifest = {"actor": alias, "collection": "private-test", "public": False, "authorized_ns": 100}
    registry.accept_job("old-job", "doc", "synthetic.txt", manifest)
    try:
        with (
            patch.dict(os.environ, AUTH_REVOCATIONS_FILE=str(projection)),
            patch("app.principals.tier_of", return_value="operator"),
        ):
            projection.write_text(
                json.dumps({"version": 1, "cutoffs": {subject_key(alias): 150}, "job_cutoffs": {}})
            )
            check(
                manifest, registry, "old-job", "private-test"
            )  # Sign-out alone preserves accepted work.
            projection.write_text(
                json.dumps({"version": 1, "cutoffs": {}, "job_cutoffs": {subject_key(alias): 200}})
            )
            try:
                check(manifest, registry, "old-job", "private-test")
            except JobCancelled:
                pass
            else:
                raise AssertionError("Old accepted job resumed after ban/unban")
            fresh = {**manifest, "authorized_ns": 300}
            registry.accept_job("fresh-job", "doc2", "fresh.txt", fresh)
            check(fresh, registry, "fresh-job", "private-test")
            with patch("app.principals.tier_of", return_value=None):
                try:
                    check(fresh, registry, "fresh-job", "private-test")
                except JobCancelled:
                    pass
                else:
                    raise AssertionError("Missing roster membership permitted job publication")
        ok("sign-out keeps accepted work; a ban cancels it; a fresh grant and roster loss behave")
    finally:
        registry._conn.close()

raise SystemExit(summary())
