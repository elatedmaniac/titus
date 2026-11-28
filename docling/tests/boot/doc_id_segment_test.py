"""A document id is one path segment: the registry and the routes refuse anything else."""

from _check import check_true, expect, summary  # noqa: E402

import tempfile
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from app import authz
from app.config import settings
from app.main import app
from app.registry import Registry, segment

authz.load_policy()

for good in ("0123456789abcdef", "a" * 64, "d-91", "same-id", "v1.2_x"):
    expect(segment(good) == good)
for bad in ("..", ".", "../x", "a/b", "", ".hidden", "a" * 129, "a\x00b", "a b"):
    try:
        segment(bad)
    except ValueError:
        continue
    raise AssertionError(f"accepted {bad!r}")

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    registry = Registry(root=root / "registry")
    sentinel = root / "registry" / "registry.db"
    outside = root / "outside.txt"
    outside.write_text("keep")
    (registry.evidence / "deadbeefdeadbeef").mkdir()
    (registry.evidence / "deadbeefdeadbeef" / "page.png").write_bytes(b"x")
    before = sorted(p.name for p in (root / "registry").iterdir())
    for bad in ("..", "../..", "."):
        try:
            registry.delete_artifacts(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"delete_artifacts accepted {bad!r}")
        try:
            registry.parsed_path(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"parsed_path accepted {bad!r}")
    expect(sorted(p.name for p in (root / "registry").iterdir()) == before)
    expect(outside.read_text() == "keep" and sentinel.exists())
    expect(registry.delete_artifacts("deadbeefdeadbeef") is True)
    expect(not (registry.evidence / "deadbeefdeadbeef").exists())
    registry.close() if hasattr(registry, "close") else None

# The routes refuse a bad id before any handler runs, for every method that takes one.
app.state.registry = Mock()
app.state.registry.get_document.return_value = None  # unknown to authz; the id never reaches it
app.state.store = Mock()
with (
    patch.object(settings, "task_grants_required", False),
    patch("app.principals.tier_of", return_value="admin"),
    patch.object(authz, "principal_of", return_value="max@x.io"),
):
    client = TestClient(app, raise_server_exceptions=False)
    for method, path in (
        ("delete", "/documents/.."),
        ("delete", "/documents/%2e%2e"),
        ("get", "/documents/.."),
        ("get", "/documents/../chunks"),
        ("get", "/documents/../markdown"),
        ("put", "/documents/../reingest"),
    ):
        r = getattr(client, method)(path)
        check_true((method, path, r.status_code, r.text[:120]), r.status_code in (404, 422))
    app.state.registry.delete_artifacts.assert_not_called()
    app.state.store.delete_document.assert_not_called()

raise SystemExit(summary())
