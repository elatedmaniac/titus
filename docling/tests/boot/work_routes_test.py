"""Work-item routes after the control-plane cutover: every write answers 410 naming the new
home, reads of the archived vault are still served, and nothing is written."""

import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from _check import check, summary

from app import authz, main, principals, tickets
from app.config import settings
from app.registry import Registry

CURATOR = "curator@x.io"

root = Path(tempfile.mkdtemp(prefix="work-routes-"))
try:
    with (
        patch.object(settings, "ticket_dir", root),
        patch.object(settings, "public_corpus_owner", CURATOR),
        patch.object(settings, "authz_enabled", True),
    ):
        authz.load_policy()
        main.app.state.registry = Registry(root / "public")
        client = TestClient(main.app)

        def call(method, path, *, email=CURATOR, tier="operator", **kwargs):
            with (
                patch.object(authz, "principal_of", return_value=email),
                patch.object(principals, "tier_of", return_value=tier),
            ):
                return client.request(method, path, **kwargs)

        check("retired is the default", settings.ticket_routes_retired, True)
        ref = tickets.open_item(requester=CURATOR, summary="archived", exit_criteria="x").id
        before = call("GET", f"/work/{ref}").json()
        writes = [
            ("POST", "/work", {"summary": "New", "exit_criteria": "done when", "thread": "u"}),
            ("POST", f"/work/{ref}/notes", {"text": "late note"}),
            (
                "PUT",
                f"/work/{ref}/checkpoint",
                {"completed": "a", "current_state": "b", "next_step": "c"},
            ),
            ("POST", f"/work/{ref}/close-proposal", {"outcome": "done now"}),
            ("POST", f"/work/{ref}/close", {}),
            ("POST", f"/work/{ref}/reopen", {"reason": "again"}),
        ]
        for method, path, body in writes:
            gone = call(method, path, json=body)
            check(
                f"{method} {path.replace(ref, '{ref}')} is 410 naming the control plane",
                (gone.status_code, gone.json().get("detail")),
                (410, main.WORK_MOVED),
            )
        check("reads still served", call("GET", f"/work/{ref}").status_code, 200)
        check(
            "listing still served", call("GET", "/work", params={"status": "all"}).status_code, 200
        )
        check("nothing was written", call("GET", f"/work/{ref}").json(), before)
finally:
    shutil.rmtree(root, ignore_errors=True)

raise SystemExit(summary())
