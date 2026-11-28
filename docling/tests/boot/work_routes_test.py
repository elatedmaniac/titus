"""Work-item routes after the control-plane cutover: every write answers 410 naming the new
home, reads of the archived vault are still served, and nothing is written."""

import shutil
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from _check import check, check_true, summary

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

# Headings: what a title is, and that a line built to make the pattern retry does not.
body = "## Plan  \nfirst\n\n###   Checkpoint one\t \n_2026-01-01_\nsecond\n##\n## \n####  not one\n"
check(
    "headings and where their content starts",
    [
        (m.group(1), m.group(2), body[m.end() : m.end() + 5])
        for m in tickets._HEADING.finditer(body)
    ],
    [("##", "Plan", "\nfirs"), ("###", "Checkpoint one", "\n_202")],
)
hostile = "## a" + " " * 100_000 + "b" + " " * 100_000 + "\ntext\n"
started = time.monotonic()
found = [m.group(2)[:1] + m.group(2)[-1:] for m in tickets._HEADING.finditer(hostile)]
elapsed = time.monotonic() - started
check("a heading of 200,000 spaces is one heading", found, ["ab"])
# The pattern this replaced took about 0.12 s on 16,000 characters and four times that for
# each doubling: minutes here. Two seconds is far above what a linear scan needs.
check_true(f"and is read in linear time ({elapsed:.3f}s)", elapsed < 2.0)

raise SystemExit(summary())
