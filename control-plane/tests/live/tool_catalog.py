"""Verify the native datastore tool catalog against real linked identities.

Read-only: lists the catalog as the bot workload for each current linked identity,
in shared and private context, and compares it with the manifest's own rules. Never
changes bindings, tiers, revocations or tasks. Requires CONTROL_TOOL_CATALOG=true.
"""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _control  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--container", default=_control.CONTAINER)
args = parser.parse_args()

MANIFEST = json.loads(
    (Path(__file__).resolve().parents[2] / "tools" / "datastore.json").read_text()
)["tools"]
LADDER = ("reader", "operator", "admin")


def expected(tier, private):
    names = set()
    for tool in MANIFEST:
        if LADDER.index(tier) < LADDER.index(tool["min_tier"]):
            continue
        if private and not tool["private_ok"]:
            continue
        names.add(tool["name"])
    return names


def catalog(token, body):
    return _control.http(
        args.container,
        "POST",
        "/tools/catalog",
        headers={"Authorization": "Bearer " + token},
        json=body,
    )


link_volume = _control.mounts(args.container)["/data/link"]
rows = _control.sql(
    link_volume,
    "bindings.sqlite",
    [
        [
            "SELECT b.discord_id, b.google_email, a.tier FROM binding b "
            "JOIN auth_principals a ON a.email=b.google_email "
            "WHERE b.reattest_by>strftime('%s','now') ORDER BY a.tier, b.discord_id",
            [],
        ]
    ],
)[0]
assert rows, "An existing current linked identity is required"
curator = _control.env(args.container).get("LINK_PUBLIC_CORPUS_OWNER", "").strip().lower()
token = _control.workload_token("identity")
revisions = set()
checked = 0
for row in rows:
    is_curator = bool(curator) and row["google_email"].lower() == curator
    for workspace in ("public", "private"):
        reply = catalog(token, {"discord_id": row["discord_id"], "workspace": workspace})
        if reply["status"] == 403:
            # Pending onboarding or a cut-off credential: refused, never listed.
            continue
        assert reply["status"] == 200, ("Catalog refused", reply["status"])
        body = reply["body"]
        revisions.add(body["revision"])
        names = {t["name"] for t in body["tools"]}
        want = expected(row["tier"], workspace == "private")
        assert names == want, (row["tier"], workspace, sorted(names ^ want))
        for tool in body["tools"]:
            scope = tool["spec"]["parameters"]["properties"].get("scope", {}).get("enum")
            curated = next(t for t in MANIFEST if t["name"] == tool["name"])["curated"]
            if curated:
                assert ("shared" in scope) == is_curator, (tool["name"], scope)
        checked += 1
assert checked, "No identity could be listed"
assert len(revisions) == 1, "One process serves one catalog revision"

# Refusals: no workload token, unknown fields, unknown role or category.
first = rows[0]["discord_id"]
assert catalog("not-a-token", {"discord_id": first})["status"] in (401, 403)
for bad in (
    {"discord_id": first, "tier": "admin"},
    {"discord_id": first, "role": "root"},
    {"discord_id": first, "categories": ["security"]},
    {"discord_id": first, "workspace": "everyone"},
    {"discord_id": "not-digits"},
):
    status = catalog(token, bad)["status"]
    assert status == 400, (sorted(bad), status)
print(json.dumps({"identities_listed": checked, "revision": revisions.pop()}))
