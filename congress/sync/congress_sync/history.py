"""Past committee membership, 113th Congress (2013) to the last complete one, from the git
history of congress-legislators' committee-membership-current.yaml.

Every commit to the file inside a Congress is a snapshot of who sat where. An assignment's
start and end dates are the first and last snapshots that list it, so a member who left a
committee mid-Congress ends there. Members are keyed by bioguide id (early files sometimes
give only the thomas id, which the member table maps).
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

import httpx
import yaml

from . import sessions

SOURCE = "congress-legislators-history"
REPO = "unitedstates/congress-legislators"
PATH = "committee-membership-current.yaml"
FIRST = 113


def commits(client: httpx.Client) -> list[tuple[str, dt.date]]:
    """(sha, date) of every commit to the file, oldest first."""
    out, page = [], 1
    while True:
        r = client.get(
            f"https://api.github.com/repos/{REPO}/commits",
            params={"path": PATH, "per_page": 100, "page": page},
            headers={"Accept": "application/vnd.github+json"},
        )
        r.raise_for_status()
        batch = r.json()
        out += [
            (c["sha"], dt.date.fromisoformat(c["commit"]["committer"]["date"][:10])) for c in batch
        ]
        if len(batch) < 100:
            return sorted(out, key=lambda x: x[1])
        page += 1


def snapshot(client: httpx.Client, sha: str) -> dict[str, list[dict[str, Any]]]:
    r = client.get(f"https://raw.githubusercontent.com/{REPO}/{sha}/{PATH}")
    r.raise_for_status()
    return yaml.safe_load(r.content) or {}


def build(
    snapshots: list[tuple[dt.date, dict[str, list[dict]]]],
    by_thomas: dict[str, str],
    known_members: set[str],
    known_committees: set[str],
    through: int,
    names: dict[str, str] | None = None,
) -> tuple[list[dict], list[dict], list[dict]]:
    """(assignments, committees, unmatched) for the 113th Congress through `through`. A
    committee id the committee table lacks (a subcommittee since dissolved, which
    congress-legislators drops from its committee files) becomes a row of its own, under its
    parent when the parent is known; `names` gives parents' names."""
    found: dict[tuple[str, str, int], dict] = {}
    unmatched: dict[tuple, dict] = {}
    extra: dict[str, dict] = {}
    names = names or {}

    def committee(cid: str, congress: int) -> bool:
        if cid in known_committees:
            return True
        if not re.fullmatch(r"[HSJ][A-Z]{3}(\d{2})?", cid):
            return False
        parent = cid[:4] if len(cid) > 4 else None
        if parent and parent not in known_committees and parent not in extra:
            committee(parent, congress)
        row = extra.setdefault(cid, {
            "committee_id": cid, "chamber": {"H": "house", "S": "senate"}.get(cid[0], "joint"),
            "name": (f"{names.get(parent, parent)}: former subcommittee {cid[4:]}" if parent
                     else f"Former committee {cid}"),
            "parent_id": parent, "type": "subcommittee" if parent else "committee", "jurisdiction": "",
            "url": None, "first_congress": congress, "last_congress": congress,
        })  # fmt: skip
        row["first_congress"] = min(row["first_congress"], congress)
        row["last_congress"] = max(row["last_congress"], congress)
        return True

    for day, snap in sorted(snapshots, key=lambda s: s[0]):
        congress = sessions.of(day)
        if not FIRST <= congress <= through:
            continue
        for cid, members in (snap or {}).items():
            for m in members or []:
                bioguide = m.get("bioguide") or by_thomas.get(str(m.get("thomas") or "").zfill(5))
                if bioguide not in known_members or not committee(cid, congress):
                    key = (cid, bioguide or m.get("name"), congress)
                    unmatched[key] = {"committee": cid, "congress": congress, "member": m.get("name"),
                                      "bioguide": bioguide, "reason": "unknown member or committee"}  # fmt: skip
                    continue
                row = found.setdefault((bioguide, cid, congress), {
                    "bioguide": bioguide, "committee_id": cid, "congress": congress,
                    "start_date": day, "confidence": "exact",
                })  # fmt: skip
                row.update(
                    end_date=day,
                    rank=m.get("rank"),
                    title=m.get("title"),
                    party_side=m.get("party"),
                )
    return list(found.values()), list(extra.values()), list(unmatched.values())
