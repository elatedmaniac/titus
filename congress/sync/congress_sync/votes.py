"""Voteview roll calls and members' votes into store rows, one Congress and chamber at a time.

Voteview keys people by ICPSR id; its per-Congress members file gives each one's bioguide
id, so no name matching is needed. Cast codes: 1-3 yea (cast, paired, announced), 4-6 nay,
7-8 present, 9 not voting, 0 not a member at the time (dropped).
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import re

SOURCE = "voteview"
BASE = "https://voteview.com/static/data/out/"
CAST = {
    1: "Yea",
    2: "Yea",
    3: "Yea",
    4: "Nay",
    5: "Nay",
    6: "Nay",
    7: "Present",
    8: "Present",
    9: "Not Voting",
}
CHAMBERS = {"H": "house", "S": "senate"}
_BILL = re.compile(r"^(HR|S|HJRES|SJRES|HCONRES|SCONRES|HRES|SRES)0*(\d+)$")


def urls(congress: int, letter: str) -> dict[str, str]:
    return {
        kind: f"{BASE}{kind}/{letter}{congress}_{kind}.csv"
        for kind in ("rollcalls", "votes", "members")
    }


def rows(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text)))


def bill_id(number: str, congress: int) -> str | None:
    """Voteview's 'HRES5' as the store's 'hres5-119'; None for nominations, treaties and
    procedural votes."""
    m = _BILL.match((number or "").strip().upper())
    return f"{m.group(1).lower()}{int(m.group(2))}-{congress}" if m else None


def rollcall_id(congress: int, chamber: str, number: int | str) -> str:
    return f"{chamber[0]}{congress}-{int(number)}"


def _int(v: str) -> int | None:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def build(congress: int, letter: str, rollcalls: str, votes: str, members: str,
          known: set[str]) -> tuple[dict[str, list[dict]], list[dict]]:  # fmt: skip
    """(tables, unmatched) for one chamber of one Congress."""
    chamber = CHAMBERS[letter]
    listed = rows(members)
    icpsr_to_bioguide = {
        _int(m["icpsr"]): m["bioguide_id"]
        for m in listed
        if m.get("bioguide_id") and m.get("chamber", "").lower() == chamber
    }
    # Voteview records the President's announced position as a vote; not a member's.
    presidents = {_int(m["icpsr"]) for m in listed if m.get("chamber") == "President"}
    calls = []
    for r in rows(rollcalls):
        n = _int(r.get("rollnumber"))
        if n is None:
            continue
        calls.append({
            "rollcall_id": rollcall_id(congress, chamber, n), "congress": congress, "chamber": chamber,
            "number": n, "date": dt.date.fromisoformat(r["date"]), "question": r.get("vote_question") or None,
            "result": r.get("vote_result") or None, "bill_id": bill_id(r.get("bill_number", ""), congress),
            "description": r.get("vote_desc") or r.get("dtl_desc") or None,
            "yea": _int(r.get("yea_count")), "nay": _int(r.get("nay_count")),
            "session": _int(r.get("session")), "clerk_number": _int(r.get("clerk_rollnumber")),
        })  # fmt: skip
    ids = {c["rollcall_id"] for c in calls}
    out, unmatched, seen = [], [], set()
    for v in rows(votes):
        position = CAST.get(_int(v.get("cast_code")) or 0)
        if position is None:
            continue
        rid = rollcall_id(congress, chamber, v["rollnumber"])
        if _int(v.get("icpsr")) in presidents:
            continue
        bioguide = icpsr_to_bioguide.get(_int(v.get("icpsr")))
        if bioguide not in known or rid not in ids:
            unmatched.append({"rollcall": rid, "icpsr": v.get("icpsr"), "bioguide": bioguide,
                              "reason": "unknown roll call" if rid not in ids else "no member for icpsr"})  # fmt: skip
            continue
        if (rid, bioguide) in seen:
            continue
        seen.add((rid, bioguide))
        out.append(
            {"congress": congress, "rollcall_id": rid, "bioguide": bioguide, "position": position}
        )
    return {"rollcall": calls, "vote": out}, unmatched
