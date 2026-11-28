"""unitedstates/congress-legislators into store rows: members, names, terms, parties,
leadership, social accounts, committees and the current committee membership.

Pure functions over the published JSON, so they are tested without a database. Only people
with service in the 100th Congress (1987) or later are kept.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

from . import sessions

SOURCE = "congress-legislators"
BASE = "https://unitedstates.github.io/congress-legislators/"
FILES = (
    "legislators-current.json",
    "legislators-historical.json",
    "legislators-social-media.json",
    "committees-current.json",
    "committees-historical.json",
    "committee-membership-current.json",
)
SOCIAL = ("twitter", "youtube", "instagram", "facebook", "mastodon")
CHAMBER = {"rep": "house", "sen": "senate"}


def _day(value: Any) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(value)[:10]) if value else None
    except ValueError:
        return None


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def words(text: str) -> str:
    """Lowercase letters and digits joined by single spaces: the search form of a name."""
    return " ".join(re.findall(r"[a-z0-9]+", str(text).lower()))


def in_scope(person: dict[str, Any]) -> bool:
    cutoff = sessions.start(sessions.FIRST)
    return any((_day(t.get("end")) or cutoff) > cutoff for t in person.get("terms") or [])


def member_rows(people: list[dict[str, Any]], current: bool) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {
        "member": [], "member_name": [], "term": [], "party_affiliation": [], "leadership_role": [],
    }  # fmt: skip
    for p in people:
        ids, name, bio = p.get("id") or {}, p.get("name") or {}, p.get("bio") or {}
        bioguide = ids.get("bioguide")
        if not bioguide or not name.get("last") or not in_scope(p):
            continue
        first, last = str(name.get("first") or ""), str(name["last"])
        full = name.get("official_full") or " ".join(
            x for x in (first, name.get("middle"), last, name.get("suffix")) if x
        )
        out["member"].append({
            "bioguide": bioguide, "icpsr": _int(ids.get("icpsr")),
            "fec_ids": [str(x) for x in ids.get("fec") or []], "govtrack": _int(ids.get("govtrack")),
            "lis": ids.get("lis"), "thomas": ids.get("thomas"), "opensecrets": ids.get("opensecrets"),
            "votesmart": _int(ids.get("votesmart")), "wikipedia": ids.get("wikipedia"),
            "ballotpedia": ids.get("ballotpedia"), "first": first, "middle": name.get("middle"),
            "last": last, "suffix": name.get("suffix"), "nickname": name.get("nickname"),
            "official_full": full, "birthday": _day(bio.get("birthday")), "gender": bio.get("gender"),
            "current": current,
        })  # fmt: skip
        names = {(words(full), "official"), (words(f"{first} {last}"), "first_last")}
        if name.get("nickname"):
            names.add((words(f"{name['nickname']} {last}"), "nickname_last"))
        for other in p.get("other_names") or []:
            if other.get("last"):
                names.add((words(f"{other.get('first', '')} {other['last']}"), "other"))
        out["member_name"] += [
            {"bioguide": bioguide, "name": n, "kind": k} for n, k in sorted(names) if n
        ]
        seen_terms = set()
        parties: list[dict] = []
        for t in p.get("terms") or []:
            chamber, begin, finish = (
                CHAMBER.get(t.get("type")),
                _day(t.get("start")),
                _day(t.get("end")),
            )
            if not chamber or not begin or not finish or (bioguide, chamber, begin) in seen_terms:
                continue
            seen_terms.add((bioguide, chamber, begin))
            out["term"].append({
                "bioguide": bioguide, "chamber": chamber, "state": t.get("state"),
                "district": _int(t.get("district")) if chamber == "house" else None,
                "senate_class": _int(t.get("class")) if chamber == "senate" else None,
                "start_date": begin, "end_date": finish, "party": t.get("party"),
                "caucus_party": t.get("caucus"), "how": t.get("how"), "url": t.get("url"),
            })  # fmt: skip
            spans = t.get("party_affiliations") or [
                {"start": t.get("start"), "end": t.get("end"), "party": t.get("party")}
            ]
            for s in spans:
                a, b = _day(s.get("start")), _day(s.get("end"))
                if not (a and b and s.get("party")):
                    continue
                if parties and parties[-1]["party"] == s["party"] and parties[-1]["end_date"] >= a:
                    parties[-1]["end_date"] = max(
                        parties[-1]["end_date"], b
                    )  # contiguous: one span
                else:
                    parties.append(
                        {"bioguide": bioguide, "party": s["party"], "start_date": a, "end_date": b}
                    )
        out["party_affiliation"] += parties
        roles = {}
        for r in p.get("leadership_roles") or []:
            a = _day(r.get("start"))
            if a and r.get("title"):
                roles[(r["title"], a)] = {
                    "bioguide": bioguide, "title": r["title"], "chamber": r.get("chamber") or "",
                    "start_date": a, "end_date": _day(r.get("end")),
                }  # fmt: skip
        out["leadership_role"] += list(roles.values())
    return out


def social_rows(entries: list[dict[str, Any]], known: set[str], today: dt.date) -> list[dict]:
    out = []
    for e in entries:
        bioguide, social = (e.get("id") or {}).get("bioguide"), e.get("social") or {}
        if bioguide not in known:
            continue
        for platform in SOCIAL:
            handle = social.get(platform)
            if not handle and platform == "youtube" and social.get("youtube_id"):
                handle = social["youtube_id"]
            if handle:
                out.append({
                    "bioguide": bioguide, "platform": platform, "handle": str(handle),
                    "platform_id": str(social.get(f"{platform}_id") or "") or None,
                    "seen_first": today, "seen_last": today,
                })  # fmt: skip
    return out


def committee_rows(
    current: list[dict], historical: list[dict], congress: int
) -> dict[str, list[dict]]:
    """Committees and subcommittees, current and past, with their names by Congress. A
    subcommittee's id is its parent's thomas id plus its own ('SSAF' + '13')."""
    committees: dict[str, dict] = {}
    names: list[dict] = []

    def add(c: dict, parent: str | None, congresses: list[int], is_current: bool):
        cid = (parent or "") + str(c.get("thomas_id") or "")
        if not cid or cid == (parent or ""):
            return
        chamber = c.get("type") or (committees[parent]["chamber"] if parent else "")
        row = committees.setdefault(cid, {
            "committee_id": cid, "chamber": chamber if chamber in ("house", "senate", "joint") else "joint",
            "name": c.get("name") or cid, "parent_id": parent, "type": "subcommittee" if parent else "committee",
            "jurisdiction": c.get("jurisdiction") or "", "url": c.get("url"),
            "first_congress": min(congresses) if congresses else None,
            "last_congress": None if is_current else (max(congresses) if congresses else None),
        })  # fmt: skip
        if is_current:
            row["last_congress"] = None
            row["name"] = c.get("name") or row["name"]
            row["jurisdiction"] = c.get("jurisdiction") or row["jurisdiction"]
            row["url"] = c.get("url") or row["url"]
        elif congresses:
            row["first_congress"] = min([row["first_congress"] or 999, *congresses])
        for n, nm in (c.get("names") or {}).items():
            if _int(n):
                names.append({"committee_id": cid, "congress": int(n), "name": nm})
        for sub in c.get("subcommittees") or []:
            add(sub, cid, sub.get("congresses") or congresses, is_current)

    for c in historical:
        add(c, None, [int(x) for x in c.get("congresses") or []], False)
    for c in current:
        add(c, None, [congress], True)
    uniq = {(n["committee_id"], n["congress"]): n for n in names}
    return {"committee": list(committees.values()), "committee_name": list(uniq.values())}


def membership_rows(membership: dict[str, list[dict]], known_members: set[str],
                    known_committees: set[str], congress: int) -> tuple[list[dict], list[dict]]:  # fmt: skip
    """The current Congress's assignments; rows naming an unknown member or committee are
    returned separately, never dropped silently."""
    rows, unmatched = {}, []
    for cid, members in membership.items():
        for m in members:
            bioguide = m.get("bioguide")
            if bioguide not in known_members or cid not in known_committees:
                unmatched.append({"committee": cid, **m})
                continue
            rows[(bioguide, cid)] = {
                "bioguide": bioguide, "committee_id": cid, "congress": congress,
                "start_date": None, "end_date": None, "rank": _int(m.get("rank")),
                "title": m.get("title"), "party_side": m.get("party"), "confidence": "exact",
            }  # fmt: skip
    return list(rows.values()), unmatched


def build(files: dict[str, Any], today: dt.date) -> tuple[dict[str, list[dict]], list[dict]]:
    """Every table this source owns, plus the unmatched rows."""
    congress = sessions.current(today)
    tables = member_rows(files["legislators-current.json"], True)
    past = member_rows(files["legislators-historical.json"], False)
    have = {r["bioguide"] for r in tables["member"]}
    for name, rows in past.items():
        tables[name] += [r for r in rows if r["bioguide"] not in have]
    known = {r["bioguide"] for r in tables["member"]}
    tables["social_account"] = social_rows(files["legislators-social-media.json"], known, today)
    tables.update(
        committee_rows(
            files["committees-current.json"], files["committees-historical.json"], congress
        )
    )
    assignments, unmatched = membership_rows(
        files["committee-membership-current.json"], known,
        {c["committee_id"] for c in tables["committee"]}, congress,
    )  # fmt: skip
    tables["committee_assignment"] = assignments
    tables["congress_session"] = sessions.rows(congress)
    return tables, unmatched
