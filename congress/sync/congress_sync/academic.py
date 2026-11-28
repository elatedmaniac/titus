"""Committee assignments 1987-2021 from the academic datasets:

- Garrison Nelson, Committees in the U.S. Congress (MIT): fixed-width files, used for the
  100th-102nd Congresses (hrc98102.mit, snc80102.mit; layout in the cb9999 codebook).
- Charles Stewart III and Jonathan Woon (MIT, and the CC0 Harvard Dataverse release for the
  House): spreadsheets for the 103rd-117th (House) and 103rd-115th (Senate).

Both key members by ICPSR id and committees by the same numeric codes (House Agriculture is
102 in each). ICPSR ids map to bioguide ids through Voteview's members file, per Congress
and chamber, so no names are matched. Committee codes map to the store's thomas ids by
`crosswalk`: the overlap with congress-legislators' own assignments for the same Congresses
decides, then committee names; a code neither settles becomes its own committee row.
"""

from __future__ import annotations

import collections
import csv
import datetime as dt
import io
import re
from typing import Any
from collections.abc import Iterable

import xlrd

SOURCES = {"nelson": "nelson", "stewart": "stewart-woon"}
URLS = {
    "house_xls": "https://dataverse.harvard.edu/api/access/datafile/4640702",  # 103-117, CC0
    "senate_xls": "https://web.mit.edu/cstewart/www/data/senate_assignments_103-115-1.xls",
    "house_mit": "https://web.mit.edu/cstewart/www/data/hrc98102.mit",
    "senate_mit": "https://web.mit.edu/cstewart/www/data/snc80102.mit",
    "voteview_members": "https://voteview.com/static/data/out/members/HSall_members.csv",
}
NELSON_CONGRESSES = range(100, 103)
NOT_COMMITTEES = {661, 662}  # party leadership, coded as committees
MAJORITY, MINORITY = {1, 4, 6}, {2, 5, 7}


def _int(v: Any) -> int | None:
    try:
        return int(float(str(v).strip()))
    except (TypeError, ValueError):
        return None


def title(senior: int | None) -> str | None:
    if senior and 11 <= senior <= 16:
        return "Chairman" if senior != 16 else "Acting Chairman"
    if senior and 21 <= senior <= 24:
        return "Ranking Member"
    return None


def side(status: int | None) -> str | None:
    return "majority" if status in MAJORITY else "minority" if status in MINORITY else None


def icpsr_map(members_csv: str) -> dict[tuple[int, str, int], str]:
    """(congress, chamber, icpsr) -> bioguide, from Voteview's HSall_members.csv."""
    out = {}
    for m in csv.DictReader(io.StringIO(members_csv)):
        c, i, b = _int(m.get("congress")), _int(m.get("icpsr")), m.get("bioguide_id")
        if c and i and b and m.get("chamber") in ("House", "Senate"):
            out[(c, m["chamber"].lower(), i)] = b
    return out


def _date(book, value) -> dt.date | None:
    if isinstance(value, float) and value > 0:
        return xlrd.xldate_as_datetime(value, book.datemode).date()
    try:
        return dt.datetime.strptime(str(value).strip(), "%m/%d/%Y").replace(tzinfo=dt.UTC).date()
    except ValueError:
        return None


def stewart(xls: bytes, chamber: str) -> list[dict]:
    """Rows of a Stewart-Woon assignments workbook, found by header name."""
    book = xlrd.open_workbook(file_contents=xls)
    sheet = book.sheet_by_index(0)
    header_row = next(r for r in range(5) if str(sheet.cell_value(r, 0)).strip() == "Congress")
    head = [str(h).strip().lower() for h in sheet.row_values(header_row)]

    def col(*names: str) -> int:
        for i, h in enumerate(head):
            if any(h.startswith(n) for n in names):
                return i
        raise ValueError(f"no column {names} in {chamber} workbook")

    c = {k: col(*v) for k, v in {
        "congress": ("congress",), "code": ("committee code",), "icpsr": ("id #",), "name": ("name",),
        "status": ("maj/min",), "rank": ("rank within party",), "start": ("date of a",),
        "end": ("date of termination",), "senior": ("senior party member",), "committee": ("committee name",),
    }.items()}  # fmt: skip
    out = []
    for r in range(header_row + 1, sheet.nrows):
        v = sheet.row_values(r)
        congress, code = _int(v[c["congress"]]), _int(v[c["code"]])
        if not congress or not code or code in NOT_COMMITTEES:
            continue
        out.append({
            "congress": congress, "chamber": chamber, "code": code, "icpsr": _int(v[c["icpsr"]]),
            "name": str(v[c["name"]]).strip(), "committee": str(v[c["committee"]]).strip(),
            "start": _date(book, v[c["start"]]), "end": _date(book, v[c["end"]]),
            "rank": _int(v[c["rank"]]), "title": title(_int(v[c["senior"]])), "party_side": side(_int(v[c["status"]])),
        })  # fmt: skip
    return out


def _mdy(m: str, d: str, y: str) -> dt.date | None:
    try:
        return dt.date(int(y), int(m), int(d))
    except ValueError:
        return None


def nelson(text: str, congresses: Iterable[int] = NELSON_CONGRESSES) -> list[dict]:
    """Rows of a Nelson fixed-width file (cb9999 'Summary of Data Format', 1-based columns)."""
    keep, out = set(congresses), []
    for line in text.splitlines():
        if len(line) < 83 or not line.startswith(("CC", "MC")):
            continue
        f = lambda a, b, line=line: line[a - 1 : b].strip()  # noqa: E731
        congress, code = _int(f(48, 50)), _int(f(51, 53))
        if congress not in keep or not code or code in NOT_COMMITTEES:
            continue
        out.append({
            "congress": congress, "chamber": "house" if f(46, 46) == "1" else "senate", "code": code,
            "icpsr": _int(f(15, 19)), "name": f(21, 45), "committee": "",
            "start": _mdy(f(68, 69), f(70, 71), f(72, 75)), "end": _mdy(f(76, 77), f(78, 79), f(80, 83)),
            "rank": _int(f(55, 56)), "title": title(_int(f(57, 58))), "party_side": side(_int(f(54, 54))),
        })  # fmt: skip
    return out


def _words(s: str) -> set[str]:
    stop = {"committee", "on", "the", "and", "of", "house", "senate", "select", "permanent", "s"}
    return {w for w in re.findall(r"[a-z]+", s.lower()) if w not in stop}


def crosswalk(
    rows: list[dict],
    to_bioguide: dict[tuple[int, str, int], str],
    known: list[tuple[str, str, int]],
    committees: dict[str, tuple[str, str]],
) -> dict[tuple[str, int], str]:
    """(chamber, code) -> committee_id. `known`: (bioguide, committee_id, congress) from
    congress-legislators; `committees`: committee_id -> (chamber, every name it has had).

    A code maps to the committee most of its members also sat on in the same Congress (60% of
    the code's members seen in congress-legislators' Congresses, and at least three; near-ties
    go to the closer name). A code the source marks joint maps only to a joint committee, so
    Joint Taxation is never Ways and Means, whose members overlap it. Otherwise the names
    decide."""
    have = collections.defaultdict(set)
    for b, cid, congress in known:
        have[(b, congress)].add(cid)

    joint = {(r["chamber"], r["code"]) for r in rows if "joint" in r["committee"].lower()}

    def fits(cid: str, key: tuple[str, int]) -> bool:
        """The source says which codes are joint ('Taxation (Joint)'): those map only to a
        joint committee, every other code only to its own chamber's."""
        want = "joint" if key in joint else key[0]
        return len(cid) == 4 and committees.get(cid, ("",))[0] == want

    votes: dict[tuple[str, int], collections.Counter] = collections.defaultdict(collections.Counter)
    seen: dict[tuple[str, int], set] = collections.defaultdict(set)
    names: dict[tuple[str, int], str] = {}
    for r in rows:
        key = (r["chamber"], r["code"])
        names.setdefault(key, r["committee"])
        b = to_bioguide.get((r["congress"], r["chamber"], r["icpsr"] or 0))
        sat = have.get((b, r["congress"]))
        if not sat:
            continue
        seen[key].add((b, r["congress"]))
        for cid in sat:
            if fits(cid, key):
                votes[key][cid] += 1
    out = {}
    for key in {(r["chamber"], r["code"]) for r in rows}:
        want = _words(names.get(key, ""))
        if key in joint:
            # Joint committees share members with their parent standing committees; for them
            # the name is the evidence ('Taxation (Joint)' is the Joint Committee on Taxation).
            want -= {"joint"}
            votes[key].clear()
        if votes[key]:
            top = votes[key].most_common(1)[0][1]
            # Near-ties (members who sit on both) are settled by the names.
            close = [c for c, n in votes[key].items() if n >= 0.9 * top]
            cid = max(close, key=lambda c: (len(want & _words(committees[c][1])), votes[key][c]))
            if top >= 3 and top >= 0.6 * len(seen[key]):
                out[key] = cid
                continue
        best = max(
            ((len(want & (_words(nm) - {"joint"})) / max(len(want), 1), cid) for cid, (ch, nm) in committees.items()
             if fits(cid, key) and want),
            default=(0, None),
        )  # fmt: skip
        if best[0] >= 0.6:
            out[key] = best[1]
    return out


def _name_key(name: str) -> tuple[str, str]:
    """'Strickland, Ted' / 'de la Garza, E. (Kika)' -> ('strickland', 't'): surname words and
    the first initial."""
    last, _, rest = name.partition(",")
    rest = re.sub(r"\(.*?\)", " ", rest)
    words = [w for w in re.findall(r"[a-z]+", rest.lower()) if w not in ("jr", "sr", "ii", "iii")]
    return " ".join(re.findall(r"[a-z]+", last.lower())), (words[0][:1] if words else "")


def resolve(
    r: dict,
    to_bioguide: dict[tuple[int, str, int], str],
    by_icpsr: dict[int, str],
    serving: dict[tuple[int, str], list[tuple[str, str, str]]],
    known_members: set[str],
) -> tuple[str | None, str]:
    """A row's bioguide id and how it was found: Voteview's id for that Congress, then the
    member's own ICPSR id, then a unique surname-and-initial match among the members who sat
    in that chamber in that Congress."""
    b = to_bioguide.get((r["congress"], r["chamber"], r["icpsr"] or 0))
    if b in known_members:
        return b, "exact"
    b = by_icpsr.get(r["icpsr"] or 0)
    if b in known_members:
        return b, "exact"
    last, initial = _name_key(r["name"])
    hits = {
        bioguide
        for bioguide, sur, firsts in serving.get((r["congress"], r["chamber"]), ())
        if sur == last and (not initial or initial in firsts)
    }
    return (hits.pop(), "matched_by_name") if len(hits) == 1 else (None, "")


def build(
    rows: list[dict],
    source: str,
    to_bioguide: dict[tuple[int, str, int], str],
    mapping: dict[tuple[str, int], str],
    known_members: set[str],
    by_icpsr: dict[int, str] | None = None,
    serving: dict[tuple[int, str], list[tuple[str, str, str]]] | None = None,
) -> tuple[list[dict], list[dict], list[dict]]:
    """(assignments, committees of their own for unmapped codes, unmatched). `serving`:
    (congress, chamber) -> [(bioguide, surname, initials of first name and nickname)]."""
    assignments, extra, unmatched = {}, {}, []
    for r in rows:
        b, confidence = resolve(r, to_bioguide, by_icpsr or {}, serving or {}, known_members)
        if b is None:
            unmatched.append(
                {**{k: str(v) for k, v in r.items()}, "reason": "no member for icpsr or name"}
            )
            continue
        cid = mapping.get((r["chamber"], r["code"]))
        if cid is None:
            cid = f"{'H' if r['chamber'] == 'house' else 'S'}C{r['code']}"
            extra.setdefault(cid, {
                "committee_id": cid, "chamber": r["chamber"], "name": r["committee"].title() or f"Committee {r['code']}",
                "parent_id": None, "type": "committee", "jurisdiction": "", "url": None,
                "first_congress": r["congress"], "last_congress": r["congress"],
            })  # fmt: skip
            e = extra[cid]
            e["first_congress"] = min(e["first_congress"], r["congress"])
            e["last_congress"] = max(e["last_congress"], r["congress"])
        key = (b, cid, r["congress"])
        row = assignments.get(key)
        if row is None or (r["start"] and row["start_date"] and r["start"] < row["start_date"]):
            assignments[key] = {
                "bioguide": b, "committee_id": cid, "congress": r["congress"], "start_date": r["start"],
                "end_date": r["end"], "rank": r["rank"], "title": r["title"], "party_side": r["party_side"],
                "confidence": confidence,
            }  # fmt: skip
        elif r["end"] and (row["end_date"] is None or r["end"] > row["end_date"]):
            row["end_date"] = r["end"]
    return list(assignments.values()), list(extra.values()), unmatched
