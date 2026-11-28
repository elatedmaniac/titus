"""Caucus membership from three sources, each with its own coverage:

- Congressional Data Task Force, "Member Data by Faction" (117th-119th, ten House caucuses,
  keyed by bioguide id; a snapshot per Congress).
- Jennifer Victor's caucus membership and leadership matrices (109th-111th, every
  Congressional Member Organization in the House, keyed by ICPSR id). Non-commercial
  research use only; answers must cite it.
- The caucuses' own websites, weekly, for the current Congress: a roster page links to each
  member's official site, which the term table records, so members are matched by site, not
  by name. Sites that refuse automated requests are skipped and the gap is recorded.

Caucus ids are short slugs; the well-known caucuses have fixed ids so the three sources
agree ('cbc', 'progressive', 'freedom', ...).
"""

from __future__ import annotations

import csv
import io
import re

SOURCES = {"cdtf": "cdtf-factions", "victor": "victor-caucus", "sites": "caucus-sites"}
CDTF_URL = "https://congressionaldata.org/wp-content/uploads/2025/12/Member-Data-by-Faction-117th-119th-Congress.xlsx"
# The host refuses automated downloads, so the workbook (a fixed snapshot) is fetched by hand
# into congress/data/, mounted read-only here (congress/README.md).
CDTF_FILE = "/data/Member-Data-by-Faction-117th-119th-Congress.xlsx"
VICTOR = "https://jvictor.schar.gmu.edu/wp-content/uploads/2017/04/{kind}_{congress}.csv"
VICTOR_CONGRESSES = (109, 110, 111)

# id: (name, chamber, alignment, roster page or None)
KNOWN = {
    "cbc": ("Congressional Black Caucus", "both", "democratic", "https://cbc.house.gov/membership/"),
    "chc": ("Congressional Hispanic Caucus", "both", "democratic", "https://chc.house.gov/members"),
    "capac": ("Congressional Asian Pacific American Caucus", "both", "democratic", None),
    "progressive": ("Congressional Progressive Caucus", "both", "democratic",
                    "https://progressives.house.gov/caucus-members"),
    "new-dem": ("New Democrat Coalition", "house", "democratic", "https://newdemocratcoalition.house.gov/members"),
    "blue-dog": ("Blue Dog Coalition", "house", "democratic", "https://bluedogcaucus-golden.house.gov/members"),
    "justice-dems": ("The Squad / Justice Democrats", "house", "democratic", None),
    "problem-solvers": ("Problem Solvers Caucus", "house", "bipartisan",
                        "https://problemsolverscaucus.house.gov/caucus-members"),
    "freedom": ("House Freedom Caucus", "house", "republican", None),
    "rsc": ("Republican Study Committee", "house", "republican", None),
    "main-street": ("Main Street Caucus", "house", "republican", "https://mainstreetcaucus.house.gov/membership"),
    "governance": ("Republican Governance Group / Tuesday Group", "house", "republican", None),
    "main-street-partnership": ("Republican Main Street Partnership", "house", "republican", None),
}  # fmt: skip
CDTF_COLUMNS = {
    "blue dogs": "blue-dog", "progressives": "progressive", "new dems": "new-dem",
    "problem solvers": "problem-solvers", "republican governance group / tuesday group": "governance",
    "freedom caucus": "freedom", "main street caucus": "main-street", "republican study committee": "rsc",
    "the squad / justice democrats": "justice-dems", "republican main street partnership": "main-street-partnership",
}  # fmt: skip
ALIASES = [
    (r"black caucus", "cbc"), (r"hispanic caucus", "chc"), (r"asian pacific american", "capac"),
    (r"progressive caucus", "progressive"), (r"new democrat", "new-dem"), (r"blue dog", "blue-dog"),
    (r"republican study committee", "rsc"), (r"tuesday group", "governance"), (r"freedom caucus", "freedom"),
    (r"problem solvers", "problem-solvers"), (r"main street partnership", "main-street-partnership"),
]  # fmt: skip


def slug(name: str) -> str:
    low = " ".join(name.lower().split())
    for pattern, cid in ALIASES:
        if re.search(pattern, low):
            return cid
    return re.sub(r"[^a-z0-9]+", "-", low).strip("-")[:80] or "unnamed"


def caucus_row(cid: str, name: str = "", chamber: str = "house", url: str | None = None) -> dict:
    known = KNOWN.get(cid)
    return {
        "caucus_id": cid,
        "name": known[0] if known else name.strip(),
        "chamber": known[1] if known else chamber,
        "alignment": known[2] if known else "",
        "url": (known[3] if known else None) or url,
    }


def membership(cid: str, bioguide: str, congress: int, confidence: str = "exact", role: str | None = None,
               as_of=None) -> dict:  # fmt: skip
    return {"bioguide": bioguide, "caucus_id": cid, "congress": congress, "as_of": as_of, "role": role,
            "confidence": confidence}  # fmt: skip


def cdtf(xlsx: bytes, known_members: set[str]) -> tuple[dict[str, list[dict]], list[dict]]:
    """One sheet per Congress ('Member Data 118'): bioguide id plus a 'yes' per caucus."""
    import openpyxl

    book = openpyxl.load_workbook(io.BytesIO(xlsx), read_only=True, data_only=True)
    rows, caucuses, unmatched = {}, {}, []
    for sheet in book.worksheets:
        m = re.search(r"(\d{3})", sheet.title)
        if not m or "member data" not in sheet.title.lower():
            continue
        congress = int(m.group(1))
        data = list(sheet.iter_rows(values_only=True))
        if len(data) < 3:
            continue
        head = [str(h or "").strip().lower() for h in data[0]]
        sources = data[1]
        b_col = head.index("bioguideid")
        cols = {i: CDTF_COLUMNS[h] for i, h in enumerate(head) if h in CDTF_COLUMNS}
        for i, cid in cols.items():
            url = (
                str(sources[i] or "") if i < len(sources) else ""
            )  # read-only rows drop trailing blanks
            caucuses.setdefault(cid, caucus_row(cid, url=url or None))
        for r in data[2:]:
            bioguide = str(r[b_col] or "").strip() if b_col < len(r) else ""
            if not bioguide:
                continue
            for i, cid in cols.items():
                if i < len(r) and str(r[i] or "").strip().lower() in ("yes", "y", "x", "1"):
                    if bioguide not in known_members:
                        unmatched.append({"caucus": cid, "congress": congress, "bioguide": bioguide,
                                          "reason": "unknown bioguide"})  # fmt: skip
                        continue
                    rows[(bioguide, cid, congress)] = membership(cid, bioguide, congress)
    return {"caucus": list(caucuses.values()), "caucus_membership": list(rows.values())}, unmatched


def victor(files: dict[int, dict[str, str]], to_bioguide: dict[tuple[int, str, int], str],
           known_members: set[str]) -> tuple[dict[str, list[dict]], list[dict]]:  # fmt: skip
    """files: {congress: {"membership": csv, "leadership": csv, "Caucuses": csv}}."""
    rows, caucuses, unmatched = {}, {}, []
    for congress, f in files.items():
        names = {
            r[0].strip(): r[1].strip()
            for r in csv.reader(io.StringIO(f["Caucuses"]))
            if len(r) > 1 and r[0].strip()
        }
        leaders = set()
        lead = list(csv.reader(io.StringIO(f.get("leadership", ""))))
        if lead:
            for r in lead[1:]:
                for col, v in zip(lead[0][1:], r[1:], strict=False):
                    if v.strip() == "1":
                        leaders.add((r[0].strip(), col.strip()))
        matrix = list(csv.reader(io.StringIO(f["membership"])))
        ids = [c.strip() for c in matrix[0][1:]]
        for r in matrix[1:]:
            if not r or not r[0].strip():
                continue
            icpsr = int(float(r[0]))
            bioguide = to_bioguide.get((congress, "house", icpsr))
            for col, v in zip(ids, r[1:], strict=False):
                if v.strip() != "1" or col not in names:
                    continue
                cid = slug(names[col])
                caucuses.setdefault(cid, caucus_row(cid, names[col]))
                if bioguide not in known_members:
                    unmatched.append(
                        {
                            "caucus": cid,
                            "congress": congress,
                            "icpsr": icpsr,
                            "reason": "no member for icpsr",
                        }
                    )
                    continue
                role = "leader" if (r[0].strip(), col) in leaders else None
                rows[(bioguide, cid, congress)] = membership(cid, bioguide, congress, role=role)
    return {"caucus": list(caucuses.values()), "caucus_membership": list(rows.values())}, unmatched


_HOST = re.compile(r"https?://([a-z0-9-]+\.(?:house|senate)\.gov)", re.I)


def host(url: str | None) -> str:
    m = _HOST.match(url or "")
    return m.group(1).lower() if m else ""


def site_members(html: str, by_host: dict[str, str], own: str) -> set[str]:
    """Sitting members a roster page links to, by their official site's host."""
    return {
        by_host[h] for h in (m.lower() for m in _HOST.findall(html)) if h in by_host and h != own
    }
