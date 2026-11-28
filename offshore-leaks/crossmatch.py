#!/usr/bin/env python3
"""Flag federal contractors that appear in the ICIJ Offshore Leaks, directly or
through their GLEIF corporate family. Writes extra neo4j-admin import files.

  crossmatch.py fetch <raw dir> [--refresh]   USAspending top contractors + GLEIF files
  crossmatch.py match <raw dir> <import dir>  needs prepare.py's output in <import dir>

Two kinds of link, each kept with the method that made it:

  direct   a contractor's name equals an offshore node's name. "exact-name" if
           identical after punctuation is dropped; "normalized-name" if equal
           only once legal suffixes (INC, LTD, S.A. ...) are dropped too.
  family   an offshore company equals a GLEIF entity by name AND jurisdiction
           ("name+jurisdiction"); that entity's GLEIF parent (direct or
           ultimate) equals a contractor by name ("contractor-parent-name").

Each link gets a tier, and weak links are counted but not loaded:

  strong   exact-name with a United States offshore record, or any family link
  medium   exact-name on a rare name (its rarest word is on <= RARE offshore
           names), or normalized-name on a very rare name with a US record
  weak     everything else: mostly generic names ("GLOBAL INDUSTRIES") shared by
           unrelated companies

Contractors are grouped by normalized name (USAspending lists each subsidiary
UEI separately), with their contract totals summed.

Names shared by many offshore nodes, very short names and placeholder officers
("THE BEARER") are never matched. A name match is a lead, not an identity.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

csv.field_size_limit(16 * 1024 * 1024)

UA = "TitusResearchAgent/1.0 (automated research bot)"
CONTRACT_PAGES = 500  # 100 per page: the top 50,000 contract recipients
CONTRACT_WINDOW = {"start_date": "2021-10-01", "end_date": "2026-09-30"}
GLEIF_LATEST = "https://goldencopy.gleif.org/api/v2/golden-copies/publishes/latest"
# The full LEI file is about 0.5 GB zipped; a body past this is not that file.
DOWNLOAD_LIMIT = 4 * 1024**3
# Above every ICIJ node id (max 240,558,070), so one id space serves both.
CONTRACTOR_BASE = 900_000_000
LEGAL_ENTITY_BASE = 950_000_000

SUFFIXES = {
    "INC",
    "INCORPORATED",
    "LLC",
    "LTD",
    "LIMITED",
    "CORP",
    "CORPORATION",
    "CO",
    "COMPANY",
    "SA",
    "SAS",
    "SARL",
    "SPA",
    "SRL",
    "BV",
    "NV",
    "GMBH",
    "AG",
    "PLC",
    "LP",
    "LLP",
    "LTDA",
    "PTE",
    "PTY",
    "AB",
    "AS",
    "OY",
    "KG",
    "SE",
    "LTDLIABILITYCO",
    "THE",
}
PLACEHOLDERS = {"BEARER", "THE BEARER", "NOMINEE", "UNKNOWN", "SHAREHOLDER", "DIRECTOR", "NONE"}
TOO_COMMON = 5  # a normalized name on more offshore nodes than this is not distinctive
RARE = 10  # a word on at most this many offshore names makes a name specific
VERY_RARE = 5
# ICIJ jurisdiction_description -> GLEIF LegalJurisdiction (ISO 3166 code or prefix).
JURISDICTIONS = {
    "Bahamas": "BS",
    "British Virgin Islands": "VG",
    "Malta": "MT",
    "Saint Kitts and Nevis": "KN",
    "Aruba": "AW",
    "Panama": "PA",
    "Barbados": "BB",
    "Seychelles": "SC",
    "Samoa": "WS",
    "Niue": "NU",
    "Bermuda": "BM",
    "Cayman Islands": "KY",
    "Cayman": "KY",
    "Cook Islands": "CK",
    "British Anguilla": "AI",
    "Anguilla": "AI",
    "Hong Kong": "HK",
    "Isle of Man": "IM",
    "Nevada": "US-NV",
    "Jersey": "JE",
    "Singapore": "SG",
    "Belize": "BZ",
    "Mauritius": "MU",
    "Labuan": "MY",
    "United States": "US",
    "State of Delaware": "US-DE",
    "South Dakota": "US-SD",
    "Wyoming": "US-WY",
    "Guernsey": "GG",
    "United Arab Emirates": "AE",
    "Cyprus": "CY",
    "Costa Rica": "CR",
    "Malaysia": "MY",
    "United Kingdom": "GB",
    "Gibraltar": "GI",
    "Luxembourg": "LU",
    "Netherlands": "NL",
    "Ireland": "IE",
    "Switzerland": "CH",
    "Liechtenstein": "LI",
    "Uruguay": "UY",
    "Marshall Islands": "MH",
    "Vanuatu": "VU",
    "Curacao": "CW",
    "Curaçao": "CW",
    "Netherlands Antilles": "CW",
    "Turks and Caicos Islands": "TC",
}
_NON_ALNUM = re.compile(r"[^A-Z0-9]+")


def plain(name: str) -> str:
    """Upper case, '&' as AND, punctuation dropped."""
    return " ".join(_NON_ALNUM.sub(" ", name.upper().replace("&", " AND ")).split())


def norm(name: str) -> str:
    """plain() without trailing legal suffixes (also when split: S A, B V, L L C)."""
    tokens = plain(name).split()
    if tokens[:1] == ["THE"]:
        tokens = tokens[1:]
    changed = True
    while changed and len(tokens) > 1:
        changed = False
        for width in (3, 2, 1):
            if len(tokens) > width and "".join(tokens[-width:]) in SUFFIXES:
                tokens, changed = tokens[:-width], True
                break
    return " ".join(tokens)


def distinctive(n: str) -> bool:
    if not n or n in PLACEHOLDERS:
        return False
    tokens = n.split()
    return len(tokens) >= 2 and len(n) >= 6 or len(tokens) == 1 and len(n) >= 8


def same_jurisdiction(icij_description: str, gleif: str) -> bool:
    want = JURISDICTIONS.get(icij_description or "")
    if not want or not gleif:
        return False
    return gleif == want or (len(want) == 2 and gleif.startswith(want + "-"))


# ── fetch ────────────────────────────────────────────────────────────────────


def _post(url: str, body: dict) -> dict:
    data = json.dumps(body).encode()
    # The only caller passes the literal https://api.usaspending.gov URL.
    for attempt in range(5):
        req = urllib.request.Request(  # noqa: S310
            url, data=data, headers={"Content-Type": "application/json", "User-Agent": UA}
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310  -- as above
                return json.load(r)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            time.sleep(2 + attempt * 5)
    raise RuntimeError(f"USAspending kept failing for {body.get('page')}")


def fetch_contractors(raw: Path) -> None:
    url = "https://api.usaspending.gov/api/v2/search/spending_by_category/recipient/"
    filters = {"award_type_codes": ["A", "B", "C", "D"], "time_period": [CONTRACT_WINDOW]}

    def page(n: int) -> list[dict]:
        return _post(url, {"filters": filters, "limit": 100, "page": n}).get("results") or []

    with ThreadPoolExecutor(max_workers=4) as pool:
        pages = list(pool.map(page, range(1, CONTRACT_PAGES + 1)))
    rows = [r for p in pages for r in p]
    out = {"window": CONTRACT_WINDOW, "fetched": time.strftime("%Y-%m-%d"), "results": rows}
    (raw / "contractors.json").write_text(json.dumps(out))
    print(f"contractors: {len(rows):,} (smallest ${rows[-1]['amount']:,.0f})")


def _gleif_url(url: str) -> str:
    """The URL if it is https on GLEIF's own domain, else ValueError. The download URL is
    read out of GLEIF's API response, so it is checked rather than trusted."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not (host == "gleif.org" or host.endswith(".gleif.org")):
        raise ValueError(f"refusing download URL outside https://*.gleif.org: {url!r}")
    return url


def _download(url: str, dest: Path, limit: int = DOWNLOAD_LIMIT) -> None:
    req = urllib.request.Request(_gleif_url(url), headers={"User-Agent": UA})  # noqa: S310
    part = dest.with_suffix(".part")
    with (
        urllib.request.urlopen(req, timeout=600) as r,  # noqa: S310  -- checked by _gleif_url
        part.open("wb") as f,
    ):
        _gleif_url(r.url)  # where a redirect ended up, before any of the body is kept
        size = 0
        while chunk := r.read(1 << 20):
            size += len(chunk)
            if size > limit:
                f.close()
                part.unlink()
                raise ValueError(f"download from {url!r} is over {limit} bytes")
            f.write(chunk)
    part.rename(dest)


def fetch(raw: Path, refresh: bool) -> None:
    raw.mkdir(parents=True, exist_ok=True)
    if refresh or not (raw / "contractors.json").exists():
        fetch_contractors(raw)
    if refresh or not (raw / "gleif-lei2.zip").exists() or not (raw / "gleif-rr.zip").exists():
        # GLEIF_LATEST is a literal https URL.
        with urllib.request.urlopen(  # noqa: S310
            urllib.request.Request(GLEIF_LATEST, headers={"User-Agent": UA}),  # noqa: S310
            timeout=60,
        ) as r:
            latest = json.load(r)["data"]
        for kind in ("lei2", "rr"):
            print(f"downloading GLEIF {kind}")
            _download(latest[kind]["full_file"]["csv"]["url"], raw / f"gleif-{kind}.zip")


# ── match ────────────────────────────────────────────────────────────────────


def _zipped_csv(path: Path):
    with zipfile.ZipFile(path) as z:
        name = next(n for n in z.namelist() if n.endswith(".csv"))
        with z.open(name) as f:
            yield from csv.DictReader(io.TextIOWrapper(f, encoding="utf-8", newline=""))


def offshore_names(imports: Path) -> tuple[dict[str, list], dict[str, int]]:
    """norm name -> [(node_id, label, plain name, jurisdiction description, countries)],
    and how many distinct offshore names each word appears in."""
    out: dict[str, list] = {}
    seen_names: set[str] = set()
    for label in ("entity", "officer", "intermediary", "other"):
        with (imports / f"{label}.csv").open(newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                for col in ("name", "original_name", "former_name"):
                    name = row.get(col) or ""
                    n = norm(name) if name else ""
                    if n:
                        seen_names.add(n)
                    if distinctive(n):
                        out.setdefault(n, []).append(
                            (
                                int(row["node_id:ID"]),
                                label.title(),
                                plain(name),
                                row.get("jurisdiction_description") or "",
                                row.get("countries") or "",
                            )
                        )
    # One node can carry the same name in several columns; count nodes, not columns.
    words: dict[str, int] = {}
    for n in seen_names:
        for t in set(n.split()):
            words[t] = words.get(t, 0) + 1
    names = {
        n: list({h[0]: h for h in hits}.values())
        for n, hits in out.items()
        if len({h[0] for h in hits}) <= TOO_COMMON
    }
    return names, words


def rarity(n: str, words: dict[str, int]) -> int:
    """Offshore names sharing this name's rarest word: low means specific."""
    return min((words.get(t, 0) for t in n.split()), default=0)


def tier(method: str, n: str, countries: str, words: dict[str, int]) -> str:
    us = "United States" in countries
    rare = rarity(n, words)
    if method == "exact-name" and us:
        return "strong"
    if method == "exact-name" and rare <= RARE or us and rare <= VERY_RARE:
        return "medium"
    return "weak"


def match(raw: Path, imports: Path) -> None:
    offshore, words = offshore_names(imports)
    print(f"distinctive offshore names: {len(offshore):,}")
    raw_contractors = json.loads((raw / "contractors.json").read_text())["results"]

    # One contractor per normalized name: USAspending lists each subsidiary UEI apart.
    contractors: dict[str, dict] = {}
    for c in raw_contractors:
        n = norm(c.get("name") or "")
        if not distinctive(n):
            continue
        g = contractors.setdefault(
            n,
            {
                "name": c["name"],
                "uei": c.get("uei") or "",
                "recipient_id": c.get("recipient_id") or "",
                "amount": 0.0,
                "ueis": 0,
            },
        )
        g["amount"] += c.get("amount") or 0.0
        g["ueis"] += 1
    ids: dict[str, int] = {}

    def contractor_id(n: str) -> int:
        return ids.setdefault(n, CONTRACTOR_BASE + len(ids))

    # (start, end, type, method, tier, detail)
    rels: list[tuple[int, int, str, str, str, str]] = []
    weak = 0
    for n, c in contractors.items():
        for node_id, _label, offshore_plain, _j, countries in offshore.get(n, []):
            method = "exact-name" if plain(c["name"]) == offshore_plain else "normalized-name"
            t = tier(method, n, countries, words)
            if t == "weak":
                weak += 1
                continue
            rels.append((contractor_id(n), node_id, "NAME_MATCH", method, t, c["name"]))
    direct = len(rels)
    print(f"direct contractor links: {direct:,} kept, {weak:,} weak dropped")

    # GLEIF entities whose name AND jurisdiction equal an offshore company's.
    entity_hits = {
        n: [h for h in hits if h[1] in ("Entity", "Other")] for n, hits in offshore.items()
    }
    legal: dict[str, dict] = {}
    gleif_to_offshore: list[tuple[str, int, str]] = []
    for row in _zipped_csv(raw / "gleif-lei2.zip"):
        lei, name = row["LEI"], row.get("Entity.LegalName") or ""
        n = norm(name) if name else ""
        if not distinctive(n):
            continue
        jurisdiction = row.get("Entity.LegalJurisdiction") or ""
        hits = [h for h in entity_hits.get(n, []) if same_jurisdiction(h[3], jurisdiction)]
        if hits or n in contractors:
            legal[lei] = {
                "name": name,
                "jurisdiction": jurisdiction,
                "status": row.get("Entity.EntityStatus") or "",
                "norm": n,
            }
        for h in hits:
            gleif_to_offshore.append((lei, h[0], h[3]))
    matched = {g[0] for g in gleif_to_offshore}
    print(f"GLEIF entities matching an offshore company by name+jurisdiction: {len(matched):,}")

    # Their parents, from the relationship file.
    parents: list[tuple[str, str, str]] = []
    for row in _zipped_csv(raw / "gleif-rr.zip"):
        child = row.get("Relationship.StartNode.NodeID")
        kind = row.get("Relationship.RelationshipType") or ""
        active = (row.get("Relationship.RelationshipStatus") or "ACTIVE") == "ACTIVE"
        if (
            active
            and child in matched
            and kind
            in (
                "IS_DIRECTLY_CONSOLIDATED_BY",
                "IS_ULTIMATELY_CONSOLIDATED_BY",
            )
        ):
            parents.append(
                (
                    child,
                    row["Relationship.EndNode.NodeID"],
                    "direct" if "DIRECTLY" in kind else "ultimate",
                )
            )
    missing = {p[1] for p in parents} - legal.keys()
    if missing:  # parents not already kept: one more pass for their names
        for row in _zipped_csv(raw / "gleif-lei2.zip"):
            if row["LEI"] in missing:
                name = row.get("Entity.LegalName") or ""
                legal[row["LEI"]] = {
                    "name": name,
                    "jurisdiction": row.get("Entity.LegalJurisdiction") or "",
                    "status": row.get("Entity.EntityStatus") or "",
                    "norm": norm(name),
                }

    # Keep only GLEIF entities on a chain that ends at a contractor.
    family_parents = {p for _, p, _ in parents if legal.get(p, {}).get("norm") in contractors}
    keep = {c for c, p, _ in parents if p in family_parents} | family_parents
    lei_id = {lei: LEGAL_ENTITY_BASE + i for i, lei in enumerate(sorted(keep))}
    for lei, node_id, jdesc in gleif_to_offshore:
        if lei in keep:
            rels.append((lei_id[lei], node_id, "NAME_MATCH", "name+jurisdiction", "strong", jdesc))
    for child, parent, kind in parents:
        if child in keep and parent in keep:
            rels.append((lei_id[child], lei_id[parent], "CONSOLIDATED_BY", kind, "strong", ""))
    family = 0
    for lei in family_parents:
        n = legal[lei]["norm"]
        rels.append(
            (
                contractor_id(n),
                lei_id[lei],
                "NAME_MATCH",
                "contractor-parent-name",
                "strong",
                contractors[n]["name"],
            )
        )
        family += 1
    print(f"contractors linked through a GLEIF family: {family:,}")

    with (imports / "contractor.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "node_id:ID",
                "name",
                "uei",
                "recipient_id",
                "ueis:int",
                "contract_amount:double",
                "window",
                ":LABEL",
            ]
        )
        for n, node_id in ids.items():
            c = contractors[n]
            w.writerow(
                [
                    node_id,
                    c["name"],
                    c["uei"],
                    c["recipient_id"],
                    c["ueis"],
                    c["amount"],
                    f"{CONTRACT_WINDOW['start_date']}..{CONTRACT_WINDOW['end_date']}",
                    "Contractor;Node",
                ]
            )
    with (imports / "legalentity.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["node_id:ID", "lei", "name", "gleif_jurisdiction", "gleif_status", ":LABEL"])
        for lei, node_id in lei_id.items():
            e = legal[lei]
            w.writerow(
                [node_id, lei, e["name"], e["jurisdiction"], e["status"], "LegalEntity;Node"]
            )
    with (imports / "crossmatch.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([":START_ID", ":END_ID", ":TYPE", "method", "tier", "detail"])
        w.writerows(rels)
    tiers: dict[str, int] = {}
    for r in rels:
        if r[2] == "NAME_MATCH" and r[0] < LEGAL_ENTITY_BASE:
            tiers[r[4]] = tiers.get(r[4], 0) + 1
    stats = {
        "contractor_records": len(raw_contractors),
        "contractor_names": len(contractors),
        "contractors_flagged": len(ids),
        "contractor_links_by_tier": tiers,
        "weak_links_dropped": weak,
        "family_links": family,
        "legal_entities": len(lei_id),
    }
    (imports / "crossmatch.json").write_text(json.dumps(stats, indent=2) + "\n")
    print(json.dumps(stats))


def main(argv: list[str]) -> int:
    if len(argv) >= 3 and argv[1] == "fetch":
        fetch(Path(argv[2]), "--refresh" in argv)
        return 0
    if len(argv) == 4 and argv[1] == "match":
        match(Path(argv[2]), Path(argv[3]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
