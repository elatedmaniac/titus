#!/usr/bin/env python3
"""Turn the ICIJ Offshore Leaks CSV release into neo4j-admin bulk-import files.

Input: the unzipped full-oldb release (nodes-*.csv, relationships.csv) from
https://offshoreleaks.icij.org/pages/database. Output: one CSV per node label
plus relationships.csv, each with a neo4j-admin header row, and manifest.json
with row counts.

Every node also gets the label Node, so one index on Node(node_id) serves
lookups by ICIJ id whatever the kind. Dates like 23-MAR-2006 become
2006-03-23; empty cells are left out so they never become properties.

usage: prepare.py <release dir> <output dir>
"""

from __future__ import annotations

import csv
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

csv.field_size_limit(16 * 1024 * 1024)

# label -> (input file, [(input column, output property)])
NODES = {
    "Entity": (
        "nodes-entities.csv",
        [
            ("name", "name"),
            ("original_name", "original_name"),
            ("former_name", "former_name"),
            ("jurisdiction", "jurisdiction"),
            ("jurisdiction_description", "jurisdiction_description"),
            ("company_type", "company_type"),
            ("address", "address"),
            ("incorporation_date", "incorporation_date"),
            ("inactivation_date", "inactivation_date"),
            ("struck_off_date", "struck_off_date"),
            ("dorm_date", "dorm_date"),
            ("status", "status"),
            ("service_provider", "service_provider"),
            ("country_codes", "country_codes"),
            ("countries", "countries"),
            ("sourceID", "source"),
            ("valid_until", "valid_until"),
            ("note", "note"),
        ],
    ),
    "Officer": (
        "nodes-officers.csv",
        [
            ("name", "name"),
            ("country_codes", "country_codes"),
            ("countries", "countries"),
            ("sourceID", "source"),
            ("valid_until", "valid_until"),
            ("note", "note"),
        ],
    ),
    "Intermediary": (
        "nodes-intermediaries.csv",
        [
            ("name", "name"),
            ("status", "status"),
            ("address", "address"),
            ("country_codes", "country_codes"),
            ("countries", "countries"),
            ("sourceID", "source"),
            ("valid_until", "valid_until"),
            ("note", "note"),
        ],
    ),
    "Address": (
        "nodes-addresses.csv",
        [
            ("address", "address"),
            ("name", "name"),
            ("country_codes", "country_codes"),
            ("countries", "countries"),
            ("sourceID", "source"),
            ("valid_until", "valid_until"),
            ("note", "note"),
        ],
    ),
    "Other": (
        "nodes-others.csv",
        [
            ("name", "name"),
            ("type", "company_type"),
            ("incorporation_date", "incorporation_date"),
            ("struck_off_date", "struck_off_date"),
            ("closed_date", "closed_date"),
            ("jurisdiction", "jurisdiction"),
            ("jurisdiction_description", "jurisdiction_description"),
            ("country_codes", "country_codes"),
            ("countries", "countries"),
            ("sourceID", "source"),
            ("valid_until", "valid_until"),
            ("note", "note"),
        ],
    ),
}
DATES = {"incorporation_date", "inactivation_date", "struck_off_date", "dorm_date", "closed_date"}
_REL_TYPE = re.compile(r"[^A-Z0-9_]")


def iso_date(value: str) -> str:
    """23-MAR-2006 -> 2006-03-23; anything else is kept as written."""
    for fmt in ("%d-%b-%Y", "%d/%m/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=UTC).date().isoformat()
        except ValueError:
            continue
    return value


def rel_type(value: str) -> str:
    """officer_of -> OFFICER_OF; never empty, never anything but [A-Z0-9_]."""
    out = _REL_TYPE.sub("_", value.strip().upper()) or "RELATED"
    return out if out[0].isalpha() else f"R_{out}"


def write_nodes(src: Path, out: Path, label: str, file: str, columns: list) -> int:
    rows = 0
    with (
        (src / file).open(newline="", encoding="utf-8") as f,
        (out / f"{label.lower()}.csv").open("w", newline="", encoding="utf-8") as g,
    ):
        w = csv.writer(g)
        w.writerow(["node_id:ID", *(prop for _, prop in columns), ":LABEL"])
        for row in csv.DictReader(f):
            node_id = (row.get("node_id") or "").strip()
            if not node_id.isdigit():
                continue
            values = []
            for col, prop in columns:
                v = (row.get(col) or "").strip()
                values.append(iso_date(v) if v and prop in DATES else v)
            w.writerow([node_id, *values, f"{label};Node"])
            rows += 1
    return rows


def write_relationships(src: Path, out: Path) -> tuple[int, dict[str, int]]:
    rows, types = 0, {}
    with (
        (src / "relationships.csv").open(newline="", encoding="utf-8") as f,
        (out / "relationships.csv").open("w", newline="", encoding="utf-8") as g,
    ):
        w = csv.writer(g)
        w.writerow(
            [":START_ID", ":END_ID", ":TYPE", "link", "status", "start_date", "end_date", "source"]
        )
        for row in csv.DictReader(f):
            a, b = (row.get("node_id_start") or "").strip(), (row.get("node_id_end") or "").strip()
            if not (a.isdigit() and b.isdigit()):
                continue
            t = rel_type(row.get("rel_type") or "")
            types[t] = types.get(t, 0) + 1
            w.writerow(
                [
                    a,
                    b,
                    t,
                    (row.get("link") or "").strip(),
                    (row.get("status") or "").strip(),
                    iso_date((row.get("start_date") or "").strip()),
                    iso_date((row.get("end_date") or "").strip()),
                    (row.get("sourceID") or "").strip(),
                ]
            )
            rows += 1
    return rows, types


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    src, out = Path(argv[1]), Path(argv[2])
    missing = [f for f, _ in NODES.values() if not (src / f).is_file()]
    if missing or not (src / "relationships.csv").is_file():
        print(
            f"{src} is not an unzipped Offshore Leaks release (missing {missing})", file=sys.stderr
        )
        return 1
    out.mkdir(parents=True, exist_ok=True)
    released = sorted(p.name for p in src.glob("GENERATED_ON_*"))
    manifest: dict = {"release": released[0][13:21] if released else None, "nodes": {}}
    for label, (file, columns) in NODES.items():
        manifest["nodes"][label] = write_nodes(src, out, label, file, columns)
        print(f"{label}: {manifest['nodes'][label]:,}")
    manifest["relationships"], manifest["types"] = write_relationships(src, out)
    print(f"relationships: {manifest['relationships']:,} across {len(manifest['types'])} types")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
