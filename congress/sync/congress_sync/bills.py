"""GovInfo BILLSTATUS bulk data into store rows: one zip per Congress and bill type
(BILLSTATUS-119-hr.zip), each holding one XML file per bill. Covers the 108th Congress on.

A bill's committees are the Library of Congress system codes ('hsag00' is House
Agriculture, 'hsag15' one of its subcommittees), which map onto the thomas ids the
committee table uses ('HSAG', 'HSAG15').
"""

from __future__ import annotations

import datetime as dt
import io
import zipfile

from defusedxml import DefusedXmlException, ElementTree

SOURCE = "govinfo-billstatus"
FIRST = 108
TYPES = ("hr", "s", "hjres", "sjres", "hconres", "sconres", "hres", "sres")


def url(congress: int, kind: str) -> str:
    return f"https://www.govinfo.gov/bulkdata/BILLSTATUS/{congress}/{kind}/BILLSTATUS-{congress}-{kind}.zip"


def _text(node, path: str) -> str | None:
    found = node.find(path) if node is not None else None
    value = (found.text or "").strip() if found is not None else ""
    return value or None


def _day(value: str | None) -> dt.date | None:
    try:
        return dt.date.fromisoformat(value[:10]) if value else None
    except ValueError:
        return None


def committee_id(system_code: str | None) -> str | None:
    """'hsag00' -> 'HSAG'; 'hsag15' -> 'HSAG15'."""
    code = (system_code or "").strip().upper()
    if len(code) != 6:
        return None
    return code[:4] if code[4:] == "00" else code


def parse(xml: bytes) -> dict | None:
    """One bill: its row and its subjects, cosponsors and committees."""
    root = ElementTree.fromstring(xml)
    bill = root.find("bill")
    if bill is None:
        return None
    kind = (_text(bill, "type") or _text(bill, "billType") or "").lower()
    number, congress = _text(bill, "number") or _text(bill, "billNumber"), _text(bill, "congress")
    if kind not in TYPES or not number or not congress:
        return None
    bill_id = f"{kind}{int(number)}-{int(congress)}"
    short = None
    for item in bill.findall("titles/item"):
        if (_text(item, "titleType") or "").startswith("Short Title"):
            short = _text(item, "title")
            break
    sponsor = bill.find("sponsors/item")
    row = {
        "bill_id": bill_id,
        "congress": int(congress),
        "type": kind,
        "number": int(number),
        "title": _text(bill, "title"),
        "short_title": short,
        "sponsor_bioguide": _text(sponsor, "bioguideId"),
        "introduced": _day(_text(bill, "introducedDate")),
        "latest_action": _text(bill, "latestAction/text"),
        "status": "law" if bill.find("laws/item") is not None else None,
        "policy_area": _text(bill, "policyArea/name"),
    }
    subjects = sorted(
        {
            s
            for s in (_text(i, "name") for i in bill.findall("subjects/legislativeSubjects/item"))
            if s
        }
    )
    cosponsors = {}
    for item in bill.findall("cosponsors/item"):
        b = _text(item, "bioguideId")
        if b:
            cosponsors[b] = {
                "bill_id": bill_id,
                "bioguide": b,
                "date": _day(_text(item, "sponsorshipDate")),
                "withdrawn": _day(_text(item, "sponsorshipWithdrawnDate")),
            }
    committees = set()
    for item in bill.findall("committees/item"):
        for code in [_text(item, "systemCode")] + [
            _text(s, "systemCode") for s in item.findall("subcommittees/item")
        ]:
            if cid := committee_id(code):
                committees.add(cid)
    return {
        "bill": row,
        "bill_subject": [{"bill_id": bill_id, "subject": s} for s in subjects],
        "bill_cosponsor": list(cosponsors.values()),
        "bill_committee": [{"bill_id": bill_id, "committee_id": c} for c in sorted(committees)],
    }


def build(archive: bytes) -> tuple[dict[str, list[dict]], list[dict]]:
    tables: dict[str, list[dict]] = {
        "bill": [],
        "bill_subject": [],
        "bill_cosponsor": [],
        "bill_committee": [],
    }
    unmatched = []
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        for name in z.namelist():
            if not name.endswith(".xml"):
                continue
            try:
                parsed = parse(z.read(name))
            except (ElementTree.ParseError, DefusedXmlException) as exc:
                unmatched.append({"file": name, "reason": f"unparseable: {exc}"})
                continue
            if parsed is None:
                unmatched.append({"file": name, "reason": "no bill element"})
                continue
            for table, rows in parsed.items():
                tables[table] += [rows] if isinstance(rows, dict) else rows
    return tables, unmatched
