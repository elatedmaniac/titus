#!/usr/bin/env python3
"""Refresh discord-bot/sources/quiverquant.endpoints.json from QuiverQuant's OpenAPI spec
and its rate-limit page.

The bot builds its quiver_data datasets from this file, not from a hand-kept table, and
learns at run time which tiers its key reaches. Each endpoint carries its plan tier and its
rate-limit group ("10/minute"): the bot waits out a 429 per group, since every endpoint in a
group draws on one allowance. The file is checked in, so a change upstream changes nothing
until this is re-run and the diff reviewed.

    python3 scripts/quiver-endpoints.py            # writes the file
    python3 scripts/quiver-endpoints.py --check    # exit 1 and say what drifted

The spec is YAML (served as openapi.json), so this needs PyYAML (the host python has it).
"""

import json
import re
import sys
import urllib.request
from pathlib import Path

SCHEMA = "https://api.quiverquant.com/docs/openapi.json"
LIMITS = "https://api.quiverquant.com/docs/rate-limits.md"
OUT = Path(__file__).resolve().parents[1] / "discord-bot/sources/quiverquant.endpoints.json"
# Paginated full-history sets: the generic row tool reads one page, so they wait for
# pagination support rather than answering from a partial page.
SKIP_PREFIXES = ("bulk/",)
# The plan an endpoint needs, from the spec's `x-mint` note, as the tier names the bot
# groups its probes by (the spec carried "Tier N" tags until 2026-11).
PLANS = (
    ("new constructs", "Tier New Constructs"),
    ("trader", "Tier 2"),
    ("hobbyist", "Tier 1"),
)
# Not in the spec (marked internal, or under bulk/) but served to API keys.
ALSO = [
    # Probed 2026-10-27, Tier 1 key.
    {"path": "live/flights", "tier": "Tier 1", "summary": "Corporate jet flights."},
    # Tagged Tier 1, served to a Tier 1 key (probed 2026-10-30).
    {
        "path": "live/legislation",
        "tier": "Tier 1",
        "summary": "Recent legislation: each bill's latest action, with the lobbyists and the "
        "trading members of Congress QuiverQuant links to it.",
    },
    {
        "path": "live/bill_summaries",
        "tier": "Tier 1",
        "summary": "Recent bill summaries (CRS text), newest first; filtered by a keyword "
        "query. The one keyword search over bills.",
    },
    # Under bulk/ (skipped above: paginated), but served as one page of up to 200 rows.
    {
        "path": "bulk/trumpstocktrades",
        "tier": "Tier 1",
        "summary": "Donald Trump's disclosed stock transactions, newest first (one page of 200).",
    },
]
_GROUP = re.compile(r"^#+\s*(\d+)\s+requests?\s+per\s+(minute|hour)", re.I)
_ROW_PATH = re.compile(r"`/beta/([^`]+)`")


def tier_of(op: dict) -> str | None:
    note = str((op.get("x-mint") or {}).get("content", "")).lower()
    for word, tier in PLANS:
        if word in note:
            return tier
    tags = [t for t in op.get("tags", []) if str(t).lower().startswith("tier")]
    return tags[0] if tags else None


def limits_of(markdown: str) -> dict[str, str]:
    """path -> "N/minute" from the rate-limit page: a heading per group, a table of paths."""
    out: dict[str, str] = {}
    group = None
    for line in markdown.splitlines():
        if m := _GROUP.match(line.strip()):
            group = f"{m[1]}/{m[2].lower()}"
        elif line.startswith("#"):
            group = None
        elif group and (m := _ROW_PATH.search(line)):
            out[m[1]] = group
    return out


def build(schema: dict, limits: dict[str, str]) -> dict:
    endpoints = []
    for path, ops in sorted(schema["paths"].items()):
        op = ops.get("get")
        if not op or op.get("x-internal"):
            continue
        rel = path.removeprefix("/beta/")
        tier = tier_of(op)
        if not tier or not rel.startswith(("live/", "historical/")):
            continue
        if rel.startswith(SKIP_PREFIXES):
            continue
        summary = " ".join((op.get("description") or op.get("summary") or "").split())
        endpoints.append({"path": rel, "tier": tier, "summary": summary[:200]})
    endpoints += [dict(e) for e in ALSO if e["path"] not in {x["path"] for x in endpoints}]
    for e in endpoints:
        if e["path"] in limits:
            e["limit"] = limits[e["path"]]
    return {
        "schema": SCHEMA,
        "limits": LIMITS,
        "skipped": list(SKIP_PREFIXES),
        "endpoints": endpoints,
    }


def drift(old: dict, new: dict) -> list[str]:
    """What changed, endpoint by endpoint, in words a reviewer reads."""
    before = {e["path"]: e for e in old.get("endpoints", [])}
    after = {e["path"]: e for e in new["endpoints"]}
    lines = [f"+ {p} ({after[p]['tier']})" for p in sorted(after.keys() - before.keys())]
    lines += [f"- {p}" for p in sorted(before.keys() - after.keys())]
    for p in sorted(after.keys() & before.keys()):
        for field in ("tier", "limit", "summary"):
            if before[p].get(field) != after[p].get(field):
                lines.append(f"~ {p} {field}: {before[p].get(field)!r} -> {after[p].get(field)!r}")
    for field in ("schema", "limits", "skipped"):
        if old.get(field) != new.get(field):
            lines.append(f"~ {field}: {old.get(field)!r} -> {new.get(field)!r}")
    return lines


def _get(url: str) -> str:
    # Cloudflare refuses urllib's default User-Agent.
    # Callers pass only the literal https SCHEMA and LIMITS URLs.
    req = urllib.request.Request(  # noqa: S310
        url, headers={"User-Agent": "titus-quiver-endpoints/1"}
    )
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 -- fixed https URLs
        return r.read().decode()


def main() -> int:
    import yaml  # the spec is YAML; JSON is a subset, so a JSON spec parses too

    spec = yaml.safe_load(_get(SCHEMA))
    built = build(spec, limits_of(_get(LIMITS)))
    fresh = json.dumps(built, indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        old = json.loads(OUT.read_text()) if OUT.exists() else {}
        changes = drift(old, built)
        print("\n".join(changes) if changes else "up to date")
        if changes:
            print(f"{OUT} is out of date; re-run without --check and review the diff")
        return 1 if changes else 0
    OUT.write_text(fresh)
    unlimited = [e["path"] for e in built["endpoints"] if "limit" not in e]
    print(f"wrote {OUT} ({len(built['endpoints'])} endpoints)")
    if unlimited:
        print(f"no rate-limit group on the limits page for: {', '.join(unlimited)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
