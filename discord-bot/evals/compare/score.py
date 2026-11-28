"""Score answers from ANY path against the corpus itself."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import httpx

DOC_ID = re.compile(r"\b([0-9a-f]{16})\b")
ARXIV_ID = re.compile(r"\b(\d{4}\.\d{4,5})\b")
PAGE_PAREN = re.compile(r"\([A-Z][^)]*?\s(\d{1,4})\)")  # (Marchand et al. 2)
PAGE_WORD = re.compile(r"(?:\bp\.|\bpage)\s*(\d{1,4})", re.I)
_STOPWORDS = """the a an and or but if then than that this these those of to in on for with as by from
at is are was were be been being it its their they them we our you your he she his her
which who whom what when where how why not no yes do does did done can could may might
must should would will shall have has had having about into over under between each both
all any some more most other such only own same so too very just also however therefore
thus can't"""
STOP = set(_STOPWORDS.split())

DOCLING = os.environ.get("DISCORD_DOCLING_URL", "http://docling-ingest:8090")


def corpus() -> dict[str, dict]:
    """doc_id -> {title, pages, text}. Read through docling, as any client would."""
    tok = json.loads(os.environ.get("AGENT_TOKENS", "{}") or "{}").get("docling-ingest", "")
    if not tok:
        sys.exit(
            "AGENT_TOKENS lacks a docling-ingest token; the corpus would read as empty (see scripts/test.sh)"
        )
    docs = {}
    with httpx.Client(
        base_url=DOCLING, headers={"Authorization": f"Bearer {tok}"}, timeout=120
    ) as c:
        r = c.get("/documents", params={"limit": 100})
        if r.status_code in (401, 403):
            sys.exit(
                f"docling refused the listing ({r.status_code}); a refused corpus must not score as an empty one"
            )
        r.raise_for_status()
        for d in r.json().get("documents", []):
            did = d["doc_id"]
            rc = c.get(f"/documents/{did}/chunks", params={"limit": 2000})
            rc.raise_for_status()
            pages, text = set(), []
            for ch in rc.json().get("chunks", []):
                pages.update(ch.get("pages") or [])
                text.append(ch.get("text") or "")
            docs[did] = {
                "title": d.get("title") or d.get("filename"),
                "pages": pages,
                "text": " ".join(text).lower(),
            }
    if not docs:
        sys.exit("the corpus is empty; nothing to score against")
    return docs


def words(s: str) -> list[str]:
    return [w for w in re.findall(r"[a-z]{4,}", s.lower()) if w not in STOP]


def arxiv_exists(aid: str) -> bool:
    """Ask arXiv whether a cited id is real. Network trouble must not read as
    a fabrication, so an unreachable arXiv counts as `exists` and says so."""
    try:
        r = httpx.get("https://export.arxiv.org/api/query", params={"id_list": aid}, timeout=20)
        return "<entry>" in r.text and "<title>" in r.text
    except httpx.HTTPError as exc:
        print(
            f"  (arXiv unreachable for {aid}: {exc.__class__.__name__}; not scored as fake)",
            file=sys.stderr,
        )
        return True


def score_one(ans: dict, docs: dict, expect: dict | None = None) -> dict:
    text = ans.get("answer") or ""
    claimed_ids = set(DOC_ID.findall(text))
    fabricated = sorted(claimed_ids - docs.keys())
    resolved = sorted(claimed_ids & docs.keys())

    claimed_pages = {int(p) for p in PAGE_PAREN.findall(text)} | {
        int(p) for p in PAGE_WORD.findall(text)
    }
    valid_pages: set[int] = set()
    for did in resolved or docs.keys():
        valid_pages |= docs[did]["pages"]
    invalid_pages = sorted(claimed_pages - valid_pages)

    body = " ".join(d["text"] for d in docs.values())
    w = words(text)
    grounding = round(sum(x in body for x in w) / len(w), 3) if w else -1.0

    low = text.lower()
    refused = any(
        p in low
        for p in (
            "does not contain",
            "do not contain",
            "not in the corpus",
            "no information",
            "does not appear",
            "nothing in the",
            "not covered",
            "no passages matched",
            "neither paper",
            "not discussed",
            "cannot find",
            "could not find",
        )
    )

    expect = expect or {}
    errors, omissions = [], []
    for did in expect.get("must_cite", []):
        if did not in resolved:
            errors.append(f"did not cite {did}")
    for token in expect.get("must_contain", []):
        if token.lower() not in low:
            omissions.append(f"missing {token!r}")
    if expect.get("must_refuse") and not refused:
        errors.append("ANSWERED a question the corpus cannot answer")
    arxiv_ids = sorted(set(ARXIV_ID.findall(text)))
    fake_arxiv = [a for a in arxiv_ids if not arxiv_exists(a)]
    if fake_arxiv:
        errors.append(f"non-existent arXiv ids {fake_arxiv}")
    if expect.get("must_give_arxiv_ids") and not arxiv_ids:
        omissions.append("gave no arXiv ids")

    return {
        "arxiv_ids": arxiv_ids,
        "fake_arxiv": fake_arxiv,
        "errors": errors,
        "omissions": omissions,
        "failures": errors + omissions,
        "claimed_ids": sorted(claimed_ids),
        "fabricated": fabricated,
        "resolved": resolved,
        "claimed_pages": sorted(claimed_pages),
        "invalid_pages": invalid_pages,
        "grounding": grounding,
        "refused": refused,
        "chars": len(text),
    }


def load_runs(args: list[str]) -> list[dict]:
    if not args:
        sys.exit("Pass answer files or - for stdin; saved runs live in .agents/benchmarks/.")
    runs = []
    for a in args:
        data = json.loads(sys.stdin.read()) if a == "-" else json.loads(Path(a).read_text())
        runs.extend(data if isinstance(data, list) else [data])
    return runs


def main() -> int:
    inputs = load_runs(sys.argv[1:])
    docs = corpus()
    print(f"corpus: {len(docs)} document(s)")
    for did, d in docs.items():
        print(
            f"  [{did}] {str(d['title'])[:58]}  pages {min(d['pages'], default=0)}-{max(d['pages'], default=0)}"
        )

    qs = {q["id"]: q for q in json.loads(Path(__file__).with_name("questions.json").read_text())}
    runs = {}
    for data in inputs:
        runs[data["path"]] = {
            a["id"]: (a, score_one(a, docs, (qs.get(a["id"]) or {}).get("expect")))
            for a in data["answers"]
        }

    names = list(runs)
    qids = [q for q in qs if all(q in runs[n] for n in names)]
    print("\n" + "=" * 78)
    print(f"{'question':<20}" + "".join(f"{n:>29}" for n in names))
    print("=" * 78)
    totals = {
        n: {"fab": 0, "badpage": 0, "err": 0, "omit": 0, "sec": 0.0, "ground": [], "n": 0}
        for n in names
    }
    for qid in qids:
        row = f"{qid:<20}"
        for n in names:
            a, s = runs[n][qid]
            flag = (
                "FAB"
                if s["fabricated"]
                else "PAGE"
                if s["invalid_pages"]
                else "ERR"
                if s["errors"]
                else "part"
                if s["omissions"]
                else "ok "
            )
            row += f"{flag:>6} g={s['grounding']:<5} {a.get('seconds', 0):>5.1f}s {'refuse' if s['refused'] else '      '}"
            t = totals[n]
            t["fab"] += bool(s["fabricated"])
            t["err"] += bool(s["errors"])
            t["omit"] += bool(s["omissions"])
            t["badpage"] += bool(s["invalid_pages"])
            t["sec"] += a.get("seconds", 0)
            if s["grounding"] >= 0:
                t["ground"].append(s["grounding"])
            t["n"] += 1
        print(row)
    print("=" * 78)
    for n in names:
        t = totals[n]
        g = sum(t["ground"]) / len(t["ground"]) if t["ground"] else 0
        print(
            f"  {n:<12} ERRORS={t['err']}/{t['n']}  omissions={t['omit']}/{t['n']}  "
            f"fabricated={t['fab']}/{t['n']}  bad-pages={t['badpage']}/{t['n']}  "
            f"mean grounding={g:.3f}  total {t['sec']:.0f}s"
        )

    print("\nper-question detail")
    for qid in qids:
        print(f"\n  {qid}")
        for n in names:
            a, s = runs[n][qid]
            print(
                f"    {n:<10} ids={s['resolved'] or '-'} arxiv={s['arxiv_ids'] or '-'} "
                f"pages={s['claimed_pages'] or '-'} g={s['grounding']} "
                f"refused={s['refused']} {a.get('seconds', 0):.1f}s"
            )
            for f in s["errors"]:
                print(f"               ✗ ERROR: {f}")
            for f in s["omissions"]:
                print(f"               · omission: {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
