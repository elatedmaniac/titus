#!/usr/bin/env python3
"""Build the GitHub wiki from the tracked docs: the repository is the source, the wiki a copy.

usage:
  scripts/wiki.py OUT [--repo owner/name]

Writes one page per tracked doc into OUT, with `_Sidebar.md` (every page, grouped by kind) and
`_Footer.md`, and removes any other `*.md` already there, so a deleted doc loses its page.
OUT may be a clone of the wiki's git repository: nothing but its Markdown files is touched.
.github/workflows/wiki.yml runs this on every push to main and pushes the result.

The set of docs, their titles and kinds come from scripts/docs-index.py. README.md becomes the
wiki's Home. A wiki has one flat namespace, so a page is named after its path: `docs/` and a
trailing `README` are dropped and the rest joined with `-`.

Links are rewritten because a wiki page has no repository beside it: a link to another doc
goes to that doc's page, and a link to any other file or directory goes to it on the main
branch. Anchors are kept. Fenced blocks (commands, Mermaid diagrams) are copied untouched.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BRANCH = "main"
FENCE = re.compile(r"^```.*?^```[^\n]*$", re.S | re.M)
# A link or image: its text may hold one level of brackets (a badge is an image in a link).
LINK = re.compile(r"(!?)(\[(?:[^\[\]]|\[[^\]]*\])*\])\(([^)\s]+)\)")
COLLAPSED = {"plan", "history", "superseded"}

_spec = importlib.util.spec_from_file_location("docs_index", ROOT / "scripts/docs-index.py")
docs_index = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(docs_index)


def page_name(rel: str) -> str:
    parts = [p for p in Path(rel).with_suffix("").parts if p != "docs"]
    if parts and parts[-1] == "README":
        parts.pop()
    return "-".join(parts) or "Home"


def names(rels: list[str]) -> dict[str, str]:
    """Each doc's page name; two docs that would share a page are an error, not a silent loss."""
    pages: dict[str, str] = {}
    taken: dict[str, str] = {}
    for rel in rels:
        name = page_name(rel)
        if other := taken.get(name.lower()):
            sys.exit(f"wiki: {rel} and {other} would both be the page {name}")
        taken[name.lower()] = rel
        pages[rel] = name
    return pages


def page_url(repo: str, name: str) -> str:
    wiki = f"https://github.com/{repo}/wiki"
    return wiki if name == "Home" else f"{wiki}/{name}"


def _target(ref: str, image: bool, rel: str, pages: dict[str, str], repo: str) -> str:
    if re.match(r"[a-z]+:|#", ref):
        return ref
    path, _, anchor = ref.partition("#")
    anchor = f"#{anchor}" if anchor else ""
    # The doc's directory first, then the repository root: the order docs-index.py resolves in.
    for base in ((ROOT / rel).parent, ROOT):
        found = Path(os.path.normpath(base / path))
        if found.exists() and found.is_relative_to(ROOT):
            break
    else:
        return ref
    to = found.relative_to(ROOT).as_posix()
    if to in pages:
        return page_url(repo, pages[to]) + anchor
    how = "raw" if image else "tree" if found.is_dir() else "blob"
    return f"https://github.com/{repo}/{how}/{BRANCH}/{to}{anchor}"


def rewrite(text: str, rel: str, pages: dict[str, str], repo: str) -> str:
    def link(m: re.Match[str]) -> str:
        bang, label, ref = m.groups()
        return f"{bang}{label}({_target(ref, bool(bang), rel, pages, repo)})"

    out, at = [], 0
    for fence in FENCE.finditer(text):
        out += [LINK.sub(link, text[at : fence.start()]), fence.group()]
        at = fence.end()
    return "".join(out) + LINK.sub(link, text[at:])


def _sidebar(rows: list[tuple[str, str, str]], repo: str) -> str:
    """rows: (kind, title, page name), already in the index's order."""
    L = [f"**[Home]({page_url(repo, 'Home')})**", ""]
    current = None
    for kind, title, name in rows:
        if name == "Home":
            continue
        if kind != current:
            if current in COLLAPSED:
                L += ["", "</details>"]
            heading = kind.capitalize()
            L += [
                "",
                f"<details><summary><b>{heading}</b></summary>"
                if kind in COLLAPSED
                else f"**{heading}**",
                "",
            ]
            current = kind
        L.append(f"- [{title}]({page_url(repo, name)})")
    if current in COLLAPSED:
        L += ["", "</details>"]
    return "\n".join(L) + "\n"


def build(out: Path, repo: str) -> dict[str, str]:
    docs = [*docs_index.tracked_docs(), docs_index.OUT]
    rels = [p.relative_to(ROOT).as_posix() for p in docs]
    pages = names(rels)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.md"):
        old.unlink()
    rows = []
    for path, rel in zip(docs, rels, strict=True):
        text = path.read_text(errors="replace")
        source = f"https://github.com/{repo}/blob/{BRANCH}/{rel}"
        body = rewrite(text, rel, pages, repo).rstrip("\n")
        (out / f"{pages[rel]}.md").write_text(f"{body}\n\n---\n\nSource: [`{rel}`]({source})\n")
        rows.append((docs_index.kind_of(text, path), docs_index.title_of(text, path), pages[rel]))
    order = docs_index.KIND_ORDER
    rows.sort(key=lambda r: (order.index(r[0]) if r[0] in order else len(order), r[1].lower()))
    (out / "_Sidebar.md").write_text(_sidebar(rows, repo))
    (out / "_Footer.md").write_text(
        f"Generated from the [repository](https://github.com/{repo}) by `scripts/wiki.py`. "
        "Edit the source file named at the foot of a page: a change made here is overwritten.\n"
    )
    return pages


def _repo() -> str:
    if named := os.environ.get("GITHUB_REPOSITORY"):
        return named
    url = subprocess.run(
        ["git", "remote", "get-url", "origin"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.strip()
    if m := re.search(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?$", url):
        return m.group(1)
    sys.exit("wiki: pass --repo owner/name (origin is not a GitHub remote)")


def main(argv: list[str]) -> int:
    repo = argv.pop(argv.index("--repo") + 1) if "--repo" in argv else None
    args = [a for a in argv if a != "--repo"]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    pages = build(Path(args[0]), repo or _repo())
    print(f"wrote {len(pages)} pages to {args[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
