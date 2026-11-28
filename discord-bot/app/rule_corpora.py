"""Fact corpora for the rules workbench (app/rules_api.py, `/api/rules/facts?corpus=`).

Each corpus reads records the project already has into fact triples `(pred, args, src)`:

- `claims`: the claims eval's subject snapshots (evals/claims/subjects-*.json), as recorded.
- `research-graph`: research-graph/out/*.jsonl (mentions, cites, about, related).
- `joern`: security/joern/results/graph/*.jsonl (flows, calls, methods).
- `congress`: the congress graph through app.congress_graph's read templates.

The graph corpora are bind-mounted read-only under settings.rule_corpora_root
(docker-compose.yml); unmounted is CorpusUnavailable (503), never a crash. Their predicates
travel as request-level declarations only (`Loaded.decls`): nothing here registers an
extension, so production's extension_decls() never sees them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CORPORA = ("claims", "research-graph", "joern", "congress")
LIMIT_MAX = 400
CLAIMS_DIR = Path(__file__).resolve().parent.parent / "evals" / "claims"


class CorpusUnavailable(RuntimeError):
    """The corpus is not mounted here (or the congress graph is off)."""


class CorpusError(ValueError):
    """A request the corpus cannot answer (unknown corpus, no subject, ...)."""


@dataclass
class Loaded:
    facts: list[list[Any]] = field(default_factory=list)  # [pred, [args], src]
    decls: dict[str, int] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)  # truncated, subjects, ...


def _root() -> Path:
    try:
        from .config import settings

        return Path(settings.rule_corpora_root)
    except Exception:  # noqa: BLE001 -- no bot settings in this process
        return Path("/corpora")


def split_of(key: str) -> str:
    """The claims eval's dev/test split of a subject key (evals/eval_claims.split_of)."""
    from evals.eval_claims import split_of as _split

    return _split(key)


# corpus -> file -> (predicate, [columns in argument order], subject column)
GRAPH: dict[str, dict[str, tuple[str, tuple[str, ...], str]]] = {
    "research-graph": {
        "mentions.jsonl": ("mentions", ("doc_id", "entity_id", "kind", "count"), "doc_id"),
        "cites.jsonl": ("cites", ("doc_id", "entity_id"), "doc_id"),
        "about.jsonl": ("about", ("doc_id", "topic_id", "weight"), "doc_id"),
        "related.jsonl": ("related", ("from", "to", "score"), "from"),
    },
    "joern": {
        "flows.jsonl": ("flow", ("from", "to", "origin", "sink_class", "sanitized"), "from"),
        "calls.jsonl": ("calls", ("from", "to"), "from"),
        "methods.jsonl": ("method", ("id", "file", "name"), "id"),
    },
}
SUBJECT_FILE = {"research-graph": "mentions.jsonl", "joern": "methods.jsonl"}


def _graph_dir(name: str) -> Path:
    if name not in GRAPH:
        raise CorpusUnavailable("corpus not mounted")
    d = _root() / name
    if not d.is_dir():
        raise CorpusUnavailable("corpus not mounted")
    return d


def _rows(path: Path):
    if not path.is_file():
        return
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except ValueError:
                    continue


def _arg(v: Any) -> Any:
    if isinstance(v, bool) or v is None:
        return str(v).lower() if isinstance(v, bool) else ""
    return v if isinstance(v, int | float | str) else str(v)


def _claims_subjects() -> list[dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for path in sorted(CLAIMS_DIR.glob("subjects-*.json")):
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        for s in data.get("subjects", ()):
            out.setdefault(s["key"], s)
    return [out[k] for k in sorted(out)]


def subjects(name: str) -> list[str]:
    """Every subject id of a file corpus, sorted (the order `sample` draws from)."""
    if name == "claims":
        return [s["key"] for s in _claims_subjects()]
    if name in GRAPH:
        d = _graph_dir(name)
        col = GRAPH[name][SUBJECT_FILE[name]][2]
        # A file name from the SUBJECT_FILE table; `name` is one of GRAPH's keys here.
        # nosemgrep: project.python.path-segment-unchecked
        return sorted({str(r.get(col)) for r in _rows(d / SUBJECT_FILE[name]) if r.get(col)})
    if name == "congress":
        raise CorpusError("congress takes a subject (a member id, bioguide:X)")
    raise CorpusError(f"unknown corpus {name!r}")


def load(name: str, *, subject: str | None = None, sample: int = 0, limit: int = 200) -> Loaded:
    """Facts of a file corpus about one subject, or about the first `sample` subjects in
    sorted order (deterministic), at most `limit` (≤ 400)."""
    if name not in CORPORA:
        raise CorpusError(f"unknown corpus {name!r}")
    if name == "congress":
        raise CorpusError("congress is read through load_congress")
    if bool(subject) == bool(sample):
        raise CorpusError("give one of subject or sample")
    limit = max(1, min(int(limit), LIMIT_MAX))
    wanted = {subject} if subject else set(subjects(name)[: max(1, int(sample))])
    out = Loaded(meta={"subjects": sorted(wanted)})
    truncated = False
    if name == "claims":
        for s in _claims_subjects():
            if s["key"] not in wanted:
                continue
            for p, a, src in s.get("facts", ()):
                if len(out.facts) >= limit:
                    truncated = True
                    break
                out.facts.append([p, list(a), src])
        out.meta["truncated"] = truncated
        return out
    d = _graph_dir(name)
    for fname, (pred, cols, subj) in GRAPH[name].items():
        for r in _rows(d / fname):
            if str(r.get(subj)) not in wanted:
                continue
            if len(out.facts) >= limit:
                truncated = True
                break
            out.facts.append([pred, [_arg(r.get(c)) for c in cols], f"{name}:{fname}"])
            out.decls[pred] = len(cols)
    out.meta["truncated"] = truncated
    return out


def _relation(name: str) -> str:
    return name.lower()


async def load_congress(subject: str, *, limit: int = 200) -> Loaded:
    """A member's committee seats and caucuses from the congress graph, as facts named by the
    ontology's relations (MEMBER_OF -> member_of, IN_CAUCUS -> in_caucus)."""
    from . import congress_graph

    if not congress_graph.enabled():
        raise CorpusUnavailable("congress graph is off")
    if not subject:
        raise CorpusError("congress takes a subject (a member id, bioguide:X)")
    limit = max(1, min(int(limit), LIMIT_MAX))
    out = Loaded(meta={"subjects": [subject]})
    seats = await congress_graph.run(
        "member_committees", member=subject, first=1, last=999, limit=congress_graph.ROW_CAP
    )
    profile = await congress_graph.run("member_profile", member=subject)
    if seats is None and profile is None:
        raise CorpusUnavailable("congress graph is off")
    src = f"congress_graph({subject})"
    rows: list[list[Any]] = []
    for r in seats or ():
        rows.append(
            [
                _relation("MEMBER_OF"),
                [subject, str(r.get("committee")), _arg(r.get("congress"))],
                src,
            ]
        )
    for p in profile or ():
        for c in p.get("caucuses") or ():
            if c:
                rows.append(
                    [
                        _relation("IN_CAUCUS"),
                        [subject, str(c.get("id")), _arg(c.get("congress"))],
                        src,
                    ]
                )
    out.facts = rows[:limit]
    out.meta["truncated"] = len(rows) > limit
    for p, a, _s in out.facts:
        out.decls[p] = len(a)
    return out
