"""Fixed analysis code for staged session tables: the worker side of dataset_prepare,
dataset_rank and dataset_baseline. Every function reads through session_data.load_table, so
its limits and its typing of a column are the profile's."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import tempfile

import session_data

VERSION = "1"


def _key(options):
    """The 12 hex characters that name a result: the same request gives the same file."""
    return hashlib.sha256(json.dumps(options, sort_keys=True).encode()).hexdigest()[:12]


def _cell(value):
    """A typed value as CSV text. Numbers are written in one canonical form, so 1 and 1.0
    in the source are the same cell here."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() and abs(value) < 1e15 else repr(value)
    return value


def _replace(target, write):
    """Write a session file through a temporary one, as the profile does: a replace swaps a
    symlink itself, never its destination."""
    with tempfile.NamedTemporaryFile(mode="w", dir=".", delete=False, newline="") as output:
        temporary = Path(output.name)
        write(output)
    temporary.replace(target)


def prepare(
    filename: str,
    *,
    member: str | None = None,
    sheet: str | None = None,
    drop_duplicates: bool = True,
    columns: list[str] | None = None,
):
    """Write a cleaned copy of a table: missing cells blank, and exact duplicate rows (judged
    on the typed values of the kept columns) removed after their first occurrence."""
    if type(drop_duplicates) is not bool:
        raise ValueError("drop_duplicates must be true or false.")
    if columns is not None and (
        not isinstance(columns, list) or not columns or any(not isinstance(c, str) for c in columns)
    ):
        raise ValueError("columns must be a non-empty list of column names.")
    table = session_data.load_table(filename, member=member, sheet=sheet)
    names = [c.name for c in table.columns]
    if columns is not None and (unknown := sorted(set(columns) - set(names))):
        raise ValueError("Unknown column(s): " + json.dumps(unknown[:20]))
    kept = [c for c in table.columns if columns is None or c.name in columns]
    seen, out = set(), []
    for row in zip(*(c.values for c in kept), strict=True):
        if drop_duplicates:
            if row in seen:
                continue
            seen.add(row)
        out.append(row)
    options = {
        "source_sha256": table.sha256,
        "member": member,
        "sheet": sheet,
        "version": VERSION,
        "loader_version": session_data.VERSION,
        "drop_duplicates": drop_duplicates,
        "columns": [c.name for c in kept] if columns is not None else None,
    }
    target = Path(f"prepared-{_key(options)}.csv")

    def write(stream):
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow([c.name for c in kept])
        writer.writerows([_cell(v) for v in row] for row in out)

    with tempfile.TemporaryDirectory() as directory:
        staged = Path(directory) / "table.csv"
        with staged.open("w", newline="") as stream:
            write(stream)
        digest = hashlib.sha256(staged.read_bytes()).hexdigest()
    # Reused only when the file already there is the one this request produces.
    cached = (
        target.is_file()
        and not target.is_symlink()
        and hashlib.sha256(target.read_bytes()).hexdigest() == digest
    )
    if not cached:
        _replace(target, write)
    return {
        "status": "prepared",
        "output": target.name,
        "coverage": table.coverage,
        "rows_in": table.rows,
        "rows_out": len(out),
        "duplicates_removed": table.rows - len(out),
        "cells_blanked": {c.name: c.blanked for c in kept if c.blanked},
        "columns_kept": [c.name for c in kept],
        "provenance": {**options, "output_sha256": digest},
        "cached": cached,
    }


REPLY_CHARS = 6500  # the size session_data._compact keeps a reply under
RANKED_IN_REPLY = 25
MIN_ROWS = 10  # usable rows a feature needs, per class for a two-valued target


def _number(value):
    return _cell(value) if isinstance(value, float) else str(value)


def _target(table, target, positive):
    """The target column read as ("binary", [True | False | None]) or ("numeric", [float |
    None]), with the label of its positive class (None for a numeric target)."""
    column = next((c for c in table.columns if c.name == target), None)
    if column is None:
        raise ValueError(f"No column named {target!r} among the columns read.")
    present = [v for v in column.values if v is not None]
    if column.kind == "boolean":
        wanted = {"true": True, "yes": True, "false": False, "no": False}.get(
            (positive or "true").strip().lower()
        )
        if wanted is None:
            raise ValueError(f"positive={positive!r} is not a value of {target!r} (true or false).")
        values = [None if v is None else v is wanted for v in column.values]
        return "binary", values, "true" if wanted else "false"
    labels = sorted({_number(v) for v in present})
    if column.kind == "numeric" and len(labels) > 10:
        return "numeric", column.values, None
    if len(labels) != 2:
        raise ValueError(
            f"Target {target!r} is {column.kind} with {len(labels)} distinct values; a target "
            "needs exactly two values, or to be numeric with more than 10."
        )
    if positive is None:
        if labels != ["0", "1"]:
            raise ValueError(
                f"Target {target!r} has the two values {labels[0]!r} and {labels[1]!r}; "
                "state which is the positive class."
            )
        positive = "1"
    if positive not in labels:
        raise ValueError(f"positive={positive!r} is not a value of {target!r}: {labels}.")
    return (
        "binary",
        [None if v is None else _number(v) == positive for v in column.values],
        positive,
    )


def target_of(table, target: str, positive: str | None):
    """("binary", values) or ("numeric", values) for the target column; ValueError otherwise."""
    kind, values, _ = _target(table, target, positive)
    return kind, values


def _auc(x, y):
    """Area under the ROC curve of one feature against a boolean target, from average ranks:
    the Mann-Whitney statistic scaled to 0..1."""
    from scipy.stats import rankdata

    ranks = rankdata(x, method="average")
    positives = sum(y)
    negatives = len(y) - positives
    total = sum(r for r, flag in zip(ranks, y, strict=True) if flag)
    return (total - positives * (positives + 1) / 2) / (positives * negatives)


def _save(target, report):
    def write(stream):
        json.dump(report, stream, allow_nan=False)

    _replace(target, write)


def _cached(target, options):
    if target.is_file() and not target.is_symlink() and target.stat().st_size < 1024**2:
        try:
            saved = json.loads(target.read_text())
            if saved["provenance"] == options:
                return saved
        except (ValueError, KeyError, TypeError):
            pass
    return None


def _bounded(report, artifact, cached, listed, omitted, limit):
    """The reply: the full report with `listed` cut to its first `limit` entries, and to
    fewer while it is still over REPLY_CHARS."""
    reply = {**report, listed: report[listed][:limit], "artifact": artifact, "cached": cached}
    reply[omitted] = len(report[listed]) - len(reply[listed])
    while len(json.dumps(reply)) > REPLY_CHARS and reply[listed]:
        reply[listed] = reply[listed][:-1]
        reply[omitted] += 1
    return reply


def rank(
    filename: str,
    target: str,
    *,
    positive: str | None = None,
    member: str | None = None,
    sheet: str | None = None,
):
    """Rank the numeric columns by how well each alone separates the target: AUC for a
    two-valued target, Spearman's rho for a numeric one. Both use ranks only."""
    table = session_data.load_table(filename, member=member, sheet=sheet)
    kind, y, label = _target(table, target, positive)
    options = {
        "source_sha256": table.sha256,
        "member": member,
        "sheet": sheet,
        "target": target,
        "positive": label,
        "version": VERSION,
        "loader_version": session_data.VERSION,
    }
    artifact = Path(f"rank-{_key(options)}.json")
    if (saved := _cached(artifact, options)) is not None:
        return _bounded(saved, artifact.name, True, "features", "features_omitted", RANKED_IN_REPLY)
    from scipy.stats import spearmanr

    features, skipped = [], []
    for column in table.columns:
        if column.name == target:
            continue
        pairs = [
            (v, t) for v, t in zip(column.values, y, strict=True) if v is not None and t is not None
        ]
        gaps = sum(v is None and t is not None for v, t in zip(column.values, y, strict=True))
        if column.missing == table.rows:
            reason = "all_missing"
        elif column.kind != "numeric":
            reason = "not_numeric"
        elif len({v for v, _ in pairs}) < 2:
            reason = "constant" if pairs else "too_few_rows"
        elif (
            kind == "binary"
            and min(sum(t for _, t in pairs), sum(not t for _, t in pairs)) < MIN_ROWS
            or len(pairs) < MIN_ROWS
        ):
            reason = "too_few_rows"
        else:
            reason = None
        if reason:
            skipped.append({"name": column.name, "reason": reason})
            continue
        x, t = [v for v, _ in pairs], [t for _, t in pairs]
        if kind == "binary":
            auc = round(float(_auc(x, t)), 4)
            features.append(
                {
                    "name": column.name,
                    "auc": auc,
                    "direction": "lower_in_positive" if auc < 0.5 else "higher_in_positive",
                    "n": len(pairs),
                    "missing": gaps,
                }
            )
        else:
            rho = round(float(spearmanr(x, t).statistic), 4)
            features.append(
                {"name": column.name, "spearman": rho, "n": len(pairs), "missing": gaps}
            )
    # A stable sort: equal strengths stay in file order.
    features.sort(key=lambda f: -abs(f["auc"] - 0.5) if kind == "binary" else -abs(f["spearman"]))
    present = [v for v in y if v is not None]
    described = {"name": target, "kind": kind, "positive": label}
    if kind == "binary":
        described["counts"] = {"positive": sum(present), "negative": len(present) - sum(present)}
    else:
        described["distinct"] = len(set(present))
    report = {
        "status": "ranked",
        "target": described,
        "statistic": "auc" if kind == "binary" else "spearman",
        "coverage": table.coverage,
        "rows": table.rows,
        "features": features,
        "skipped": skipped,
        "provenance": options,
    }
    _save(artifact, report)
    return _bounded(report, artifact.name, False, "features", "features_omitted", RANKED_IN_REPLY)
