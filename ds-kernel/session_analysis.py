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
