"""Bounded, offline descriptive profiles inside the session worker."""

from __future__ import annotations

from collections import Counter
from contextlib import suppress
import csv
from dataclasses import dataclass
from datetime import datetime
import hashlib
import io
import json
import math
from pathlib import Path, PurePosixPath
import re
import tempfile
from typing import NamedTuple
import zipfile

import polars as pl

# Part of the profile cache key: bump when the profile's logic or shape changes, so a profile
# written by older logic is never served as a cached result. "2" added missing-value markers,
# near-numeric typing and duplicate-row counts.
VERSION = "3"
MAX_BYTES = 256 * 1024**2
MAX_ROWS = 100_000
MAX_COLUMNS = 128
MAX_CELLS = 1_000_000

# Placeholder spellings of "no value", compared after trimming whitespace and only for cells
# that arrive as text (a Parquet float NaN stays a nonfinite number). The one definition:
# the profile and the annual trend/forecast reader both use it.
MISSING_MARKERS = frozenset(
    {"?", "NA", "N/A", "n/a", "NaN", "nan", "null", "NULL", "None", "-", "--"}
)
# GISTEMP writes asterisks for months without data. Only the trend reader, whose value column
# must be numeric, accepts them.
_TREND_MISSING = MISSING_MARKERS | {"", "***", "****"}
# A marker can be a real value ("NA" is Namibia's country code), so in the profile markers
# count as missing only in a column whose other values are all numbers, or all timestamps in a
# date/time column. Elsewhere they stay values and are reported as suspected markers.
#
# A column whose other values are numeric but for at most this fraction of its non-missing
# cells, in at most NEAR_NUMERIC_MAX_DISTINCT distinct spellings, is typed numeric, those
# cells counted as invalid and named in a warning: a stray "n.a." or "12,5" among a thousand
# readings is a data-entry fault, while a column that is a few percent text is genuinely mixed
# and stays a string.
NEAR_NUMERIC_MAX_FRACTION = 0.01
NEAR_NUMERIC_MAX_DISTINCT = 5
# Duplicate share of scanned rows above which the profile warns.
DUPLICATE_WARN_FRACTION = 0.01
# Bounds on what warnings carry, so they stay short and survive the compact view's size cap.
_EXAMPLES = 3
_EXAMPLE_CHARS = 20
_COLUMN_WARNINGS = 8


def _local(filename):
    path = Path(filename)
    if path.name != str(filename) or path.is_symlink() or not path.is_file():
        raise ValueError("Select a regular session filename without directories or URLs.")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("Input exceeds the 256 MiB profile limit.")
    return path


def _archive(source):
    entries = source.infolist()
    if len(entries) > 100 or sum(x.file_size for x in entries) > MAX_BYTES:
        raise ValueError("Archive exceeds member or expanded-size limits.")
    seen = set()
    for item in entries:
        name = PurePosixPath(item.filename)
        kind = (item.external_attr >> 16) & 0o170000
        if (
            name.is_absolute()
            or ".." in name.parts
            or "\\" in item.filename
            or kind not in (0, 0o100000, 0o040000)
            or item.filename.casefold() in seen
            or item.file_size > max(1, item.compress_size) * 200
        ):
            raise ValueError("Unsafe archive path, type, duplicate or compression ratio.")
        seen.add(item.filename.casefold())
    return entries


def open_parquet(path):
    """A Parquet file whose pages this process is willing to decode.

    The Brotli decoder bundled in the pyarrow and duckdb wheels has an out-of-bounds write
    (CVE-2026-111497) and no fixed wheel exists. The footer names each column chunk's codec
    and is read without decompressing anything, so a Brotli file is refused before a page is
    touched. Notebook code that calls pandas or duckdb on a file directly does not pass
    through here: docs/linting.md, "Dependencies".
    """
    import pyarrow.parquet as pq

    table = pq.ParquetFile(path)
    meta = table.metadata
    for group in range(meta.num_row_groups):
        row_group = meta.row_group(group)
        for column in range(row_group.num_columns):
            if row_group.column(column).compression.upper() == "BROTLI":
                raise ValueError(
                    "Brotli-compressed Parquet is refused; rewrite it with zstd or snappy."
                )
    return table


def _table(path, sheet):
    """Yield header and rows without materializing the entire source."""
    with path.open("rb") as stream:
        magic = stream.read(4)
    if magic == b"PAR1":
        table = open_parquet(path)
        yield table.schema_arrow.names
        for batch in table.iter_batches(batch_size=256):
            yield from zip(*(column.to_pylist() for column in batch.columns), strict=True)
    elif zipfile.is_zipfile(path):
        import openpyxl

        book = openpyxl.load_workbook(io.BytesIO(path.read_bytes()), read_only=True, data_only=True)
        try:
            names = book.sheetnames
            if sheet is None and len(names) != 1:
                raise ValueError("Select a workbook sheet: " + json.dumps(names[:100]))
            if sheet is not None and sheet not in names:
                raise ValueError("Unknown workbook sheet.")
            yield from book[sheet or names[0]].iter_rows(values_only=True)
        finally:
            book.close()
    else:
        if path.suffix.lower() not in (".csv", ""):
            raise ValueError("Unsupported table format; select CSV, Parquet or XLSX.")
        if sheet is not None:
            raise ValueError("Sheet selection applies only to workbooks.")
        # UTF-8 only; malformed records are errors, never silently skipped.
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.reader(stream, strict=True)
            first = next(reader, [])
            if first == ["Land-Ocean: Global Means"]:
                first = next(reader, [])
                if first[:2] != ["Year", "Jan"] or "J-D" not in first:
                    raise ValueError("Invalid GISTEMP header.")
            yield first
            yield from reader


def _example(value):
    text = str(value)
    return text if len(text) <= _EXAMPLE_CHARS else text[: _EXAMPLE_CHARS - 1] + "…"


def _listed(tokens):
    return ", ".join(repr(_example(v)) for v in sorted(tokens)[:_EXAMPLES]) + (
        ", ..." if len(tokens) > _EXAMPLES else ""
    )


# "id" as a word of its own (user_id, "account id", id) or as a camel-case suffix (userId,
# customerID). A name that merely ends in those letters (citric acid, bid, paid) is not one.
_ID_WORD = re.compile(r"(?:(?i:(?:^|[^A-Za-z0-9])id)|[a-z0-9]I[dD])$")


def _identifier(name):
    return (
        bool(_ID_WORD.search(name))
        or name.lower().endswith("_uri")
        or name.lower() in {"cpe23uri", "cve"}
    )


class _Typed(NamedTuple):
    """One column after the typing pass that the profile and `load_table` share."""

    blank: int
    markers: Counter  # missing-marker spelling -> cells, whether or not they count as missing
    strings: list  # every other cell, trimmed, as text, in row order
    parses: list  # per entry of `strings`: does it parse as a number
    numbers: pl.Series  # per entry of `strings`: the number, or null
    invalid: Counter  # non-numeric spelling -> cells
    numeric: bool
    identifier: bool
    timed: bool
    parsed: list  # timestamps read from a date/time column
    nulled: bool  # markers count as missing in this column
    cells: list  # per row: ("blank" | "marker" | "value", index into `strings` or None)


def _typed(values, name):
    blank, markers, others, cells = 0, Counter(), [], []
    for value in values:
        stripped = value.strip() if isinstance(value, str) else value
        if stripped is None or stripped == "":
            blank += 1
            cells.append(("blank", None))
        elif isinstance(value, str) and stripped in MISSING_MARKERS:
            markers[stripped] += 1
            cells.append(("marker", stripped))
        else:
            cells.append(("value", len(others)))
            others.append(stripped)
    strings = [str(v) for v in others]
    identifier = _identifier(name)
    numbers = (
        pl.Series(strings).cast(pl.Float64, strict=False)
        if strings
        else pl.Series([], dtype=pl.Float64)
    )
    parses = numbers.is_not_null().to_list()
    invalid = Counter(v for v, ok in zip(strings, parses, strict=True) if not ok)
    numeric = (
        bool(strings)
        and not identifier
        and sum(invalid.values()) <= NEAR_NUMERIC_MAX_FRACTION * len(strings)
        and len(invalid) <= NEAR_NUMERIC_MAX_DISTINCT
    )
    timed = not numeric and bool(strings) and any(t in name.lower() for t in ("date", "time"))
    parsed = []
    if timed:
        for value in strings:
            with suppress(ValueError):
                parsed.append(datetime.fromisoformat(value.replace("Z", "+00:00")))
    # Markers are missing only beside numbers or timestamps; elsewhere they may be real values.
    nulled = numeric or (timed and len(parsed) == len(strings))
    return _Typed(
        blank, markers, strings, parses, numbers, invalid, numeric, identifier, timed, parsed,
        nulled, cells,
    )  # fmt: skip


def _measure(values, name):
    """Return one column's profile and its warning, or None when there is nothing to warn."""
    typed = _typed(values, name)
    blank, markers, strings, parses, numbers = typed[:5]
    invalid, numeric, identifier, timed, parsed, nulled = typed[5:11]
    unparsed = sum(invalid.values())
    marked = sum(markers.values())
    kept = strings if nulled else strings + [v for v, n in markers.items() for _ in range(n)]
    if numeric:
        kept = [v for v, ok in zip(strings, parses, strict=True) if ok]
    result = {
        "name": name,
        "nulls": blank + (marked if nulled else 0),
        "present": len(values) - blank - (marked if nulled else 0),
        "missing_markers": dict(sorted(markers.items())) if nulled else {},
    }
    if markers and not nulled:
        result["suspected_missing_markers"] = dict(sorted(markers.items()))
    # Category values and identifier examples are intentionally never included.
    counts = Counter(kept)
    result.update(
        distinct=len(counts),
        constant=len(counts) == 1,
        candidate_key=bool(values) and len(counts) == len(values),
    )
    warning = None
    if numeric and unparsed:
        result.update(
            invalid=unparsed, invalid_examples=[_example(v) for v in sorted(invalid)][:_EXAMPLES]
        )
        warning = (
            f"Column {_example(name)!r} is numeric apart from {unparsed} non-numeric cell(s) "
            f"({_listed(invalid)}); typed numeric, those cells counted invalid and excluded "
            "from its statistics."
        )
    if nulled and markers:
        note = (
            f"Column {_example(name)!r}: {marked} cell(s) holding {_listed(markers)} "
            "treated as missing."
        )
        warning = note if warning is None else f"{note} {warning}"
    if numeric:
        numbers = numbers.drop_nulls()
        finite = numbers.filter(numbers.is_finite())
        result.update(type="numeric", nonfinite=len(numbers) - len(finite), valid=len(finite))
        if len(finite):
            result["statistics"] = {
                "min": finite.min(),
                "max": finite.max(),
                "mean": finite.mean(),
                "std_ddof_1": finite.std(ddof=1),
                "q25": finite.quantile(0.25, interpolation="linear"),
                "median": finite.median(),
                "q75": finite.quantile(0.75, interpolation="linear"),
            }
    else:
        result["type"] = "identifier" if identifier else "string"
        if timed:
            result["time"] = {
                "parsed": len(parsed),
                "parse_failures": result["present"] - len(parsed),
                "without_timezone": sum(v.tzinfo is None for v in parsed),
            }
            if parsed and len({v.tzinfo is None for v in parsed}) == 1:
                result["time"].update(min=min(parsed).isoformat(), max=max(parsed).isoformat())
    return result, warning


def _duplicates(digests, scanned, complete, width):
    rows = scanned - len(digests)
    return {
        "rows": rows,
        "fraction": rows / scanned if scanned else None,
        "method": f"exact match on all {width} columns; rows after each first occurrence",
        "scope": "all rows" if complete else "scanned rows only",
    }


def _read(path, sheet):
    """One bounded pass over a table: header names, the kept columns' raw cells, a digest per
    scanned row, the row count, and whether every row was read."""
    rows = _table(path, sheet)
    try:
        raw_header = next(rows)
        names = [str(v) if v is not None else "" for v in raw_header]
        if not names or any(not v for v in names) or len(set(names)) != len(names):
            raise ValueError("Header must contain nonempty unique column names.")
        if len(names) > 10_000 or any(len(v) > 512 for v in names):
            raise ValueError("Schema exceeds profile limits.")
        limit = min(MAX_ROWS, MAX_CELLS // len(names))
        columns = [[] for _ in names[:MAX_COLUMNS]]
        # One 16-byte digest per scanned row, so memory is bounded by the row limit (a few MB
        # at MAX_ROWS). The whole row is hashed, columns past MAX_COLUMNS included; repr keeps
        # 1 and "1" apart, so only rows with identical values and types match.
        digests = set()
        count = 0
        complete = True
        for row in rows:
            if len(row) != len(names):
                raise ValueError("Malformed row: field count differs from header.")
            if count == limit:
                complete = False
                break
            for column, value in zip(columns, row[:MAX_COLUMNS], strict=True):
                column.append(value)
            digests.add(hashlib.blake2b(repr(tuple(row)).encode(), digest_size=16).digest())
            count += 1
        return names, columns, digests, count, complete
    finally:
        rows.close()


def _scan(path, sheet):
    names, columns, digests, count, complete = _read(path, sheet)
    selected = names[:MAX_COLUMNS]
    measured = [_measure(values, name) for name, values in zip(selected, columns, strict=True)]
    duplicates = _duplicates(digests, count, complete, len(names))
    warnings = []
    if duplicates["fraction"] and duplicates["fraction"] > DUPLICATE_WARN_FRACTION:
        warnings.append(
            f"{duplicates['rows']} exact duplicate row(s): {duplicates['fraction']:.1%} "
            f"of {count} scanned rows."
        )
    column_warnings = [warning for _, warning in measured if warning]
    warnings.extend(column_warnings[:_COLUMN_WARNINGS])
    if len(column_warnings) > _COLUMN_WARNINGS:
        warnings.append(
            f"{len(column_warnings) - _COLUMN_WARNINGS} more column(s) with missing-value "
            "markers or invalid cells: see missing_markers and invalid per column."
        )
    if not complete:
        warnings.append("Unscanned rows may have different types, values or parse errors.")
    return {
        "coverage": "complete" if complete else "prefix_sample",
        "rows_scanned": count,
        "rows_total": count if complete else None,
        "column_count": len(names),
        "columns_skipped": max(0, len(names) - MAX_COLUMNS),
        # Before the columns, which the compact view drops first when it runs long.
        "warnings": warnings,
        "duplicates": duplicates,
        "statistics_scope": "scanned rows only",
        "columns": [column for column, _ in measured],
    }


def _clean(value):
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def _compact(report, artifact, cached):
    result = {k: v for k, v in report.items() if k != "columns"}
    result.update(artifact=artifact, cached=cached, columns=report["columns"][:12])
    while len(json.dumps(result)) > 6500 and result["columns"]:
        result["columns"].pop()
    result["summary_columns_omitted"] = report["column_count"] - len(result["columns"])
    return result


def _select(path, sha, member, sheet, read):
    """Apply `read(table_path, sheet)` to the one table `path` holds: the file itself, a
    workbook, or one member of an archive. An archive with several tables and no `member`
    gives the selection_required answer instead.

    The file is untrusted and four decoders read it (csv, zipfile, openpyxl, pyarrow), each
    with errors of its own for damaged input. All of them leave here as the ValueError every
    other refusal is, naming the decoder's error."""
    try:
        return _selected(path, sha, member, sheet, read)
    except ValueError:
        raise
    except Exception as error:
        raise ValueError(
            f"Unreadable table file ({type(error).__name__}: {str(error)[:200]})."
        ) from error


def _selected(path, sha, member, sheet, read):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            entries = _archive(archive)
            workbook = "xl/workbook.xml" in archive.namelist()
            if workbook:
                if member is not None:
                    raise ValueError("Use sheet, not member, for a workbook.")
                report = read(path, sheet)
            else:
                candidates = [
                    v.filename
                    for v in entries
                    if not v.is_dir()
                    and Path(v.filename).suffix.lower() in {".csv", ".parquet", ".xlsx"}
                ]
                if not candidates:
                    raise ValueError("No supported table members; use session_maps for geography.")
                if member is None and len(candidates) != 1:
                    return {
                        "status": "selection_required",
                        "members": candidates,
                        "sha256": sha,
                        "message": "Select one table with dataset_profile(member=...).",
                    }
                chosen = member or candidates[0]
                if chosen not in candidates:
                    raise ValueError("Select a listed CSV, Parquet or XLSX member.")
                # Stream one selected member to scratch; never extract archive paths.
                with tempfile.TemporaryDirectory() as directory:
                    staged = Path(directory) / "table"
                    with archive.open(chosen) as src, staged.open("wb") as dst:
                        total = 0
                        while chunk := src.read(1024**2):
                            total += len(chunk)
                            if total > MAX_BYTES:
                                raise ValueError("Expanded member exceeds limit.")
                            dst.write(chunk)
                    if zipfile.is_zipfile(staged):
                        with zipfile.ZipFile(staged) as nested:
                            _archive(nested)
                    report = read(staged, sheet)
                if isinstance(report, dict):
                    report["selected_member"] = chosen
    else:
        if member is not None:
            raise ValueError("Member selection applies only to archives.")
        report = read(path, sheet)
    return report


@dataclass(frozen=True)
class Column:
    name: str
    kind: str  # "numeric" | "boolean" | "identifier" | "text"
    values: list  # float | bool | str, with None for a missing cell
    text: list  # each present cell as the source spells it, trimmed; None where missing
    missing: int
    blanked: int  # of `missing`: cells that held something (a marker, an unreadable number)


@dataclass(frozen=True)
class Table:
    sha256: str  # of the source file
    coverage: str  # "complete" | "prefix_sample"
    rows: int
    columns: list  # of Column, in file order, at most MAX_COLUMNS
    columns_skipped: int


# Spellings read as a yes/no column, lower-cased. "1"/"0" are not here: such a column types
# as numeric, as the profile reports it.
_BOOLEAN_PAIRS = ({"true": True, "false": False}, {"yes": True, "no": False})


def _column(values, name):
    typed = _typed(values, name)
    if typed.numeric:
        numbers = typed.numbers.to_list()
        out, spelled = [], []
        for kind, index in typed.cells:
            number = numbers[index] if kind == "value" else None
            usable = number is not None and math.isfinite(number)
            out.append(number if usable else None)
            spelled.append(typed.strings[index] if usable else None)
        missing = sum(v is None for v in out)
        return Column(name, "numeric", out, spelled, missing, missing - typed.blank)
    text = []
    for kind, index in typed.cells:
        if kind == "blank" or (kind == "marker" and typed.nulled):
            text.append(None)
        else:
            # Outside a numeric or timestamp column a marker spelling is a value.
            text.append(index if kind == "marker" else typed.strings[index])
    missing = sum(v is None for v in text)
    if typed.identifier:
        return Column(name, "identifier", text, text, missing, missing - typed.blank)
    present = {v.lower() for v in text if v is not None}
    for pair in _BOOLEAN_PAIRS:
        if present and present <= pair.keys():
            out = [None if v is None else pair[v.lower()] for v in text]
            return Column(name, "boolean", out, text, missing, missing - typed.blank)
    return Column(name, "text", text, text, missing, missing - typed.blank)


def load_table(filename: str, *, member: str | None = None, sheet: str | None = None) -> Table:
    """The table as typed columns, read under the profile's limits and typed by its rules."""
    path = _local(filename)
    with path.open("rb") as stream:
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
    read = _select(path, sha, member, sheet, _read)
    if isinstance(read, dict):
        raise ValueError("Select one table member: " + json.dumps(read["members"][:100]))
    names, columns, _, count, complete = read
    return Table(
        sha256=sha,
        coverage="complete" if complete else "prefix_sample",
        rows=count,
        columns=[_column(v, n) for n, v in zip(names[:MAX_COLUMNS], columns, strict=True)],
        columns_skipped=max(0, len(names) - MAX_COLUMNS),
    )


def profile(filename: str, *, member: str | None = None, sheet: str | None = None):
    """Return a compact profile and save complete statistics as session JSON."""
    path = _local(filename)
    with path.open("rb") as stream:
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
    options = {
        "sha256": sha,
        "member": member,
        "sheet": sheet,
        "version": VERSION,
        "engine": f"polars-{pl.__version__}",
        "max_rows": MAX_ROWS,
        "max_columns": MAX_COLUMNS,
        "max_cells": MAX_CELLS,
        # Always missing (after trimming whitespace).
        "null_tokens": ["", None],
        # Missing only per missing_marker_rule; each column lists the ones it applied.
        "missing_markers": sorted(MISSING_MARKERS),
        "missing_marker_rule": "missing where a column's other values are numeric or "
        "timestamps; otherwise kept as values and listed in suspected_missing_markers",
        "near_numeric_max_fraction": NEAR_NUMERIC_MAX_FRACTION,
        "near_numeric_max_distinct": NEAR_NUMERIC_MAX_DISTINCT,
        "encoding": "utf-8-sig",
    }
    key = hashlib.sha256(json.dumps(options, sort_keys=True).encode()).hexdigest()
    target = Path(f"profile-{key[:24]}.json")
    if target.is_file() and not target.is_symlink() and target.stat().st_size < 1024**2:
        try:
            cached = json.loads(target.read_text())
            if cached["provenance"] == options:
                return _compact(cached, target.name, True)
        except (ValueError, KeyError, TypeError):
            pass
    report = _select(path, sha, member, sheet, _scan)
    if report.get("status") == "selection_required":
        return report
    report.update(status="profiled", provenance=options)
    report = _clean(report)
    with tempfile.NamedTemporaryFile(mode="w", dir=".", delete=False) as output:
        temporary = Path(output.name)
        json.dump(report, output, allow_nan=False)
    temporary.replace(target)  # Replaces a symlink itself, never its destination.
    return _compact(report, target.name, False)


def trend(
    filename, year_column, value_column, start_year, end_year, targets, baseline, units, skip_rows=0
):
    """Fit annual CSV observations with OLS; return auditable conditional projections."""
    if any(type(v) is not int for v in (start_year, end_year, skip_rows)):
        raise ValueError("Years and skipped rows must be integers.")
    if not 0 <= skip_rows <= 10 or not 1 <= start_year < end_year <= 9999:
        raise ValueError("Invalid fit interval or header offset.")
    if (
        not isinstance(targets, list)
        or not 1 <= len(targets) <= 10
        or any(type(y) is not int or not end_year < y <= min(9999, end_year + 100) for y in targets)
    ):
        raise ValueError("Choose 1-10 projection years within 100 years after the fit interval.")
    if any(
        not isinstance(s, str) or not s.strip() or len(s) > 120
        for s in (year_column, value_column, baseline, units)
    ):
        raise ValueError("Provide bounded column names, units and an explicit baseline.")
    path = _local(filename)
    if path.suffix.lower() != ".csv":
        raise ValueError("Trend input must be a staged CSV; normalize other formats first.")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024**2):
            digest.update(chunk)
    points, seen, missing, outside, total = [], set(), 0, 0, 0
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        for _ in range(skip_rows):
            next(reader, None)
        header = next(reader, [])
        if len(header) > MAX_COLUMNS or len(header) != len(set(header)):
            raise ValueError("Too many or duplicate columns.")
        if year_column not in header or value_column not in header:
            raise ValueError("Selected columns are absent from the header.")
        xi, yi = header.index(year_column), header.index(value_column)
        for row in reader:
            total += 1
            if total > MAX_ROWS or total * len(header) > MAX_CELLS:
                raise ValueError("Trend requires a full scan; input exceeds scan limits.")
            if len(row) != len(header):
                raise ValueError("Malformed CSV row.")
            year = float(row[xi])
            if not math.isfinite(year) or not year.is_integer():
                raise ValueError("Year must be a finite integer.")
            year = int(year)
            if not start_year <= year <= end_year:
                outside += 1
                continue
            if year in seen:
                raise ValueError("Duplicate annual observation; aggregate explicitly first.")
            seen.add(year)
            raw = row[yi].strip()
            if raw in _TREND_MISSING:
                missing += 1
                continue
            value = float(raw)
            if not math.isfinite(value):
                raise ValueError("Nonfinite observation in fit interval.")
            points.append((year, value))
    points.sort()
    n = len(points)
    if n < 3:
        raise ValueError("At least three valid annual observations are required.")
    mx = sum(x for x, y in points) / n
    my = sum(y for x, y in points) / n
    sxx = sum((x - mx) ** 2 for x, y in points)
    slope = sum((x - mx) * (y - my) for x, y in points) / sxx
    residual = sum((y - (my + slope * (x - mx))) ** 2 for x, y in points)
    variance = sum((y - my) ** 2 for x, y in points)
    report = {
        "status": "analyzed",
        "method": "OLS with intercept",
        "version": 1,
        "provenance": {
            "filename": filename,
            "sha256": digest.hexdigest(),
            "year_column": year_column,
            "value_column": value_column,
            "skip_rows": skip_rows,
            "units": units,
            "baseline": baseline,
            "labels_supplied_by_caller": True,
        },
        "requested_interval": [start_year, end_year],
        "observed_interval": [points[0][0], points[-1][0]],
        "n": n,
        "rows_scanned": total,
        "outside_interval": outside,
        "missing_values": missing,
        "unobserved_years": end_year - start_year + 1 - n,
        "last_observation": list(points[-1]),
        "slope_per_year": slope,
        "slope_per_decade": slope * 10,
        "mean_year": mx,
        "mean_value": my,
        "residual_rmse": math.sqrt(residual / n),
        "r_squared": 1 - residual / variance if variance else None,
        "projections": [{"year": y, "value": my + slope * (y - mx)} for y in targets],
        "limitations": [
            "Conditional straight-line extrapolation, not a physical or causal forecast.",
            "No confidence bounds: autocorrelation and structural changes are not modeled.",
            "Compare fit intervals; units and baseline are caller labels, not converted or verified.",
            "Caller must select complete annual observations and exclude provisional years.",
        ],
    }
    json.dumps(report, allow_nan=False)
    return report


def forecast(
    filename,
    year_column,
    value_column,
    start_year,
    end_year,
    targets,
    target,
    units,
    baseline,
    period,
    complete_through,
    skip_rows=0,
):
    """Compare annual OLS and last-value forecasts with chronological validation."""
    for label in (target, units, baseline):
        if (
            not isinstance(label, str)
            or not label.strip()
            or len(label) > 120
            or label.strip().lower() in {"unknown", "unspecified", "?"}
        ):
            raise ValueError(
                "Specify the target, known units and reference baseline (or not applicable)."
            )
    if period not in {"calendar_year"} | {f"year_ending_{m:02d}" for m in range(1, 13)}:
        raise ValueError(
            "Use non-overlapping annual observations: calendar_year or year_ending_MM."
        )
    if (
        type(complete_through) is not int
        or type(end_year) is not int
        or end_year > complete_through
    ):
        raise ValueError("End year must exclude incomplete reporting periods.")
    fit = trend(
        filename,
        year_column,
        value_column,
        start_year,
        end_year,
        targets,
        baseline,
        units,
        skip_rows,
    )
    if fit["missing_values"] or fit["unobserved_years"]:
        raise ValueError(
            "Missing annual observations; supply a documented complete interval, do not silently impute."
        )
    if fit["n"] < 5 or fit["n"] > 500:
        raise ValueError(
            "Evaluated forecasts require 5-500 complete consecutive annual observations."
        )
    if len(set(targets)) != len(targets) or max(targets) - end_year > 10:
        raise ValueError("Choose distinct forecast years within ten annual periods.")
    values = []
    with _local(filename).open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        for _ in range(skip_rows):
            next(reader)
        header = next(reader)
        xi, yi = header.index(year_column), header.index(value_column)
        values = sorted(
            (int(float(row[xi])), float(row[yi]))
            for row in reader
            if start_year <= int(float(row[xi])) <= end_year
        )
    if hashlib.sha256(_local(filename).read_bytes()).hexdigest() != fit["provenance"]["sha256"]:
        raise ValueError("Dataset changed while computing validation.")

    def predict(training, year):
        n = len(training)
        mx = sum(x for x, _ in training) / n
        my = sum(y for _, y in training) / n
        slope = sum((x - mx) * (y - my) for x, y in training) / sum(
            (x - mx) ** 2 for x, _ in training
        )
        return {"ols": my + slope * (year - mx), "naive": training[-1][1]}

    horizons = sorted({y - end_year for y in targets})
    validation, folds = [], []
    for horizon in horizons:
        errors = {"ols": [], "naive": []}
        for count in range(3, len(values) - horizon + 1):
            training = values[:count]
            year, actual = values[count + horizon - 1]
            predictions = predict(training, year)
            folds.append(
                {
                    "train_end": training[-1][0],
                    "n_train": count,
                    "year": year,
                    "horizon": horizon,
                    "actual": actual,
                    **predictions,
                }
            )
            for method, value in predictions.items():
                errors[method].append(actual - value)
        metrics = {
            method: {
                "mae": sum(map(abs, e)) / len(e),
                "rmse": math.sqrt(sum(v * v for v in e) / len(e)),
            }
            for method, e in errors.items()
            if e
        }
        validation.append(
            {
                "horizon": horizon,
                "folds": len(errors["ols"]),
                "evaluated": len(errors["ols"]) >= 2,
                "metrics": metrics,
            }
        )
    projections = []
    for year in targets:
        v = next(v for v in validation if v["horizon"] == year - end_year)
        if not v["evaluated"]:
            continue
        metrics = v["metrics"]
        method = "ols" if metrics["ols"]["rmse"] < metrics["naive"]["rmse"] - 1e-12 else "naive"
        candidates = predict(values, year)
        projections.append(
            {"year": year, "value": candidates[method], "method": method, "candidates": candidates}
        )
    spec = {
        "target": target,
        "units": units,
        "baseline": baseline,
        "period": period,
        "train_start": start_year,
        "train_end": end_year,
        "complete_through": complete_through,
        "targets": targets,
        "validation": "expanding origin; minimum training size 3; per horizon",
        "selection": "lower validation RMSE per horizon; ties prefer naive",
    }
    report = {
        "status": "analyzed" if len(projections) == len(targets) else "partial",
        "version": 1,
        "specification": spec,
        "provenance": fit["provenance"],
        "n": fit["n"],
        "validation": validation,
        "projections": projections,
        "training_residual_rmse": fit["residual_rmse"],
        "limitations": [
            "Conditional statistical extrapolation, not a causal or physical forecast.",
            "Validation is also used to select the model; selected-model accuracy is not an independent final test.",
            "No calibrated prediction intervals; serial correlation and regime changes may invalidate extrapolation.",
            "Target, units, period and completeness are caller assertions, not independently verified.",
            "Few validation origins or overlapping multistep errors give weak evidence of future accuracy.",
        ],
    }
    if fit["n"] < 10:
        report["limitations"].append("Fewer than ten observations: exploratory comparison only.")
    if any(p["value"] < 0 for p in projections):
        report["limitations"].append(
            "Negative predictions may violate the target domain; do not use them for nonnegative counts."
        )
    key = hashlib.sha256(
        json.dumps(
            {"input": fit["provenance"], "spec": spec, "version": 1}, sort_keys=True
        ).encode()
    ).hexdigest()[:24]
    artifact = Path(f"forecast-{key}.json")
    report["artifact"] = artifact.name
    with tempfile.NamedTemporaryFile(mode="w", dir=".", delete=False) as output:
        temporary = Path(output.name)
        json.dump({**report, "fold_predictions": folds}, output, allow_nan=False)
    temporary.replace(artifact)
    return report
