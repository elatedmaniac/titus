"""Properties of the dataset loader over generated files, where the other suites use chosen
ones: any file is read or refused, and a table that is read is the table that was written."""

import base64
import contextlib
import csv
import io
import math
import os
from pathlib import Path
import tempfile
import zipfile

from hypothesis import example, given
from hypothesis import strategies as st

import pyarrow as pa
import pyarrow.parquet as pq

from _check import check, holds, summary
import session_data as data

os.chdir(tempfile.mkdtemp(prefix="loader-properties-"))
FILE = Path("table.csv")

# Bytes that reach each reader: Parquet and zip are chosen by content, CSV is the rest.
_loose = st.one_of(
    st.binary(max_size=400),
    st.builds(lambda body: b"PAR1" + body + b"PAR1", st.binary(max_size=200)),
    st.builds(lambda body: b"PK\x03\x04" + body, st.binary(max_size=200)),
    st.text(max_size=300).map(lambda text: text.encode("utf-8", "surrogatepass")),
)


# A three-row table written by pyarrow 26 with one byte of its footer changed (offset 134 to
# 0x24), so a column chunk names a compression codec that does not exist. Arrow's reader
# answers that by ending the process, which is why Parquet is read in a child.
_STOPS_THE_READER = base64.b64decode(
    "UEFSMRUEFTAVMEwVBhUAEgAAAQAAAAAAAAACAAAAAAAAAAMAAAAAAAAAFQAVFBUULBUGFRAVBhUGHBgIAwAAAAAA"
    "AAAYCAEAAAAAAAAAFgAoCAMAAAAAAAAAGAgBAAAAAAAAABERAAAAAgAAAAYBAgMkABUEGSw1ABgGc2NoZW1hFQIA"
    "FQQkAhgBYQAWBhkcGRwmABwVBBk1AAYQGRgBYRUAFgYW3gEW3gEmVCYIHBgIAwAAAAAAAAAYCAEAAAAAAAAAFgAo"
    "CAMAAAAAAAAAGAgBAAAAAAAAABERABksFQQVABUCABUAFRAVAgA8KQYZJgAGAAAAFt4BFgYmCBbeAQAZHBgMQVJS"
    "T1c6c2NoZW1hGKwBLy8vLy8zZ0FBQUFRQUFBQUFBQUtBQXdBQmdBRkFBZ0FDZ0FBQUFBQkJBQU1BQUFBQ0FBSUFB"
    "QUFCQUFJQUFBQUJBQUFBQUVBQUFBVUFBQUFFQUFVQUFnQUJnQUhBQXdBQUFBUUFCQUFBQUFBQUFFQ0VBQUFBQndB"
    "QUFBRUFBQUFBQUFBQUFFQUFBQmhBQUFBQ0FBTUFBZ0FCd0FJQUFBQUFBQUFBVUFBQUFBPQAYIHBhcnF1ZXQtY3Bw"
    "LWFycm93IHZlcnNpb24gMjYuMC4xGRwcAAAAdgEAAFBBUjE="
)


def _zip(members, method=zipfile.ZIP_DEFLATED):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", method) as archive:
        for name, content in members:
            # A fixed date: the bytes must depend on the drawn members alone.
            archive.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), content, method)
    return stream.getvalue()


def _parquet(columns, codec):
    stream = io.BytesIO()
    pq.write_table(pa.table(columns), stream, compression=codec)
    return stream.getvalue()


@st.composite
def _damaged(draw, whole):
    """A well-formed file, or one cut short, or one with a single byte changed."""
    content = bytearray(draw(whole))
    how = draw(st.sampled_from(["whole", "cut", "changed"]))
    if how == "cut":
        del content[draw(st.integers(0, len(content))) :]
    elif how == "changed" and content:
        content[draw(st.integers(0, len(content) - 1))] = draw(st.integers(0, 255))
    return bytes(content)


# Archives whose member names include the ones `_archive` and `_select` rule on.
_member = st.tuples(
    st.sampled_from(
        ["a.csv", "A.CSV", "b.parquet", "c.xlsx", "d.txt", "dir/e.csv", "../f.csv", "/g.csv",
         "h\\i.csv", "xl/workbook.xml", "inner.zip"]
    ),
    st.one_of(st.binary(max_size=60), st.just(b"x,y\n1,2\n"), st.just(b"PAR1"), st.just(_zip([("a.csv", b"x\n1\n")]))),
)  # fmt: skip
_archives = _damaged(st.lists(_member, max_size=4, unique_by=lambda m: m[0]).map(_zip))
_values = st.one_of(
    st.lists(st.one_of(st.none(), st.floats()), max_size=6),
    st.lists(st.one_of(st.none(), st.integers(-(2**63), 2**63 - 1)), max_size=6),
    st.lists(st.one_of(st.none(), st.text(max_size=8)), max_size=6),
    st.lists(st.one_of(st.none(), st.booleans()), max_size=6),
)
_parquets = _damaged(
    st.builds(
        _parquet,
        st.dictionaries(st.text(max_size=6), _values, max_size=3).filter(
            lambda columns: len({len(v) for v in columns.values()}) <= 1
        ),
        st.sampled_from(["none", "snappy", "zstd", "gzip", "brotli"]),
    )
)

# Cells a CSV file can carry and give back: csv.writer quotes commas, quotes and line breaks.
# NUL is left out because the reader refuses it; that refusal is the first property's subject.
_cell = st.one_of(
    st.text(st.characters(exclude_characters="\x00", exclude_categories=["Cs"]), max_size=12),
    st.sampled_from(sorted(data.MISSING_MARKERS) + ["", " ", "true", "No", "1e5", "-0", "inf"]),
    st.integers(-(10**20), 10**20).map(str),
    st.floats(allow_nan=False, allow_infinity=False).map(repr),
)
_name = st.text(st.characters(exclude_characters="\x00", exclude_categories=["Cs"]), min_size=1, max_size=12)  # fmt: skip


@st.composite
def _tables(draw):
    names = draw(st.lists(_name, min_size=1, max_size=5, unique=True))
    rows = draw(st.lists(st.tuples(*[_cell] * len(names)), max_size=12))
    return names, rows


def _write(names, rows):
    with FILE.open("w", encoding="utf-8", newline="") as stream:
        csv.writer(stream).writerows([names, *rows])


def _refused(call):
    """What `call` raised, or None. Every refusal the loader makes is a ValueError."""
    try:
        call()
    except ValueError:
        return None
    except Exception as error:  # noqa: BLE001 — reported by the property
        return error
    return None


@given(
    st.one_of(_loose, _archives, _parquets),
    st.sampled_from(["table.csv", "table", "table.parquet", "table.xlsx"]),
)
@example(b'"', "table.csv")  # an unclosed quote: csv.Error once escaped as itself
@example(b"PK\x01\x02" + bytes(57) + b"PK\x05\x06" + bytes(8) + b"=" + bytes(9), "table.csv")
@example(b"a\n\x00", "table.csv")
@example(_STOPS_THE_READER, "table.parquet")
def any_file_is_loaded_or_refused(content, filename):
    Path(filename).write_bytes(content)
    try:
        for read in (data.load_table, data.profile):
            escaped = _refused(lambda read=read: read(filename))
            assert escaped is None, f"{read.__name__} raised {escaped!r}"
    finally:
        for left in Path().iterdir():
            left.unlink()


@given(_tables())
def a_written_table_is_the_table_loaded(table):
    names, rows = table
    # One-column rows of "" are written as an empty line, which a CSV reader drops.
    _write(names, rows)
    width_one_blank = len(names) == 1 and any(row == ("",) for row in rows)
    try:
        loaded = data.load_table(FILE.name)
    except ValueError:
        # The header is a GISTEMP title line, or holds a name the reader strips to nothing.
        assert (
            names == ["Land-Ocean: Global Means"]
            or width_one_blank
            or any(not name for name in names)
        ), (names, rows)
        return
    if width_one_blank:
        return
    assert (loaded.rows, loaded.coverage, loaded.columns_skipped) == (len(rows), "complete", 0)
    assert [column.name for column in loaded.columns] == names
    for at, column in enumerate(loaded.columns):
        written = [row[at] for row in rows]
        assert len(column.values) == len(column.text) == len(rows)
        assert column.kind in ("numeric", "boolean", "identifier", "text")
        assert column.missing == sum(value is None for value in column.values)
        # `blanked` counts the missing cells that held something.
        assert column.blanked == sum(
            value is None and bool(cell.strip())
            for cell, value in zip(written, column.values, strict=True)
        )
        # Outside a numeric or a date/time column a marker spelling is a value, so only a
        # blank cell is missing.
        plain = column.kind != "numeric" and not any(
            word in column.name.lower() for word in ("date", "time")
        )
        for cell, value, text in zip(written, column.values, column.text, strict=True):
            # A cell is missing in both views or in neither, a blank cell is always missing,
            # and a present cell keeps its source spelling, trimmed.
            assert (value is None) == (text is None)
            if not cell.strip():
                assert value is None
            elif plain:
                assert value is not None
            if text is not None:
                assert text == cell.strip()
            if column.kind == "numeric" and value is not None:
                assert isinstance(value, float) and math.isfinite(value)
            if column.kind == "boolean" and value is not None:
                assert isinstance(value, bool)


@given(
    st.lists(st.floats(allow_nan=False, allow_infinity=False), min_size=1, max_size=20),
    st.sampled_from(["value", "reading", "x"]),
)
def a_column_of_numbers_loads_as_those_numbers(numbers, name):
    _write([name], [(repr(number),) for number in numbers])
    (column,) = data.load_table(FILE.name).columns
    assert column.kind == "numeric"
    assert column.values == numbers


@given(
    st.lists(st.sampled_from(["a", "b", "value", "user_id"]), min_size=1, max_size=3, unique=True),
    st.lists(st.one_of(st.none(), st.integers(-1000, 1000)), min_size=1, max_size=8),
    st.sampled_from(["none", "snappy", "zstd", "gzip", "brotli"]),
)
def a_parquet_table_loads_unless_it_is_brotli(names, values, codec):
    FILE.write_bytes(_parquet(dict.fromkeys(names, values), codec))
    try:
        loaded = data.load_table(FILE.name)
    except ValueError as refusal:
        assert codec == "brotli" and "Brotli" in str(refusal), (codec, refusal)
        return
    assert codec != "brotli"
    assert (loaded.rows, [column.name for column in loaded.columns]) == (len(values), names)
    for column in loaded.columns:
        assert column.missing == values.count(None)


@given(st.lists(_name, min_size=1, max_size=4, unique=True), st.integers(1, 6), _cell)
def a_row_of_another_width_is_refused(names, width, cell):
    if width == len(names) or not all(name.strip() for name in names):
        return
    # A lone empty cell is written as an empty line, which a CSV reader drops.
    _write(names, [(cell or "x",) * width])
    try:
        data.load_table(FILE.name)
    except ValueError:
        return
    raise AssertionError((names, width))


@given(st.integers())
def _no_integer_is_seven(number):
    assert number != 7


def a_false_property_is_counted_as_a_failure():
    """`holds` itself: a property with a counterexample must fail the suite."""
    import _check

    before = _check.failed
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        verdict = holds(example(7)(_no_integer_is_seven))
    counted, _check.failed = _check.failed - before, before
    check("a false property is counted as a failure", (verdict, counted), (False, 1))


a_false_property_is_counted_as_a_failure()
holds(any_file_is_loaded_or_refused, examples=300)
holds(a_written_table_is_the_table_loaded, examples=300)
holds(a_column_of_numbers_loads_as_those_numbers, examples=200)
holds(a_parquet_table_loads_unless_it_is_brotli)
holds(a_row_of_another_width_is_refused)
raise SystemExit(summary())
