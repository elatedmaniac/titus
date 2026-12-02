"""dataset_query: one read-only SQL statement over a session's own files, run by DuckDB.

The engine runs in a child process, for the reasons session_parquet gives: a reader that
ends the process on a malformed file must end the child, not the session's worker, and an
overrunning statement can be stopped. The child's engine can open only the files the caller
lists (`allowed_paths`), with every other file system and network operation off and the
configuration locked, so a statement cannot reach past them whatever it says.

The caller lists the regular top-level files of the working directory that the statement
names, and of those only the Parquet files session_parquet accepts (no Brotli: the decoder
bundled in the duckdb wheel is the one docs/linting.md, "Dependencies", describes).

Run as a script this is the child: the request is JSON on standard input, the report JSON
on standard output.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import signal
import subprocess  # noqa: S404 - argv is this file, no shell
import sys

import session_parquet

SQL_MAX = 8000
ROWS_IN_REPLY = 50
ROWS_MAX = 200
CELL_CHARS = 200
REPLY_CHARS = 10_000
MESSAGE_CHARS = 800
FILES_MAX = 64
SECONDS = 90.0
THREADS = 2
MEMORY = "1GB"
SAVED = {".parquet", ".csv"}
ONE = "Send one SELECT statement (DESCRIBE and SUMMARIZE count); nothing that writes or sets."
# The child's argv. A test replaces it with a command that dies or hangs.
CHILD = [sys.executable, "-I", __file__]


def _rejected(message) -> dict:
    return {"status": "rejected", "message": " ".join(str(message).split())[:MESSAGE_CHARS]}


def _cell(value):
    """A result value as JSON: numbers a reader can hold exactly stay numbers, text is cut."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int) and abs(value) < 2**53:
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    text = str(value)
    return text if len(text) <= CELL_CHARS else text[:CELL_CHARS] + "…"


def _literal(names) -> str:
    return "[" + ", ".join("'" + name.replace("'", "''") + "'" for name in names) + "]"


def _child() -> int:
    import duckdb

    asked = json.load(sys.stdin)
    sql, limit, save = asked["sql"], asked["limit"], asked["save"]
    con = duckdb.connect(":memory:")
    for setting in (
        f"SET threads={THREADS}",
        f"SET memory_limit='{MEMORY}'",
        # Nothing spills: the session directory is the worker's memory-backed file system.
        "SET temp_directory=''",
        "SET max_temp_directory_size='0KB'",
        "SET autoinstall_known_extensions=false",
        "SET autoload_known_extensions=false",
        "SET allow_community_extensions=false",
        f"SET allowed_paths={_literal([*asked['files'], *([save] if save else [])])}",
        "SET enable_external_access=false",
        "SET lock_configuration=true",
    ):
        con.execute(setting)
    try:
        statements = con.extract_statements(sql)
        if len(statements) != 1 or statements[0].type != duckdb.StatementType.SELECT:
            report = _rejected(ONE)
        elif save:
            answer = con.sql(sql)
            if save.endswith(".parquet"):
                answer.write_parquet(save, compression="zstd")
                counted = "SELECT count(*) FROM read_parquet(?)"
            else:
                answer.write_csv(save, header=True)
                counted = "SELECT count(*) FROM read_csv(?, header=true)"
            columns, types = answer.columns, answer.types
            rows = answer.limit(limit + 1).fetchall()
            report = {"saved_rows": con.execute(counted, [save]).fetchone()[0]}
        else:
            cursor = con.execute(sql)
            columns = [column[0] for column in cursor.description]
            types = [column[1] for column in cursor.description]
            rows = cursor.fetchmany(limit + 1)
            report = {}
    except duckdb.Error as error:
        report = _rejected(f"{type(error).__name__}: {error}")
    if "message" not in report:
        report = {
            "status": "queried",
            "columns": [
                {"name": name, "type": str(kind)} for name, kind in zip(columns, types, strict=True)
            ],
            "rows": [[_cell(value) for value in row] for row in rows[:limit]],
            "more_rows": len(rows) > limit,
            "engine": f"duckdb {duckdb.__version__}",
            **report,
        }
        while len(json.dumps(report)) > REPLY_CHARS and report["rows"]:
            report["rows"].pop()
            report["more_rows"] = True
        report["rows_returned"] = len(report["rows"])
    json.dump(report, sys.stdout)
    return 0


def _named(sql: str):
    """The session files `sql` names that the engine may open, and why any other it names
    may not: `(names, {name: reason})`."""
    names, refused = [], {}
    for entry in sorted(os.scandir("."), key=lambda e: e.name):
        name = entry.name
        if name.startswith(".") or name not in sql or not entry.is_file(follow_symlinks=False):
            continue
        with Path(name).open("rb") as stream:
            parquet = stream.read(4) == b"PAR1"
        try:
            if parquet:
                # Footer and codecs only (no row count is below -1): the engine's own reader
                # decodes the pages, in the child.
                session_parquet.facts(name, max_rows=-1)
        except ValueError as error:
            refused[name] = str(error)
            continue
        names.append(name)
    return names[:FILES_MAX], refused


def query(sql: str, *, limit: int = ROWS_IN_REPLY, save_as: str | None = None) -> dict:
    """Run `sql` and return its first `limit` rows; with `save_as`, also write the whole
    answer to that new session file (`.parquet` or `.csv`). A statement that is refused or
    fails is `{"status": "rejected", "message": ...}`, never an exception."""
    if not isinstance(sql, str) or not sql.strip() or len(sql) > SQL_MAX:
        return _rejected(f"SQL must be text of at most {SQL_MAX} characters. " + ONE)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        return _rejected("limit must be a whole number of rows, 1 or more.")
    if save_as is not None and (
        not isinstance(save_as, str)
        or len(save_as) > 255
        or Path(save_as).name != save_as
        or save_as.startswith(".")
        or Path(save_as).suffix not in SAVED
        or os.path.lexists(save_as)
    ):
        return _rejected(
            "save_as must be a new session filename ending .parquet or .csv, without "
            "directories; an existing file is never replaced."
        )
    files, refused = _named(sql)
    part = f".query-{os.urandom(8).hex()}{Path(save_as).suffix}" if save_as else None
    asked = {"sql": sql, "limit": min(limit, ROWS_MAX), "files": files, "save": part}
    try:
        done = subprocess.run(  # noqa: S603
            CHILD,
            input=json.dumps(asked).encode(),
            capture_output=True,
            check=False,
            timeout=SECONDS,
        )
        if done.returncode < 0:
            return _rejected(
                f"The engine stopped (signal {signal.Signals(-done.returncode).name}); the "
                "statement or a file it reads is more than it can handle."
            )
        try:
            report = json.loads(done.stdout)
        except ValueError:
            return _rejected(f"The engine reported nothing (exit {done.returncode}).")
        if report.get("status") == "rejected":
            # The engine says only that it may not open the file; say why.
            if refused:
                name, reason = next(iter(refused.items()))
                return _rejected(f"{name}: {reason}")
            return report
        if part:
            Path(part).replace(save_as)
            report["saved"] = {"filename": save_as, "rows": report.pop("saved_rows")}
        return report
    except subprocess.TimeoutExpired:
        return _rejected(
            f"The statement ran longer than {SECONDS:g} seconds and was stopped; "
            "aggregate or filter earlier."
        )
    finally:
        if part:
            Path(part).unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(_child())
