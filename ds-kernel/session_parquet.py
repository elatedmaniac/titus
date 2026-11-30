"""Parquet, decoded in a child process.

Arrow's Parquet reader ends the process on some malformed files: it throws a C++ exception
that nothing converts to a Python one (a footer naming an unknown compression codec is one
case), and the interpreter aborts. A file a person uploads must be refused, not end their
session's worker, so no Parquet byte is parsed in the caller's process. The child opens the
file, refuses Brotli, decodes it and writes Arrow record batches to its standard output; the
caller reads those. A child that dies is a refusal like any other.

Run as a script this is the child: `session_parquet.py rows|facts PATH [MAX_ROWS]`.
"""

from __future__ import annotations

import json
import signal
import subprocess  # noqa: S404 - argv is this file and a path, no shell
import sys

REFUSED = 3  # the child read the file and will not decode it; its stderr says why
UNREADABLE = 4  # the reader raised a Python exception; its stderr names it
# The child's argv up to the mode. A test replaces it with a command that dies.
CHILD = [sys.executable, "-I", __file__]


def _opened(path):
    """The file, once its footer has been read and found free of Brotli.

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
                print(
                    "Brotli-compressed Parquet is refused; rewrite it with zstd or snappy.",
                    file=sys.stderr,
                )
                raise SystemExit(REFUSED)
    return table


def _child(mode: str, path: str, max_rows: int | None) -> int:
    import pyarrow as pa

    try:
        table = _opened(path)
        if mode == "facts":
            meta = table.metadata
            # Decoding is the proof the caller's own reader will survive the file; a file
            # the caller is about to refuse for its size is not worth decoding.
            if max_rows is None or meta.num_rows <= max_rows:
                for _ in table.iter_batches(batch_size=4096):
                    pass
            json.dump({"rows": meta.num_rows, "geo": b"geo" in (meta.metadata or {})}, sys.stdout)
            return 0
        with pa.ipc.new_stream(sys.stdout.buffer, table.schema_arrow) as sink:
            for batch in table.iter_batches(batch_size=256):
                sink.write_batch(batch)
    except BrokenPipeError:
        return 0  # the caller stopped reading: it has the rows it wanted
    except Exception as error:  # noqa: BLE001 - every reader error is one refusal
        print(f"{type(error).__name__}: {str(error)[:200]}", file=sys.stderr)
        return UNREADABLE
    return 0


def _refusal(code: int, said: bytes) -> ValueError:
    text = said.decode("utf-8", "replace").strip()
    if code == REFUSED and text:
        return ValueError(text.splitlines()[-1])
    if code == UNREADABLE and text:
        return ValueError(f"Unreadable Parquet file ({text.splitlines()[-1]}).")
    how = f"signal {signal.Signals(-code).name}" if code < 0 else f"exit {code}"
    return ValueError(f"Unreadable Parquet file: its reader stopped ({how}).")


def rows(path):
    """Yield the column names, then each row as a tuple, refusing with ValueError."""
    import pyarrow as pa

    child = subprocess.Popen(  # noqa: S603
        [*CHILD, "rows", str(path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        try:
            reader = pa.ipc.open_stream(child.stdout)
            names = reader.schema.names
        except (pa.ArrowException, OSError):
            raise _refusal(child.wait(), child.stderr.read()) from None
        yield names
        try:
            for batch in reader:
                yield from zip(*(column.to_pylist() for column in batch.columns), strict=True)
        except (pa.ArrowException, OSError):
            raise _refusal(child.wait(), child.stderr.read()) from None
        # A stream cut at a batch boundary reads as a clean end: the exit status decides.
        if code := child.wait():
            raise _refusal(code, child.stderr.read())
    finally:
        if child.poll() is None:
            child.kill()
        child.stdout.close()
        child.stderr.close()
        child.wait()


def facts(path, *, max_rows: int | None = None) -> dict:
    """`{"rows": n, "geo": bool}` for a file a reader in this process can then open: the
    child has decoded all of it, unless it holds more than `max_rows` rows."""
    argv = [*CHILD, "facts", str(path), *([str(max_rows)] if max_rows is not None else [])]
    done = subprocess.run(argv, capture_output=True, check=False)  # noqa: S603
    if done.returncode:
        raise _refusal(done.returncode, done.stderr)
    try:
        return json.loads(done.stdout)
    except ValueError:
        raise ValueError("Unreadable Parquet file: its reader reported nothing.") from None


if __name__ == "__main__":
    sys.exit(_child(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else None))
