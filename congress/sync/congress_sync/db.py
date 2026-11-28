"""Loading into the store: one transaction per load. Rows are copied into temporary tables
shaped like the live ones, the gates run against both, and only then are the live tables
changed (upsert, then delete what the source no longer has). A refused or failed load rolls
back whole, so readers never see a partial load.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
from pathlib import Path
from typing import Any
from collections.abc import Callable, Iterable

import psycopg
from psycopg import sql

log = logging.getLogger("congress-sync.db")
SCHEMA = Path(__file__).resolve().parent.parent / "schema.sql"
SHRINK = 0.02  # a load may remove at most 2% of what the source had


class Refused(Exception):
    """A validation gate refused the load; the previous data stays."""


@dataclasses.dataclass(frozen=True)
class Spec:
    """How a table is replaced. `owned`: rows carry source_id, and the source's rows that are
    missing from the load are deleted (unless keep_missing). `parent`: a child table without
    source_id, replaced wholesale for the parent keys in the load."""

    table: str
    parent: tuple[str, str] | None = None  # (parent table, key column)
    keep_missing: bool = False
    preserve: tuple[str, ...] = ()  # columns an update never overwrites (seen_first)
    touch: tuple[str, ...] = ()  # columns updated without counting as a change (seen_last)
    # ((column, value), ...): the load replaces only this slice; a str value ending in '%'
    # is a LIKE prefix ('h119-%': the House roll calls of the 119th).
    scope: tuple[tuple[str, Any], ...] = ()
    shrink: float = SHRINK  # the largest fraction of the slice a load may remove


@dataclasses.dataclass
class Result:
    status: str
    rows_in: int = 0
    rows_changed: int = 0
    reason: str = ""


def connect(url: str) -> psycopg.Connection:
    return psycopg.connect(url, autocommit=False)


def verified(url: str) -> str:
    """`url`, if it makes the client check the server's certificate and name against a CA
    (docs/encryption.md). libpq's default encrypts when it can and verifies nothing, so the
    service refuses a URL that does not say `sslmode=verify-full` with an `sslrootcert`."""
    asked = psycopg.conninfo.conninfo_to_dict(url)
    if asked.get("sslmode") != "verify-full" or not asked.get("sslrootcert"):
        raise ValueError("the database URL must set sslmode=verify-full and sslrootcert")
    return url


def ensure_schema(conn: psycopg.Connection) -> None:
    with conn.transaction():
        conn.execute(SCHEMA.read_text())


def checksum(parts: Iterable[bytes]) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(hashlib.sha256(p).digest())
    return h.hexdigest()


def last_checksum(conn: psycopg.Connection, job: str) -> str:
    row = conn.execute(
        "SELECT checksum FROM congress.loads WHERE job = %s AND status IN ('ok', 'unchanged') "
        "ORDER BY load_id DESC LIMIT 1",
        (job,),
    ).fetchone()
    conn.commit()
    return row[0] if row else ""


def _columns(conn, table: str) -> tuple[list[str], list[str]]:
    cols = [r[0] for r in conn.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'congress' "
        "AND table_name = %s ORDER BY ordinal_position", (table,)).fetchall()]  # fmt: skip
    pk = [r[0] for r in conn.execute(
        "SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid "
        "AND a.attnum = ANY(i.indkey) WHERE i.indrelid = %s::regclass AND i.indisprimary",
        (f"congress.{table}",)).fetchall()]  # fmt: skip
    if not cols or not pk:
        raise RuntimeError(f"unknown table congress.{table}")
    return cols, pk


def staged(table: str) -> sql.Identifier:
    return sql.Identifier(f"s_{table}")


def _stage(conn, spec: Spec, rows: list[dict], load_id: int, source_id: str) -> None:
    cols, _ = _columns(conn, spec.table)
    conn.execute(sql.SQL("CREATE TEMP TABLE {} (LIKE {} INCLUDING DEFAULTS) ON COMMIT DROP").format(
        staged(spec.table), sql.Identifier("congress", spec.table)))  # fmt: skip
    if not rows:
        return
    extra = {"load_id": load_id, "source_id": source_id}
    use = [c for c in cols if c in extra or c in rows[0]]
    with conn.cursor().copy(sql.SQL("COPY {} ({}) FROM STDIN").format(
            staged(spec.table), sql.SQL(", ").join(map(sql.Identifier, use)))) as copy:  # fmt: skip
        for r in rows:
            copy.write_row([extra[c] if c in extra and c not in r else r.get(c) for c in use])


def _count(conn, query: sql.Composable, args=()) -> int:
    return conn.execute(query, args).fetchone()[0]


def _where(
    spec: Spec, source_id: str, cols: list[str], alias: str = ""
) -> tuple[sql.Composable, tuple]:
    """The live rows this load replaces: the source's own, within the spec's scope."""
    parts, args = [], []
    col = (lambda c: sql.SQL(alias + ".") + sql.Identifier(c)) if alias else sql.Identifier  # noqa: E731
    if "source_id" in cols:
        parts.append(sql.SQL("{} = %s").format(col("source_id")))
        args.append(source_id)
    for column, value in spec.scope:
        op = "LIKE" if isinstance(value, str) and value.endswith("%") else "="
        parts.append(sql.SQL("{} " + op + " %s").format(col(column)))
        args.append(value)
    if not parts:
        return sql.SQL(""), ()
    return sql.SQL(" WHERE ") + sql.SQL(" AND ").join(parts), tuple(args)


def _shrink_gate(conn, spec: Spec, source_id: str, cols: list[str]) -> None:
    live = sql.Identifier("congress", spec.table)
    where, args = _where(spec, source_id, cols)
    before = _count(conn, sql.SQL("SELECT count(*) FROM {}").format(live) + where, args)
    after = _count(conn, sql.SQL("SELECT count(*) FROM {}").format(staged(spec.table)))
    if before and after < before * (1 - spec.shrink):
        raise Refused(f"{spec.table} would shrink from {before} to {after} rows")


def _swap(conn, spec: Spec, source_id: str) -> int:
    cols, pk = _columns(conn, spec.table)
    live, s = sql.Identifier("congress", spec.table), staged(spec.table)
    ident = lambda names: sql.SQL(", ").join(map(sql.Identifier, names))  # noqa: E731
    if spec.scope and "source_id" not in cols:
        # A slice without provenance columns (vote): replace the slice wholesale.
        where, args = _where(spec, source_id, cols)
        diff = sql.SQL(
            "SELECT count(*) FROM ((SELECT {c} FROM {s} EXCEPT SELECT {c} FROM {live}{w}) UNION ALL "
            "(SELECT {c} FROM {live}{w} EXCEPT SELECT {c} FROM {s})) d"
        ).format(c=ident(cols), s=s, live=live, w=where)
        changed = _count(conn, diff, args + args)
        conn.execute(sql.SQL("DELETE FROM {}").format(live) + where, args)
        conn.execute(
            sql.SQL("INSERT INTO {} ({}) SELECT {} FROM {}").format(
                live, ident(cols), ident(cols), s
            )
        )
        return changed
    if spec.parent:
        ptable, key = spec.parent
        diff = sql.SQL(
            "SELECT count(*) FROM ((SELECT {c} FROM {s} EXCEPT SELECT {c} FROM {live} WHERE {k} IN "
            "(SELECT {k} FROM {ps})) UNION ALL (SELECT {c} FROM {live} WHERE {k} IN (SELECT {k} FROM {ps}) "
            "EXCEPT SELECT {c} FROM {s})) d"
        ).format(c=ident(cols), s=s, live=live, k=sql.Identifier(key), ps=staged(ptable))
        changed = _count(conn, diff)
        conn.execute(sql.SQL("DELETE FROM {} WHERE {} IN (SELECT {} FROM {})").format(
            live, sql.Identifier(key), sql.Identifier(key), staged(ptable)))  # fmt: skip
        conn.execute(sql.SQL("INSERT INTO {} ({}) SELECT {} FROM {} ON CONFLICT DO NOTHING").format(
            live, ident(cols), ident(cols), s))  # fmt: skip
        return changed
    compare = [c for c in cols if c not in pk and c not in ("load_id", *spec.preserve, *spec.touch)]
    update = [c for c in cols if c not in pk and c not in spec.preserve and c not in spec.touch]
    upsert = sql.SQL(
        "INSERT INTO {live} AS t ({c}) SELECT {c} FROM {s} ON CONFLICT ({pk}) DO "
    ).format(live=live, c=ident(cols), s=s, pk=ident(pk))
    if update:
        upsert += sql.SQL("UPDATE SET {sets} WHERE ({old}) IS DISTINCT FROM ({new})").format(
            sets=sql.SQL(", ").join(sql.SQL("{0} = EXCLUDED.{0}").format(sql.Identifier(c)) for c in update),
            old=sql.SQL(", ").join(sql.SQL("t.{}").format(sql.Identifier(c)) for c in compare or pk),
            new=sql.SQL(", ").join(sql.SQL("EXCLUDED.{}").format(sql.Identifier(c)) for c in compare or pk),
        )  # fmt: skip
    else:
        upsert += sql.SQL("NOTHING")
    changed = conn.execute(upsert).rowcount
    if spec.touch:
        conn.execute(sql.SQL("UPDATE {live} t SET {sets} FROM {s} WHERE {match}").format(
            live=live, s=s,
            sets=sql.SQL(", ").join(sql.SQL("{0} = {1}.{0}").format(sql.Identifier(c), s) for c in spec.touch),
            match=sql.SQL(" AND ").join(sql.SQL("t.{0} = {1}.{0}").format(sql.Identifier(c), s) for c in pk),
        ))  # fmt: skip
    if not spec.keep_missing and "source_id" in cols:
        where, args = _where(spec, source_id, cols, "t")
        changed += conn.execute(sql.SQL("DELETE FROM {live} t").format(live=live) + where + sql.SQL(
            " AND NOT EXISTS (SELECT 1 FROM {s} WHERE {match})").format(
            s=s, match=sql.SQL(" AND ").join(sql.SQL("t.{0} = {1}.{0}").format(sql.Identifier(c), s) for c in pk),
        ), args).rowcount  # fmt: skip
    return changed


def begin(conn, job: str, source_id: str, digest: str) -> int:
    load_id = conn.execute(
        "INSERT INTO congress.loads (job, source_id, checksum) VALUES (%s, %s, %s) RETURNING load_id",
        (job, source_id, digest),
    ).fetchone()[0]
    conn.commit()
    return load_id


def finish(conn, load_id: int, result: Result) -> None:
    conn.execute(
        "UPDATE congress.loads SET finished_at = now(), status = %s, rows_in = %s, rows_changed = %s, "
        "reason = %s WHERE load_id = %s",
        (result.status, result.rows_in, result.rows_changed, result.reason[:2000], load_id),
    )
    conn.commit()


def load(
    conn: psycopg.Connection,
    *,
    job: str,
    source_id: str,
    digest: str,
    specs: list[Spec],
    tables: dict[str, list[dict]],
    unmatched: list[dict[str, Any]] = (),
    gates: list[Callable[[psycopg.Connection], None]] = (),
) -> Result:
    """Stage, gate and swap `tables` (in `specs` order) as one load of `source_id`."""
    if digest and digest == last_checksum(conn, job):
        load_id = begin(conn, job, source_id, digest)
        result = Result("unchanged")
        finish(conn, load_id, result)
        return result
    load_id = begin(conn, job, source_id, digest)
    rows_in = sum(len(tables.get(s.table, [])) for s in specs)
    try:
        with conn.transaction():
            for spec in specs:
                _stage(conn, spec, tables.get(spec.table, []), load_id, source_id)
            for spec in specs:
                # A child table shrinks with its parent, whose own gate covers it.
                if not spec.keep_missing and not spec.parent:
                    _shrink_gate(conn, spec, source_id, _columns(conn, spec.table)[0])
            for gate in gates:
                gate(conn)
            changed = sum(_swap(conn, spec, source_id) for spec in specs)
            if unmatched:
                with conn.cursor().copy(
                    "COPY congress.unmatched (load_id, kind, raw, reason) FROM STDIN"
                ) as copy:
                    for u in unmatched:
                        copy.write_row(
                            [load_id, job, psycopg.types.json.Jsonb(u), u.get("reason", "no match")]
                        )
        result = Result("ok", rows_in, changed)
    except Refused as exc:
        conn.rollback()
        result = Result("refused", rows_in, 0, str(exc))
    except Exception as exc:
        conn.rollback()
        log.exception("load %s failed", job)
        result = Result("failed", rows_in, 0, f"{type(exc).__name__}: {exc}")
    finish(conn, load_id, result)
    return result
