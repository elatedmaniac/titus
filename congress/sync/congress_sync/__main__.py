"""congress-sync: run each job at its slot, catching up on start, with backoff after a
failure; serve /metrics and /healthz for Prometheus and the container healthcheck.

A job is due when no successful ('ok' or 'unchanged') load has finished since its most
recent slot. State lives in congress.loads, so a restart neither skips nor repeats work.
"""

from __future__ import annotations

import datetime as dt
import http.server
import logging
import os
import sys
import threading
import time

import httpx

from . import db, graph, jobs

log = logging.getLogger("congress-sync")
BACKOFF = (900, 1800, 3600, 7200, 21600)  # after 1, 2, 3, 4, 5+ consecutive failures
METRICS: dict[str, float] = {}
HEALTH = {"ok": False}
LOCK = threading.Lock()


def _set(name: str, value: float) -> None:
    with LOCK:
        METRICS[name] = value


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/healthz":
            code, body = (200, b"ok\n") if HEALTH["ok"] else (503, b"starting\n")
        elif self.path == "/metrics":
            with LOCK:
                body = "".join(f"{k} {v}\n" for k, v in sorted(METRICS.items())).encode()
            code = 200
        else:
            code, body = 404, b""
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def _history(conn, job: str) -> tuple[dt.datetime | None, int, dt.datetime | None]:
    """(last success, consecutive failures, last attempt) for a job."""
    rows = conn.execute(
        "SELECT status, finished_at FROM congress.loads WHERE job = %s AND finished_at IS NOT NULL "
        "ORDER BY load_id DESC LIMIT 20",
        (job,),
    ).fetchall()
    conn.commit()
    ok = next((f for s, f in rows if s in ("ok", "unchanged")), None)
    fails = 0
    for s, _ in rows:
        if s in ("ok", "unchanged"):
            break
        fails += 1
    return ok, fails, rows[0][1] if rows else None


def due(job: jobs.Job, now: dt.datetime, last_ok, fails: int, last_try) -> bool:
    if job.once and last_ok is not None:
        return False
    if last_ok is not None and last_ok >= job.slot(now):
        return False
    if fails and last_try is not None:
        wait = BACKOFF[min(fails, len(BACKOFF)) - 1]
        return (now - last_try).total_seconds() >= wait
    return True


def _record(job: str, result: db.Result, ok_at: float | None) -> None:
    labels = f'{{job="{job}"}}'
    if ok_at:
        _set(f"congress_sync_last_success_timestamp_seconds{labels}", ok_at)
    _set(f"congress_sync_rows_changed{labels}", result.rows_changed)
    if result.status == "refused":
        key = f"congress_sync_refused_total{labels}"
        with LOCK:
            METRICS[key] = METRICS.get(key, 0) + 1


def tick(conn, client: httpx.Client, now: dt.datetime) -> list[tuple[str, db.Result]]:
    ran = []
    for job in jobs.JOBS:
        last_ok, fails, last_try = _history(conn, job.name)
        if last_ok:
            _set(
                f'congress_sync_last_success_timestamp_seconds{{job="{job.name}"}}',
                last_ok.timestamp(),
            )
        if not due(job, now, last_ok, fails, last_try):
            continue
        started = dt.datetime.now(dt.UTC)
        try:
            result = job.run(conn, client, now.date())
        except Exception as exc:  # noqa: BLE001 - any job failure is a failed load, backed off; the loop goes on
            if not isinstance(exc, (httpx.HTTPError, ValueError)):
                log.exception("job %s raised", job.name)
            conn.rollback()
            result = db.Result("failed", reason=f"{type(exc).__name__}: {exc}")
        # The scheduler reads a job's own row: a job made of several loads ('votes:H119', ...)
        # gets a summary row, or it would never look done and would re-run every minute.
        own = conn.execute(
            "SELECT 1 FROM congress.loads WHERE job = %s AND started_at >= %s", (job.name, started)
        ).fetchone()
        conn.commit()
        if not own:
            db.finish(conn, db.begin(conn, job.name, job.source, ""), result)
        log.info("job %s status=%s rows_in=%d changed=%d %s", job.name, result.status,
                 result.rows_in, result.rows_changed, result.reason)  # fmt: skip
        _record(job.name, result, time.time() if result.status in ("ok", "unchanged") else None)
        ran.append((job.name, result))
    return ran


def graph_tick(conn, driver, force: bool = False) -> None:
    """Rebuild the graph when a load has changed rows since its generation was built."""
    with driver.session() as s:
        gen, built_from = graph.live(s)
    _set("congress_graph_generation", gen)
    latest = graph.latest_change(conn)
    _set("congress_graph_behind", int(latest > built_from))
    if latest <= built_from and not force:
        return
    load_id = db.begin(conn, "graph", "congress-graph", "")
    started = time.time()
    try:
        got = graph.rebuild(conn, driver, latest, gen=load_id)
        result = db.Result("ok", sum(got.values()), sum(got.values()))
        log.info(
            "graph generation %d (store load %d) built in %.0f s: %s",
            load_id,
            latest,
            time.time() - started,
            got,
        )
        _set("congress_graph_generation", load_id)
        _set("congress_graph_behind", 0)
    except graph.Refused as exc:
        result = db.Result("refused", reason=str(exc))
    except Exception as exc:  # noqa: BLE001 - the old generation keeps serving
        log.exception("graph rebuild failed")
        result = db.Result("failed", reason=f"{type(exc).__name__}: {exc}")
    conn.rollback()
    db.finish(conn, load_id, result)
    _record("graph", result, time.time() if result.status == "ok" else None)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s | %(message)s"
    )
    url = db.verified(os.environ["CONGRESS_DB_URL"])
    server = http.server.ThreadingHTTPServer(
        ("0.0.0.0", int(os.environ.get("PORT", "8120"))),  # noqa: S104 - inside the container
        Handler,
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # Every URL this client fetches is a constant or table in this package (public government and
    # academic data hosts); several of them redirect to a file host.
    # nosemgrep: project.python.httpx-follow-redirects
    client = httpx.Client(timeout=120, follow_redirects=True,
                          headers={"User-Agent": "titus-congress-sync/1"})  # fmt: skip
    once = "--once" in sys.argv
    # One-off: rebuild the graph from the store as it is (after a change to the projection).
    rebuild_only = "--rebuild-graph" in sys.argv
    driver = None
    if os.environ.get("CONGRESS_GRAPH_URL"):
        # Refuses at start a URL that would not verify the server (docs/encryption.md).
        driver = graph.connect(
            os.environ["CONGRESS_GRAPH_URL"],
            os.environ["CONGRESS_GRAPH_PASSWORD"],
            os.environ.get("CONGRESS_GRAPH_CA", "/certs/ca.crt"),
        )
    while True:
        try:
            with db.connect(url) as conn:
                db.ensure_schema(conn)
                # A run the process died in (an OOM kill, a restart) is not still running.
                conn.execute(
                    "UPDATE congress.loads SET status = 'failed', finished_at = now(), "
                    "reason = 'interrupted: the process stopped during this run' WHERE status = 'running'"
                )
                conn.commit()
                HEALTH["ok"] = True
                if rebuild_only:
                    graph_tick(conn, driver, force=True)
                    return 0
                while True:
                    tick(conn, client, dt.datetime.now(dt.UTC))
                    if driver is not None:
                        graph_tick(conn, driver)
                    _set("congress_sync_up", 1)
                    if once:
                        return 0
                    time.sleep(60)
        except Exception:
            HEALTH["ok"] = False
            _set("congress_sync_up", 0)
            log.exception("sync loop failed; reconnecting in 60 s")
            if once:
                return 1
            time.sleep(60)


if __name__ == "__main__":
    raise SystemExit(main())
