"""Malware hash gate: verdicts, the lookup-only client, cache, quota ledger and pipeline gate.

No real VirusTotal call is made: every lookup goes through httpx.MockTransport. Content
hashes are computed in code (never written as literals).
"""

from _check import check_true, summary  # noqa: E402

import asyncio
import hashlib
import inspect
import stat
import tempfile
import time
from pathlib import Path
from unittest.mock import Mock, patch

import httpx

from app import scanner
from app.config import settings
from app.job_authority import JobCancelled, admission
from app.jobs import IngestPipeline
from app.registry import Registry
from app.schemas import IngestOptions


def ok(condition, label):
    return check_true(label, condition)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def report(stats=None, date=1_700_000_000):
    return {"data": {"attributes": {"last_analysis_stats": stats, "last_analysis_date": date}}}


CLEAN = {"malicious": 0, "suspicious": 0, "harmless": 10, "undetected": 50}
DIRTY = {"malicious": 7, "suspicious": 1, "harmless": 2, "undetected": 40}
SUSPECT = {"malicious": 0, "suspicious": 2, "harmless": 10, "undetected": 40}
UNSUPPORTED = {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0}


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


# ── 1. parse_verdict truth table ─────────────────────────────────────────────
ok(scanner.parse_verdict(200, report(CLEAN)).verdict == "clean", "clean")
dirty = scanner.parse_verdict(200, report(DIRTY))
ok(dirty.verdict == "malicious" and dirty.malicious == 7 and dirty.engines == 50, "malicious")
ok(scanner.parse_verdict(200, report(SUSPECT)).verdict == "suspicious", "suspicious")
ok(scanner.parse_verdict(200, report(UNSUPPORTED)).verdict == "unknown", "too few engines")
ok(scanner.parse_verdict(404, None).verdict == "unknown", "404 is unknown")
ok(dirty.last_analysis_date.startswith("2023-11-14"), "analysis date rendered")
for status, error in (
    (401, scanner.CredentialError),
    (403, scanner.CredentialError),
    (429, scanner.QuotaError),
    (500, scanner.TransientError),
    (503, scanner.TransientError),
):
    try:
        scanner.parse_verdict(status, None)
    except error:
        ok(True, f"{status} raises {error.__name__}")
    else:
        raise AssertionError(f"{status} mapped to a verdict")
for body in ({}, {"data": None}, report({"malicious": -1}), report("nope"), []):
    try:
        scanner.parse_verdict(200, body)
    except scanner.TransientError:
        ok(True, "unreadable report is transient, never clean")
    else:
        raise AssertionError(f"unreadable body {body!r} produced a verdict")
with patch.object(settings, "vt_malicious_threshold", 8):
    ok(scanner.parse_verdict(200, report(DIRTY)).verdict == "suspicious", "threshold honoured")

# ── 2. lookup-only client ────────────────────────────────────────────────────
source = inspect.getsource(scanner)
for forbidden in (".post(", ".put(", ".patch(", "upload_url", '/api/v3/files"', "multipart"):
    ok(forbidden not in source, f"scanner never uploads: {forbidden}")

with tempfile.TemporaryDirectory() as directory:
    keyfile = Path(directory) / "vt-key"
    keyfile.write_text("k" * 64 + "\n")
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=report(CLEAN))

    with patch.object(settings, "vt_api_key_file", keyfile):
        client = scanner.VTClient(httpx.MockTransport(handler))
        target = sha(b"client-check")
        ok(client.lookup(target).verdict == "clean", "client parses a report")
        request = seen[-1]
        ok(request.method == "GET", "GET only")
        ok(request.url.host == "www.virustotal.com", "fixed host")
        ok(request.url.path == f"/api/v3/files/{target}", "hash lookup path")
        ok(request.headers["x-apikey"] == "k" * 64, "key header, whitespace stripped")
        ok(request.content == b"", "no body is ever sent")
        for bad in ("A" * 64, target[:63], "../" + target, target + "\n"):
            try:
                client.lookup(bad)
            except ValueError:
                ok(True, "malformed hash refused before any request")
            else:
                raise AssertionError("malformed hash looked up")

        def broken(request):
            raise httpx.ConnectError("down")

        try:
            scanner.VTClient(httpx.MockTransport(broken)).lookup(target)
        except scanner.TransientError:
            ok(True, "transport failure is transient")
        try:
            scanner.VTClient(
                httpx.MockTransport(lambda r: httpx.Response(200, content=b"<html>"))
            ).lookup(target)
        except scanner.TransientError:
            ok(True, "non-JSON 200 is transient")
        keyfile.write_text("")
        try:
            client.lookup(target)
        except scanner.CredentialError:
            ok(True, "empty key file is a credential error")
        ok(not scanner.key_present(), "credential not ready")
    with patch.object(settings, "vt_api_key_file", Path(directory) / "missing"):
        ok(not scanner.key_present(), "missing key file is not ready")

# ── 3. verdict cache TTL ─────────────────────────────────────────────────────
with tempfile.TemporaryDirectory() as directory:
    clock = Clock(1_800_000_000.0)
    store = scanner.ScanStore(Path(directory) / "scan.db", clock)
    h = sha(b"ttl")
    store.store_verdict(h, scanner.Verdict("clean", harmless=60))
    ok(store.verdict(h).verdict == "clean", "fresh verdict cached")
    clock.now += settings.vt_ttl_clean_days * 86400 + 1
    ok(store.verdict(h) is None, "clean verdict expires")
    ok(store.verdict(h, fresh_only=False).verdict == "clean", "expired verdict still reportable")
    store.store_verdict(h, scanner.Verdict("unknown"))
    clock.now += settings.vt_ttl_unknown_hours * 3600 - 1
    ok(store.verdict(h) is not None, "unknown cached for its window")
    clock.now += 2
    ok(store.verdict(h) is None, "unknown re-checked after its window")
    store.store_verdict(h, scanner.Verdict("malicious", malicious=3))
    clock.now += 30 * 86400
    ok(store.verdict(h).verdict == "malicious", "malicious cached far longer")
    store.close()

# ── 4. quota ledger ──────────────────────────────────────────────────────────
with tempfile.TemporaryDirectory() as directory:
    path = Path(directory) / "scan.db"
    # Mid-day UTC so the daily window does not roll over during the test.
    clock = Clock(1_800_000_000.0 - (1_800_000_000 % 86400) + 43200)
    store = scanner.ScanStore(path, clock)
    with (
        patch.object(settings, "vt_per_minute", 4),
        patch.object(settings, "vt_per_day", 10),
        patch.object(settings, "vt_interactive_reserve", 3),
        patch.object(settings, "vt_backfill_daily_budget", 2),
    ):
        ok(all(store.quota_acquire(scanner.INTERACTIVE) for _ in range(4)), "4 per minute")
        ok(not store.quota_acquire(scanner.INTERACTIVE), "5th call within a minute refused")
        restarted = scanner.ScanStore(path, clock)
        ok(not restarted.quota_acquire(scanner.INTERACTIVE), "limit survives a restart")
        clock.now += 61
        ok(restarted.quota_acquire(scanner.FEED), "window reopens after a minute")
        ok(restarted.quota_acquire(scanner.FEED), "feed within shared budget")
        clock.now += 61
        ok(restarted.quota_acquire(scanner.BACKFILL), "backfill within its budget (7th today)")
        ok(not restarted.quota_acquire(scanner.FEED), "feeds stop at day minus reserve")
        ok(not restarted.quota_acquire(scanner.BACKFILL), "backfill stops with feeds")
        ok(restarted.quota_acquire(scanner.INTERACTIVE), "interactive uses the reserve")
        ok(restarted.quota_acquire(scanner.INTERACTIVE), "reserve slot 2")
        clock.now += 61
        ok(restarted.quota_acquire(scanner.INTERACTIVE), "reserve slot 3: day full")
        ok(not restarted.quota_acquire(scanner.INTERACTIVE), "daily cap refuses everything")
        ok(restarted.usage()["day"] == 10, "ledger counts every reservation")
        ok(restarted.next_window() > 3600 - 1, "next window waits for UTC midnight")
        clock.now += 86400
        restarted.cooldown(60)
        ok(not restarted.quota_acquire(scanner.INTERACTIVE), "429 cooldown closes the window")
        clock.now += 61
        ok(restarted.quota_acquire(scanner.INTERACTIVE), "cooldown expires")
        restarted.record_status(429)
        ok(
            restarted._conn.execute(
                "SELECT status FROM vt_requests ORDER BY rowid DESC"
            ).fetchone()[0]
            == 429,
            "a 429 stays in the ledger",
        )
        restarted.close()
    store.close()


# ── 5. the gate in an ingest pipeline ────────────────────────────────────────
def manifest_origin():
    return admission.set({"actor": "max@x.io", "public": True, "authorized_ns": time.time_ns()})


async def gate_suite():
    directory = tempfile.mkdtemp()
    root = Path(directory)
    keyfile = root / "vt-key"
    keyfile.write_text("k" * 64)
    verdicts = {}
    calls = []

    def handler(request):
        digest = request.url.path.rsplit("/", 1)[-1]
        calls.append(digest)
        answer = verdicts.get(digest, (404, None))
        if isinstance(answer, Exception):
            raise answer
        code, stats = answer
        return httpx.Response(code, json=report(stats) if stats else {"error": {}})

    clock = Clock(time.time())
    store = scanner.ScanStore(root / "scan.db", clock)
    service = scanner.ScanService(store, scanner.VTClient(httpx.MockTransport(handler)))
    registry = Registry(root / "public")
    vectors = Mock(collection="research-docs")
    vectors.count_chunks.return_value = 0
    pipeline = IngestPipeline(Mock(), Mock(), vectors, registry)
    previous = scanner.SERVICE
    scanner.SERVICE = service
    try:
        with (
            patch.object(settings, "vt_scanning", "enforce"),
            patch.object(settings, "vt_api_key_file", keyfile),
            patch.object(settings, "workers", 0),
            patch.object(settings, "data_dir", root / "public"),
            patch.object(settings, "public_corpus_owner", "max@x.io"),
        ):
            await pipeline.start()
            ok(service.pipelines["public"] is pipeline, "pipeline registered with the gate")

            async def submit(data, name):
                mark = manifest_origin()
                try:
                    job = await pipeline.submit(
                        doc_id=sha(data)[:16], data=data, filename=name, options=IngestOptions()
                    )
                finally:
                    admission.reset(mark)
                return job

            clean_pdf = b"%PDF-1.7 clean document"
            dirty_pdf = b"%PDF-1.7 known malicious"
            new_pdf = b"%PDF-1.7 never seen before"
            new_text = b"plain text never seen before"
            verdicts[sha(clean_pdf)] = (200, CLEAN)
            verdicts[sha(dirty_pdf)] = (200, DIRTY)
            jobs = {
                name: await submit(data, name)
                for name, data in (
                    ("clean.pdf", clean_pdf),
                    ("dirty.pdf", dirty_pdf),
                    ("new.pdf", new_pdf),
                    ("new.txt", new_text),
                )
            }
            ok(
                all(registry.get_job(j)["state"] == "scanning" for j in jobs.values()),
                "enforce: every submission waits in scanning",
            )
            ok(pipeline.queue_depth == 0, "nothing reaches the parse queue before a verdict")
            try:
                pipeline._process(
                    pipeline._task_from_manifest(
                        jobs["clean.pdf"],
                        registry.job_authorization(jobs["clean.pdf"])["manifest"],
                    )
                )
            except JobCancelled as exc:
                ok("scan gate" in str(exc), "worker refuses an unadmitted job")
            else:
                raise AssertionError("unadmitted job parsed")
            info = service.info("public", jobs["new.pdf"])
            ok(info["status"] == "pending" and info["queue_position"] >= 1, "queue position")
            ok(info["eta_seconds"] >= 60, "eta reported")

            await service.tick()
            ok(registry.get_job(jobs["clean.pdf"])["state"] == "queued", "clean admitted")
            ok(registry.get_job(jobs["new.txt"])["state"] == "queued", "unknown text admitted")
            ok(
                "unknown" in store.row("public", jobs["new.txt"])["flags"],
                "unknown text flagged",
            )
            ok(registry.get_job(jobs["dirty.pdf"])["state"] == "quarantined", "malicious blocked")
            ok(registry.get_job(jobs["new.pdf"])["state"] == "held", "unknown binary held")
            ok(pipeline.queue_depth == 2, "only admitted jobs reach the parse queue")
            ok(
                "7/50" in registry.get_job(jobs["dirty.pdf"])["error"],
                "quarantine reason names the engine counts",
            )
            ok(registry.find_original(sha(dirty_pdf)[:16]) is None, "malicious bytes unreachable")
            isolated = root / "public" / "quarantine" / sha(dirty_pdf)
            stored = next(isolated.iterdir())
            ok(stat.S_IMODE(stored.stat().st_mode) == 0o600, "isolated bytes are 0600")
            ok(stat.S_IMODE(isolated.stat().st_mode) == 0o700, "isolation directory is 0700")
            ok(
                set(calls) == {sha(d) for d in (clean_pdf, dirty_pdf, new_pdf, new_text)},
                "4 lookups",
            )

            # The same bytes again: answered from the cache, no quota spent.
            spent = store.usage()["day"]
            again = await submit(clean_pdf, "clean.pdf")
            await service.tick()
            ok(store.usage()["day"] == spent, "cache hit spends no quota")
            ok(registry.get_job(again)["state"] == "queued", "cached clean admitted")
            ok(service.counters["cache_hit"] >= 1, "cache hit counted")

            # Dedupe policy for already-indexed bytes.
            ok(service.dedupe_admits(sha(clean_pdf), "pdf", None) == (True, None), "dedupe clean")
            admitted, blocking = service.dedupe_admits(sha(dirty_pdf), "pdf", None)
            ok(not admitted and blocking.verdict == "malicious", "dedupe malicious refuses")
            ok(service.dedupe_admits(sha(new_pdf), "pdf", None) == (False, None), "dedupe rescans")
            ok(
                service.dedupe_admits(sha(new_text), "text", None) == (True, None),
                "text unknown ok",
            )
            ok(
                service.dedupe_admits(sha(b"legacy"), "pdf", "2001-01-01T00:00:00+00:00")
                == (True, None),
                "documents older than the gate are not rescanned",
            )

            # Release of a held job, and its authority re-check.
            held = jobs["new.pdf"]
            pipeline.scan_release(held, sha(new_pdf), check_only=True)
            store.record_decision(
                sha(new_pdf), "released", "max@x.io", "reviewed by curator", False, {}, [held]
            )
            store.set_status("public", held, "released")
            pipeline.scan_release(held, sha(new_pdf))
            ok(registry.get_job(held)["state"] == "queued", "released job requeued")
            ok(registry.find_original(sha(new_pdf)[:16]) is not None, "released bytes restored")
            service.require_admitted("public", held)
            ok(True, "released job passes the worker gate")

            # Deny purges and cancels.
            denied = jobs["dirty.pdf"]
            ok(pipeline.scan_deny(denied, sha(dirty_pdf), "max@x.io"), "deny applies")
            ok(registry.get_job(denied)["state"] == "cancelled", "denied job cancelled")
            ok(not isolated.exists(), "denied bytes purged")
            ok(registry.get_document(sha(dirty_pdf)[:16]) is None, "unindexed document removed")

            # A cancelled scanning job is never admitted later.
            late = await submit(b"%PDF-1.7 cancelled while scanning", "late.pdf")
            ok(registry.cancel_job(late, "max@x.io"), "cancel accepted while scanning")
            ok(registry.get_job(late)["state"] == "cancelled", "cancel ends a scanning job")
            verdicts[sha(b"%PDF-1.7 cancelled while scanning")] = (200, CLEAN)
            await service.tick()
            ok(registry.get_job(late)["state"] == "cancelled", "verdict never revives it")

            # Transient failures retry, then hold: never clean.
            flaky = b"%PDF-1.7 lookup keeps failing"
            verdicts[sha(flaky)] = (503, None)
            with patch.object(settings, "vt_max_retries", 2):
                flaky_job = await submit(flaky, "flaky.pdf")
                for _ in range(3):
                    clock.now += 3600
                    await service.tick()
            ok(registry.get_job(flaky_job)["state"] == "held", "retries exhausted: held")
            ok("lookup_failed" in store.row("public", flaky_job)["reason"], "reason recorded")

            # Missing credential: nothing is looked up, the job waits, then fails closed.
            keyfile.write_text("")
            waiting = await submit(b"%PDF-1.7 no key yet", "nokey.pdf")
            before = len(calls)
            await service.tick()
            ok(len(calls) == before and not service.credential_ready, "no key: no lookup")
            ok(registry.get_job(waiting)["state"] == "scanning", "no key: job waits")
            clock.now += settings.vt_max_wait_hours * 3600 + 1
            await service.tick()
            ok(registry.get_job(waiting)["state"] == "held", "max wait exceeded: held")
            keyfile.write_text("k" * 64)

            # Restart: parked jobs stay parked; scanning jobs return to the gate only.
            restart = await submit(b"%PDF-1.7 pending at restart", "restart.pdf")
            await pipeline.stop()
            fresh = IngestPipeline(Mock(), Mock(), vectors, registry)
            await fresh.start()
            depth = fresh.queue_depth
            ok(registry.get_job(restart)["state"] == "scanning", "scanning survives restart")
            ok(registry.get_job(flaky_job)["state"] == "held", "held is never replayed")
            ok(
                all(
                    t.job_id not in {restart, flaky_job, waiting} for t in list(fresh._queue._queue)
                ),
                "restart enqueues no unadmitted job",
            )
            ok(depth >= 1, "admitted queued jobs are re-queued after restart")
            await fresh.stop()

            # Monitor mode never blocks.
            with patch.object(settings, "vt_scanning", "monitor"):
                monitor = IngestPipeline(Mock(), Mock(), vectors, registry)
                watched_data = b"%PDF-1.7 monitored unknown"
                mark = manifest_origin()
                try:
                    watched = await monitor.submit(
                        doc_id="monitored",
                        data=watched_data,
                        filename="m.pdf",
                        options=IngestOptions(),
                    )
                finally:
                    admission.reset(mark)
                ok(registry.get_job(watched)["state"] == "queued", "monitor: parsed as before")
                ok(monitor.queue_depth == 1, "monitor: enqueued immediately")
                service.register(monitor.scan_key, monitor)
                await service.tick()
                row = store.row("public", watched)
                ok("would_hold" in row["flags"] and "monitor" in row["flags"], "would_hold logged")
                ok(registry.get_job(watched)["state"] == "queued", "monitor never parks")
                service.require_admitted("public", watched)
                ok(True, "monitor never refuses at the worker")
    finally:
        scanner.SERVICE = previous
        store.close()
        registry._conn.close()


asyncio.run(gate_suite())

# ── 6. scan-off leaves the contract untouched ────────────────────────────────
with patch.object(settings, "vt_scanning", "off"):
    off = scanner.ScanService(scanner.ScanStore(Path(tempfile.mkdtemp()) / "scan.db"))
    ok(off.info("public", "anything") is None, "scan field is null when off")
    off.require_admitted("public", "anything")
    ok(True, "off never refuses at the worker")
    off.store.close()

raise SystemExit(summary())
