# Malware hash gate (VirusTotal)

Every file that enters the RAG corpus (multipart upload, URL ingest, feeds, rag-mcp,
reingest, and Discord attachments) is checked by **SHA-256 lookup against VirusTotal v3
before it is parsed**. docling-ingest owns the gate (`docling/app/scanner.py`).

- Only `GET https://www.virustotal.com/api/v3/files/{sha256}` is ever called. **File bytes are
  never uploaded**, so a lookup tells VirusTotal only that someone holds a file with that hash.
- One scheduler serves every workspace. The verdict cache, the quota ledger and curator
  decisions live in `<data_dir>/scan.db` and survive restarts.

## Modes

`INGEST_VT_SCANNING` on docling-ingest:

| Mode | Behaviour |
|---|---|
| `off` (default) | No lookups. `JobStatus.scan` is `null`. |
| `monitor` | Every file is looked up and the outcome recorded with `would_block` / `would_hold` flags, but nothing is gated: parsing proceeds as before. |
| `enforce` | Nothing is parsed until admitted. The ingest worker independently refuses any job without an admitting verdict. |

## Decisions

| Verdict | Outcome |
|---|---|
| malicious (`malicious >= INGEST_VT_MALICIOUS_THRESHOLD`, default 1) | **quarantined**: never parsed, bytes isolated |
| suspicious only | admitted, flagged `suspicious` |
| clean | admitted |
| unknown (404, or fewer than `INGEST_VT_MIN_ENGINES` engines) and the bytes sniff as text, HTML or XML (`INGEST_VT_UNKNOWN_ALLOW_KINDS`) | admitted, flagged `unknown` |
| unknown, any other kind (PDF, Office/zip, binaries) | **held** for curator review |
| lookup keeps failing (`INGEST_VT_MAX_RETRIES`) or no verdict within `INGEST_VT_MAX_WAIT_HOURS` | **held** (fail closed) |

No error path ever admits a file. Parked bytes move from `originals/` to
`quarantine/<sha256>/` (directory 0700, file 0600), where no read or reingest route finds them.

```mermaid
stateDiagram-v2
    [*] --> scanning: submit() [enforce]
    [*] --> queued: submit() [off / monitor]
    scanning --> queued: clean | suspicious | unknown text | previously released
    scanning --> quarantined: malicious
    scanning --> held: unknown binary | lookup failed | max wait
    scanning --> cancelled: DELETE /jobs/{id}
    held --> queued: curator release (reason)
    quarantined --> queued: curator release (reason, override_malicious)
    held --> cancelled: curator deny (bytes purged)
    quarantined --> cancelled: curator deny (bytes purged)
    queued --> parsing: worker re-checks the gate
    parsing --> completed
```

Indexed content offered again short-circuits as completed only with an admitting cached
verdict, a curator release, or when the document predates enforcement. A cached malicious
verdict returns `409 {"detail": "quarantined", "scan": {...}}`. Anything else is rescanned.
Reingest always goes through the gate.

## Free-tier quota

Defaults match the public tier: 4 lookups per minute, 500 per day, about 15.5K per month.
The ledger is stored in `scan.db`, so restarts never reset it, and VirusTotal 429s are
counted and close the window for 60 s.

- **Interactive reserve.** 150 lookups per day (`INGEST_VT_INTERACTIVE_RESERVE`) are kept for
  uploads and rag-mcp. Feeds and backfill share the other 350.
- **Bursts.** At 4 per minute, 100 new files take about 25 minutes. File 501 of a day waits
  until 00:00 UTC. Job status reports the queue position and an ETA.
- **Cache.** Hits cost nothing. TTLs: malicious 90 d, suspicious 7 d, clean 14 d, unknown 24 h,
  so re-uploading a held file is free for a day.
- **Premium key.** Raise `INGEST_VT_PER_MINUTE`, `INGEST_VT_PER_DAY` and `INGEST_VT_PER_MONTH`;
  no code changes.

## Setup and rollout

1. Install the key: `python3 scripts/virustotal-api-key.py`. It reads the key from a prompt or
   stdin, validates it with one lookup of the empty file's hash (`--skip-validation` to skip),
   and writes `.secrets/virustotal/api-key` (0444). docling mounts `.secrets/virustotal`
   read-only and re-reads the key on every lookup, so rotating it needs no restart.
2. Set `INGEST_VT_SCANNING=monitor` and recreate docling-ingest. Check `GET /scan/status`,
   `docling_vt_credential_ready == 1` and the "Malware hash gate" row in the Stack overview.
3. Watch for one to two weeks: the unknown rate by source and kind, quota use and false
   positives. Tune `INGEST_VT_UNKNOWN_ALLOW_KINDS` and the quotas.
4. Set `INGEST_VT_SCANNING=enforce` and recreate docling-ingest.
5. Optionally queue legacy documents: `POST /admin/scan-backfill` (curator admin). Backfill is
   lookup-only, capped by `INGEST_VT_BACKFILL_DAILY_BUDGET` (50/day). A malicious legacy
   document has its chunks removed and bytes isolated; an unknown one is only tagged
   (`metadata.scan = "unknown-legacy"`).

**Rollback:** set the mode back to `off`. Held and quarantined jobs stay parked until the
curator releases or denies them; the new tables are harmless.

## Curator runbook

Review is limited to the admin who is also the public corpus curator (Cedar `admin` on the
public corpus; task-grant operations `quarantine.read` / `quarantine.release`, minted only
for that principal).

| Route | Purpose |
|---|---|
| `GET /quarantine?status=held\|quarantined` | List parked hashes with submitter, source and engine counts |
| `GET /quarantine/{sha256}` | One hash plus its decision history |
| `POST /quarantine/{sha256}/release` `{"reason", "override_malicious"}` | Release: reason of 10+ characters; a malicious verdict also needs `override_malicious: true` and a reason of 20+ characters |
| `POST /quarantine/{sha256}/deny` `{"reason"}` | Cancel every job for the hash and purge its bytes |
| `GET /scan/status` | Mode, credential, backlog and quota |

Release re-checks the original submitter's authority and never grants more: if it lapsed,
the answer is 409 and the file must be re-uploaded. A release is remembered per hash, so the
same file offered again is admitted without a new review (unless a later verdict turns
malicious without an override). Every decision is appended to `scan_decisions` with the
curator, reason and a verdict snapshot.

## Monitoring

- **Metrics** on docling `/metrics`: `docling_vt_mode`, `docling_vt_credential_ready`,
  `docling_vt_lookups_total{result}`, `docling_vt_quota_used{window}`,
  `docling_vt_quota_limit{window}`, `docling_vt_pending_jobs{priority}`,
  `docling_vt_oldest_pending_seconds`, `docling_scan_parked_jobs{state}`, and
  `docling_scan_decisions_total{decision,override}`.
- **Alerts** (group `virustotal`): credential missing, daily quota exhausted, malicious
  detected (critical), backlog older than 6 h, held items unreviewed for 24 h, and malicious
  override (critical).
- **Logs:** `event=vt_lookup`, `event=scan_park`, `event=scan_would_block|would_hold`,
  `event=scan_release` and `event=scan_deny`. General lines carry a 12-character hash prefix;
  release and deny audit lines carry the full hash.

## Privacy

- VirusTotal may retain each looked-up hash. This is listed under the "exports" residuals of
  `scripts/privacy.py` and cannot be recalled.
- Export and erasure cover the scan records. Submissions (`scan_jobs.actor`) are deleted. A
  curator's decisions keep their audit row under a pseudonym (`erased:<sha256 prefix>`).
