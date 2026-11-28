"""Human wording for docling's malware hash-check states; no I/O, no dependencies."""

SCANNING = "scanning"
HELD = "held"
QUARANTINED = "quarantined"
# Parked states end polling: the job will not progress without a curator decision.
PARKED = frozenset({HELD, QUARANTINED})


def _scan(job):
    scan = job.get("scan") if isinstance(job, dict) else None
    return scan if isinstance(scan, dict) else {}


def _int(value):
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def engines(scan):
    """(malicious, engines counted) from a scan summary."""
    counted = sum(_int(scan.get(k)) for k in ("malicious", "suspicious", "harmless", "undetected"))
    return _int(scan.get("malicious")), counted


def prefix(scan):
    sha = str(scan.get("sha256") or "")
    return sha[:12] if len(sha) >= 12 else "unknown"


def waiting(job):
    """One line for a job still waiting on the hash lookup."""
    scan = _scan(job)
    position = scan.get("queue_position")
    eta = scan.get("eta_seconds")
    line = "Checking the file's hash with VirusTotal"
    if isinstance(position, int) and position > 0:
        line += f": position {position}"
    if isinstance(eta, (int, float)) and eta > 0:
        minutes = max(1, round(eta / 60))
        if eta >= 3600:
            line += f", resumes in about {eta / 3600:.1f} h (daily lookup budget)"
        else:
            line += f", about {minutes} min"
    return line + "."


def parked(job):
    """The terminal message for a held or quarantined job."""
    scan = _scan(job)
    if job.get("state") == QUARANTINED:
        malicious, counted = engines(scan)
        return (
            f"Blocked: VirusTotal flags this file as malicious ({malicious}/{counted} engines). "
            "It was not indexed. Do not ingest it again."
        )
    reason = str(scan.get("reason") or "")
    why = (
        "the hash lookup could not complete"
        if reason in {"lookup_failed", "scan_timeout"}
        else "VirusTotal has no report for this file"
    )
    return (
        f"Held for curator review: {why} (sha256 {prefix(scan)}). It is not indexed yet; "
        "do not ingest it again."
    )


def flags(job):
    """A note for an admitted file VirusTotal flagged suspicious or did not know."""
    scan = _scan(job)
    status = scan.get("status")
    noted = set(scan.get("flags") or [])
    if status == "suspicious" or "suspicious" in noted:
        return f" Note: {_int(scan.get('suspicious'))} engine(s) flagged it suspicious; admins are notified."
    if status == "unknown" or "unknown" in noted:
        return " Note: VirusTotal had no report for this file; it was admitted as text and flagged."
    return ""


def describe(job):
    """A status line for any job state, scan-aware."""
    state = job.get("state", "?")
    if state == SCANNING:
        return waiting(job)
    if state in PARKED:
        return parked(job)
    if state == "completed":
        return f"Indexed as `{job.get('doc_id')}`.{flags(job)}"
    if state == "failed":
        return f"Parsing failed: {job.get('error') or 'unknown error'}"
    if state in {"cancel_requested", "cancelled"}:
        return "Ingestion was cancelled."
    return f"In progress: {state}."
