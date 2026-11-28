"""How the boot suites run."""

import json
from pathlib import Path

# Suites see a valid, empty revocation projection; an unset path is refused.
_REVOCATIONS = Path("/tmp/selftest-revocations/revocations.json")
_REVOCATIONS.parent.mkdir(parents=True, exist_ok=True)
_REVOCATIONS.write_text(json.dumps({"version": 1, "cutoffs": {}, "job_cutoffs": {}}))

PREFIX = "INGEST_"
OVERLAY = {
    "INGEST_TASK_GRANTS_REQUIRED": "false",
    "AUTH_REVOCATIONS_FILE": str(_REVOCATIONS),
    "INGEST_ALLOW_TEST_IDENTITY_HEADERS": "true",
    "INGEST_QDRANT_URL": "https://127.0.0.1:1",
    "INGEST_QDRANT_API_KEY": "not-used-nothing-connects",
    "INGEST_AUTHZ_AUTHORIZED": "max@x.io",
    "INGEST_AUTHZ_ADMINS": "max@x.io",
    "INGEST_PUBLIC_CORPUS_OWNER": "max@x.io",
    "INGEST_PRINCIPALS": "max@x.io admin",
    "INGEST_PRINCIPALS_FILE": "/tmp/selftest/no-roster",
    "INGEST_COLLECTION": "selftest-never-created",
    "INGEST_DATA_DIR": "/tmp/selftest-docling/{suite}",
    "INGEST_TICKET_DIR": "/tmp/selftest-tickets/{suite}",
}
