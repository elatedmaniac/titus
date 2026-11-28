"""How the boot suites run."""

import json
from pathlib import Path

# Suites see a valid, empty revocation projection; an unset path is refused.
_REVOCATIONS = Path("/tmp/selftest-revocations/revocations.json")
_REVOCATIONS.parent.mkdir(parents=True, exist_ok=True)
_REVOCATIONS.write_text(json.dumps({"version": 1, "cutoffs": {}, "job_cutoffs": {}}))

PREFIX = "DS_"
OVERLAY = {
    "DS_TASK_GRANTS_REQUIRED": "false",
    "AUTH_REVOCATIONS_FILE": str(_REVOCATIONS),
    "DS_STATE_DIR": "/tmp/selftest-state/{suite}",
    "DS_WORKSPACE_DIR": "/tmp/selftest-ws/{suite}",
    "DS_AUTHORIZED_EMAILS": "eval@example.com",
    "DS_PRINCIPALS_FILE": "/tmp/selftest/no-roster",
}
