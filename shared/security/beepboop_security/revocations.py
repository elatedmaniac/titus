"""Read-only revocation projection."""

import hashlib
import json
import os
from pathlib import Path


def subject_key(subject: str) -> str:
    return hashlib.sha256(subject.strip().lower().encode()).hexdigest()


def projection_path() -> Path:
    """The configured projection; unset is an error, never "nothing is revoked"."""
    configured = os.environ.get("AUTH_REVOCATIONS_FILE", "").strip()
    if not configured or not Path(configured).is_absolute():
        raise ValueError(
            "AUTH_REVOCATIONS_FILE must be an absolute path to the revocation projection"
        )
    return Path(configured)


def configuration_problem() -> str | None:
    """Startup check: why revocation cannot be enforced, or None."""
    try:
        projection_path()
    except ValueError as exc:
        return str(exc)
    return None


def snapshot() -> dict[str, int]:
    path = projection_path()
    try:
        data = json.loads(path.read_text())
        if data.get("version") != 1 or not isinstance(data.get("cutoffs"), dict):
            raise ValueError("invalid revocation projection")
        if any(
            not isinstance(k, str) or len(k) != 64 or type(v) is not int or v < 0
            for k, v in data["cutoffs"].items()
        ):
            raise ValueError("invalid revocation entries")
        return data["cutoffs"]
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise ValueError("Revocation state unavailable") from exc


def require_current(subject: str, issued_ns: int) -> None:
    cutoff = snapshot().get(subject_key(subject), 0)
    if type(issued_ns) is not int or issued_ns <= cutoff:
        raise ValueError("Credential or session revoked")


def check_claims(claims: dict, *, cloudflare: bool = False) -> None:
    subject = claims.get("email" if cloudflare else "sub", "")
    if not isinstance(subject, str) or not subject.strip():
        raise ValueError("Missing revocation subject")
    issued = claims.get("iat")
    if type(issued) is not int:
        raise ValueError("Invalid issuance time")
    issued_ns = issued * 1_000_000_000
    if not cloudflare and "issued_ns" in claims:
        issued_ns = claims["issued_ns"]
        if type(issued_ns) is not int or issued_ns // 1_000_000_000 != issued:
            raise ValueError("Invalid precise issuance time")
    require_current(subject, issued_ns)
