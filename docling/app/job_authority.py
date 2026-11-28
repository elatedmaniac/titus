"""Service-owned authority for accepted jobs; login expiry is not cancellation."""

import hashlib
import json
from contextvars import ContextVar

from . import principals, revocations
from .config import settings

admission = ContextVar("ingestion_admission", default=None)


class JobCancelled(ValueError):
    pass


def check(manifest, registry, job_id, collection):
    record = registry.job_authorization(job_id)
    if not record or record["manifest"] != manifest or record["cancelled_by"]:
        raise JobCancelled("Job authority cancelled or changed")
    if manifest["collection"] != collection:
        raise JobCancelled("Job destination changed")
    alias = manifest["actor"]
    if principals.tier_of(alias) not in {"operator", "admin"}:
        raise JobCancelled("Ingest permission revoked")
    if manifest["public"] and alias != settings.public_corpus_owner:
        raise JobCancelled("Public corpus curator changed")
    try:
        data = json.loads(revocations.projection_path().read_text())
        cutoffs = data["job_cutoffs"]
        if (
            data.get("version") != 1
            or not isinstance(cutoffs, dict)
            or any(
                not isinstance(k, str) or len(k) != 64 or type(v) is not int or v < 0
                for k, v in cutoffs.items()
            )
        ):
            raise ValueError("Invalid job revocations")
        digest = hashlib.sha256(alias.encode()).hexdigest()
        if manifest["authorized_ns"] <= cutoffs.get(digest, 0):
            raise JobCancelled("Accepted job authority revoked")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise JobCancelled("Job revocation state denies continuation") from exc
