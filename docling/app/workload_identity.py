"""This service's workload credentials (docs/workload-credentials.md).

docling-ingest presents short-lived tokens to the collection provisioner; static
secrets remain only as logged fallbacks while they are still configured.
"""

from __future__ import annotations

import logging

from beepboop_security import workload

from .config import settings

log = logging.getLogger("docling.workload")
_client: workload.SyncWorkloadClient | None = None


def ring():
    return workload.ring(settings.workload_key_dir / "workload.sqlite3")


def client() -> workload.SyncWorkloadClient:
    global _client
    if _client is None:
        _client = workload.SyncWorkloadClient("docling-ingest", ring)
    return _client


def service_token(audience: str, static: str = "", *, minimum: int = 32) -> str:
    """The credential for one receiving service; never a broader or different one."""
    try:
        return client().token(audience)
    except workload.WorkloadUnavailable as exc:
        if len(static) >= minimum:
            log.error(
                "workload credential unavailable audience=%s reason=%s; "
                "STATIC SERVICE SECRET FALLBACK USED",
                audience,
                exc,
            )
            return static
        raise ValueError("Destination service credential unavailable") from None


def verifier_jwks() -> dict | None:
    """The control plane's signer keys, for verifying presented workload tokens."""
    if not settings.agent_token_public_key:
        return None
    return workload.jwks_from_configuration(settings.agent_token_public_key)


if __name__ == "__main__":
    import json

    # Public enrollment material only; the private key stays on its service volume.
    print(json.dumps(ring().jwks()))
