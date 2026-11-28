"""TLS toward the project's own servers (docs/encryption.md).

A client of a server under the project CA passes `verify=project_tls.context()` to httpx.
The context trusts that CA and nothing else, so a certificate from a public authority is
refused for an internal name, and it speaks TLS 1.3 only.
"""

from __future__ import annotations

import ssl
from pathlib import Path

# Where docker-compose.yml mounts the published CA certificate in every verifier.
CA = Path("/certs/ca.crt")


def context(ca: Path | str = CA) -> ssl.SSLContext:
    """A client context that verifies the certificate and the dialled name against `ca` alone."""
    # PROTOCOL_TLS_CLIENT turns on certificate and hostname checks and loads no authorities.
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    made.minimum_version = ssl.TLSVersion.TLSv1_3
    made.load_verify_locations(cafile=str(ca))
    return made
