"""TLS toward the project's own servers (docs/encryption.md).

A client of a server under the project CA passes `verify=project_tls.context()` to httpx,
or `verify=project_tls.verify(url)` where the client is built before the URL is used. The
context trusts that CA and nothing else, so a certificate from a public authority is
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


def verify(url: str, ca: Path | str = CA) -> ssl.SSLContext | bool:
    """What a client built for `url` passes to httpx as `verify`.

    For an `https://` URL: `context(ca)`. When the CA file cannot be read the client is still
    built, with a context that trusts no authority at all, so every handshake fails instead
    of the import or the start; a module-level client must not need the file to exist.
    For any other URL no TLS is spoken and the value is unused.
    """
    if not url.startswith("https://"):
        return True
    try:
        return context(ca)
    except OSError:
        empty = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        empty.minimum_version = ssl.TLSVersion.TLSv1_3
        return empty
