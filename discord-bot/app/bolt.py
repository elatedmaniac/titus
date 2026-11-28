"""Drivers for the Neo4j servers of the compose file, congress-graph and offshore-graph
(docs/encryption.md). Both answer bolt only over TLS; a server cannot make a client check who
it is talking to, so the check lives here and has no setting that weakens it.

The URL in config.yaml must be `bolt+s://` (or `neo4j+s://`): TLS, with the certificate and
the name verified. `bolt://` is plaintext and `+ssc` accepts any certificate; both are refused
before a connection is tried. The driver takes a custom CA only beside a plain scheme, so the
`+s` is spelled out for it: `encrypted=True`, and `TrustCustomCAs` with the project CA alone
(settings.bolt_ca), not the image's public CA bundle.
"""

from __future__ import annotations

from typing import Any

from .config import settings

VERIFIED_SCHEMES = {"bolt+s": "bolt", "neo4j+s": "neo4j"}


def verified(url: str) -> str:
    """`url`, if it asks for TLS with the server's certificate and name verified."""
    scheme, _, rest = url.partition("://")
    if scheme not in VERIFIED_SCHEMES or not rest:
        raise ValueError("the graph URL must be bolt+s://host:port (TLS, verified)")
    return url


def driver(url: str, password: str, **options: Any) -> Any:
    """An async driver that trusts only the project CA and checks the server's name."""
    import neo4j

    scheme, _, rest = verified(url).partition("://")
    return neo4j.AsyncGraphDatabase.driver(
        f"{VERIFIED_SCHEMES[scheme]}://{rest}",
        auth=("neo4j", password),
        encrypted=True,
        trusted_certificates=neo4j.TrustCustomCAs(settings.bolt_ca),
        **options,
    )
