"""The congress store reader verifies the server it connects to (docs/encryption.md): every
connection asks libpq for verify-full against the project CA."""

from _check import check, section, summary  # noqa: E402

import asyncio
import os
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import congress_store  # noqa: E402
from app.config import settings  # noqa: E402


def connection():
    import psycopg

    opened = AsyncMock()
    with (
        patch.object(congress_store, "_conn", None),
        patch.object(settings, "congress_db_host", "congress-db"),
        patch.object(settings, "congress_db_password", "unused"),
        patch.object(psycopg.AsyncConnection, "connect", opened),
    ):
        asyncio.run(congress_store._connection())
    asked = opened.await_args.kwargs
    check("the server's certificate and name are verified", asked.get("sslmode"), "verify-full")
    check("against the project CA", asked.get("sslrootcert"), settings.congress_db_ca)
    check("which is the published certificate", settings.congress_db_ca, "/certs/ca.crt")
    check("the server dialled is the one configured", asked.get("host"), "congress-db")


section(connection)
raise SystemExit(summary())
