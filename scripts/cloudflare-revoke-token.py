#!/usr/bin/env python3
"""Validate and install the dedicated Access logout credential without printing it."""

import getpass
import json
import os
from pathlib import Path
import tempfile
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    token = getpass.getpass("Dedicated Cloudflare Access logout API token: ").strip()
    if not token or len(token) > 4096 or any(c.isspace() for c in token):
        raise SystemExit("Invalid token format")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(
            Request(
                "https://api.cloudflare.com/client/v4/user/tokens/verify",
                headers={"Authorization": f"Bearer {token}"},
            ),
            timeout=15,
        ) as response:
            result = json.loads(response.read(65537))
            if (
                result.get("success") is not True
                or result.get("result", {}).get("status") != "active"
            ):
                raise ValueError("inactive token")
    except Exception:  # noqa: BLE001 -- any failure refuses to install the credential
        raise SystemExit("Token verification failed; no credential installed") from None
    parent = Path(__file__).resolve().parent.parent / ".secrets"
    directory = parent / "access-revocation"
    if parent.is_symlink() or directory.is_symlink():
        raise SystemExit("Refusing symlink secret directory")
    parent.mkdir(mode=0o700, exist_ok=True)
    parent.chmod(0o700)
    directory.mkdir(mode=0o755, exist_ok=True)
    directory.chmod(0o755)  # traversable by container uid10002, private host parent
    fd, temp = tempfile.mkstemp(prefix=".token-", dir=directory)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(token + "\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o444)  # mounted only into identity, read-only
        Path(temp).replace(directory / "token")
    finally:
        Path(temp).unlink(missing_ok=True)
    print(
        "Active token installed. Pending Access logouts retry within 15 seconds; no restart needed."
    )


if __name__ == "__main__":
    main()
