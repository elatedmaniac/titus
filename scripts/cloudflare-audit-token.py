#!/usr/bin/env python3
"""Validate and install a dedicated read-only audit token without printing it."""

import argparse
import getpass
import json
import os
import re
import secrets
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--account-id", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{32}", args.account_id):
        parser.error("Account ID must be 32 hexadecimal characters")
    token = (
        getpass.getpass("Dedicated read-only Cloudflare audit token: ")
        if sys.stdin.isatty()
        else sys.stdin.read(4097).strip()
    )
    if not token or len(token) > 4096 or any(char.isspace() for char in token):
        parser.error("Token must be a single nonempty value of at most 4096 characters")
    now = datetime.now(UTC)
    since = (now - timedelta(minutes=10)).isoformat()
    opener = build_opener(ProxyHandler({}), NoRedirect())
    for endpoint, end in [("access/logs/access_requests", "until"), ("logs/audit", "before")]:
        url = f"https://api.cloudflare.com/client/v4/accounts/{args.account_id}/{endpoint}?"
        url += urlencode({"since": since, end: now.isoformat(), "limit": 1})
        try:
            with opener.open(
                # Literal https://api.cloudflare.com host; the account id is checked as
                # 32 hex characters and the endpoints are the two literals above.
                Request(url, headers={"Authorization": f"Bearer {token}"}),  # noqa: S310
                timeout=20,
            ) as response:
                result = json.loads(response.read(2_000_001))
                if result.get("success") is not True:
                    raise ValueError("Unsuccessful API envelope")
        except Exception as exc:  # noqa: BLE001
            status = exc.code if isinstance(exc, HTTPError) else 0
            print(
                f"Audit credential validation failed: endpoint={endpoint} error={type(exc).__name__} status={status}",
                file=sys.stderr,
            )
            return 1
    directory = Path(__file__).resolve().parent.parent / ".secrets"
    if directory.is_symlink():
        parser.error("Refusing symlink secret directory")
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    target = directory / "cloudflare-audit-token"
    temporary = directory / (".audit-token-" + secrets.token_hex(8))
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as handle:
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
            # The directory is private to this host user. The bind-mounted file
            # must be readable by the mapped non-root exporter uid10009.
            os.fchmod(handle.fileno(), 0o444)
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    print(
        "Validated both audit APIs and installed .secrets/cloudflare-audit-token. Recreate docker-exporter to mount the new file inode."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
