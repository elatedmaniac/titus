#!/usr/bin/env python3
"""Validate and install the VirusTotal API key for docling's hash gate, without printing it.

Validation spends one hash lookup (the empty file's SHA-256, computed here): an answer of
200 or 404 proves VirusTotal accepted the key; 401/403 means it did not. No file content
is ever sent. Pass --skip-validation to install without spending the lookup.
"""

import argparse
import getpass
import hashlib
import os
import re
import secrets
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-validation", action="store_true")
    args = parser.parse_args()
    key = (
        getpass.getpass("VirusTotal API key: ")
        if sys.stdin.isatty()
        else sys.stdin.read(257).strip()
    )
    if not re.fullmatch(r"[\x21-\x7e]{16,256}", key):
        parser.error("Key must be a single printable value of 16 to 256 characters")
    if not args.skip_validation:
        probe = hashlib.sha256(b"").hexdigest()
        opener = build_opener(ProxyHandler({}), NoRedirect())
        request = Request(
            f"https://www.virustotal.com/api/v3/files/{probe}",
            headers={"x-apikey": key, "accept": "application/json"},
        )
        try:
            with opener.open(request, timeout=20) as response:
                status = response.status
        except HTTPError as exc:
            status = exc.code
        except Exception as exc:  # noqa: BLE001 -- report the class, never the key
            print(f"VirusTotal validation failed: error={type(exc).__name__}", file=sys.stderr)
            return 1
        if status not in (200, 404):
            print(f"VirusTotal refused the key: status={status}", file=sys.stderr)
            return 1
    directory = Path(__file__).resolve().parent.parent / ".secrets"
    if directory.is_symlink():
        parser.error("Refusing symlink secret directory")
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    # Mounted as a directory, so a missing key never turns into a Docker-created directory.
    directory = directory / "virustotal"
    if directory.is_symlink():
        parser.error("Refusing symlink secret directory")
    directory.mkdir(mode=0o700, exist_ok=True)
    # Traversable by the container's non-root uid; the key file itself is 0444.
    directory.chmod(0o755)
    target = directory / "api-key"
    temporary = directory / (".virustotal-key-" + secrets.token_hex(8))
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as handle:
            handle.write(key + "\n")
            handle.flush()
            os.fsync(handle.fileno())
            # The directory is private to this host user; the bind-mounted file must be
            # readable by docling-ingest's non-root uid.
            os.fchmod(handle.fileno(), 0o444)
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    print(
        "Installed .secrets/virustotal/api-key. Set INGEST_VT_SCANNING=monitor (then enforce) "
        "and recreate docling-ingest; the key is re-read on every lookup."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
