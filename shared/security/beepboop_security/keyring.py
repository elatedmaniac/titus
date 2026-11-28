"""Crash-safe Ed25519 rotation with prepublication and bounded verification overlap."""

import hashlib
import json
import logging
import os
import sqlite3
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


log = logging.getLogger("security.keyring")


def public_key(private):
    key = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(private.public_key()))
    key.update(
        kid=hashlib.sha256(private.public_key().public_bytes_raw()).hexdigest()[:24],
        alg="EdDSA",
        use="sig",
    )
    return key


class KeyRing:
    def __init__(
        self, path, *, period=30 * 86400, propagation=600, overlap=360, require_registration=False
    ):
        self.require_registration = require_registration
        self.path = Path(path)
        self.period, self.propagation, self.overlap = period, propagation, overlap
        if period <= propagation or overlap < 60 or propagation < 0:
            raise ValueError("Invalid rotation intervals")
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        if self.path.stat().st_mode & 0o077:
            raise ValueError("Key store must be private")
        with self.connect() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS signing_keys (kid TEXT PRIMARY KEY, seed BLOB, public TEXT NOT NULL, created INTEGER NOT NULL, activate INTEGER NOT NULL, retired INTEGER, revoked INTEGER NOT NULL DEFAULT 0, registered INTEGER NOT NULL DEFAULT 0)"
            )

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA secure_delete=ON")
        return db

    def _new(self, db, now, activate, *, bootstrap=False):
        key = Ed25519PrivateKey.generate()
        public = public_key(key)
        db.execute(
            "INSERT INTO signing_keys(kid,seed,public,created,activate,registered) VALUES (?,?,?,?,?,?)",
            (
                public["kid"],
                key.private_bytes_raw(),
                json.dumps(public),
                now,
                activate,
                int(bootstrap or not self.require_registration),
            ),
        )

    def reconcile(self, now=None):
        now = int(time.time()) if now is None else now
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                "SELECT * FROM signing_keys WHERE revoked=0 AND retired IS NULL ORDER BY activate"
            ).fetchall()
            if not rows:
                # Only a brand-new store bootstraps immediately; revocation needs explicit recovery.
                if db.execute("SELECT count(*) FROM signing_keys").fetchone()[0]:
                    raise ValueError("No active signing key; trusted recovery required")
                self._new(db, now, now, bootstrap=True)
                rows = db.execute("SELECT * FROM signing_keys").fetchall()
            ready = [r for r in rows if r["activate"] <= now and r["registered"]]
            if not ready:
                raise ValueError("No active signing key")
            active = ready[-1]
            for old in ready[:-1]:
                db.execute(
                    "UPDATE signing_keys SET retired=?,seed=NULL WHERE kid=?", (now, old["kid"])
                )
            pending = [r for r in rows if r["activate"] > now or not r["registered"]]
            if not pending and now >= active["activate"] + self.period - self.propagation:
                self._new(db, now, now + self.propagation)
            db.execute(
                "DELETE FROM signing_keys WHERE retired IS NOT NULL AND revoked=0 AND retired+?<=?",
                (self.overlap, now),
            )
            return active["kid"]

    def sign(self, claims, *, typ="at+jwt", now=None):
        self.reconcile(now)
        now = int(time.time()) if now is None else now
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM signing_keys WHERE revoked=0 AND retired IS NULL AND registered=1 AND activate<=? ORDER BY activate DESC LIMIT 1",
                (now,),
            ).fetchone()
            if not row or row["seed"] is None:
                raise ValueError("Signing unavailable")
            # A signed grant is meant to be read by its verifier; the claims are identifiers and
            # scopes, no secret.
            # nosemgrep: python.jwt.security.audit.jwt-exposed-data.jwt-python-exposed-data
            return jwt.encode(
                claims,
                Ed25519PrivateKey.from_private_bytes(row["seed"]),
                algorithm="EdDSA",
                headers={"kid": row["kid"], "typ": typ},
            )

    def jwks(self, now=None):
        self.reconcile(now)
        now = int(time.time()) if now is None else now
        with self.connect() as db:
            return {
                "keys": [
                    json.loads(r["public"])
                    for r in db.execute(
                        "SELECT public FROM signing_keys WHERE revoked=0 AND (retired IS NULL OR retired+?>?) ORDER BY activate",
                        (self.overlap, now),
                    )
                ]
            }

    def revoke(self, kid):
        with self.connect() as db:
            if (
                db.execute(
                    "UPDATE signing_keys SET revoked=1,seed=NULL WHERE kid=?", (kid,)
                ).rowcount
                != 1
            ):
                raise ValueError("Unknown key")

    def status(self):
        with self.connect() as db:
            return [
                dict(r)
                for r in db.execute(
                    "SELECT kid,created,activate,retired,revoked FROM signing_keys ORDER BY created"
                )
            ]

    def recover(self):
        # Explicit operator recovery; revoked identities are never silently resurrected.
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            db.execute("UPDATE signing_keys SET revoked=1,seed=NULL")
            self._new(db, now, now, bootstrap=True)

    def published(self, kids):
        with self.connect() as db:
            for kid in kids:
                db.execute("UPDATE signing_keys SET registered=1 WHERE kid=? AND revoked=0", (kid,))
