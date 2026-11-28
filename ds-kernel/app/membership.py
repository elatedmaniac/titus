"""Persistent session ACLs held only by the trusted supervisor, never workers."""

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from fastapi import HTTPException
from . import notebook


class Membership:
    def __init__(self, directory: Path):
        directory.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(directory / "sessions.sqlite3")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, owner TEXT NOT NULL, members TEXT NOT NULL)"
        )
        self.db.commit()

    def get(self, session):
        row = self.db.execute(
            "SELECT owner,members FROM sessions WHERE id=?", (session,)
        ).fetchone()
        return (row[0], set(json.loads(row[1]))) if row else None

    def require(self, session, who, *, create=False):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", session):
            raise HTTPException(400, "Invalid session ID")
        if (
            session.startswith("dm-")
            and session != "dm-" + hashlib.sha256(who.encode()).hexdigest()[:24]
        ):
            raise HTTPException(403, "Private DM session belongs to another identity")
        with self.db:
            row = self.get(session)
            if row is None and create:
                # Adopt legacy directories only when the authenticated caller
                # matches their existing owner. Never let a first visitor take one.
                disk = notebook.disk_owner(session)
                if disk and disk != notebook.owner_slug(who):
                    raise HTTPException(403, "Only the existing owner may reopen this session")
                self.db.execute(
                    "INSERT INTO sessions VALUES (?,?,?)", (session, who, json.dumps([who]))
                )
                row = (who, {who})
            if row is None or who not in row[1]:
                raise HTTPException(403, "Session owner invitation required")
            return row

    def change(self, session, owner, member, *, remove=False):
        if session.startswith("dm-"):
            raise HTTPException(403, "Private DM sessions cannot invite other users")
        row = self.get(session)
        if row is None or row[0] != owner:
            raise HTTPException(403, "Only the session owner may manage membership")
        if member == owner:
            raise HTTPException(400, "The owner cannot be removed or reinvited")
        members = row[1]
        members.discard(member) if remove else members.add(member)
        with self.db:
            self.db.execute(
                "UPDATE sessions SET members=? WHERE id=?", (json.dumps(sorted(members)), session)
            )
        return members
