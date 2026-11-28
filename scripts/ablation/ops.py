"""Run service-scoped maintenance operations requested by privacy.py."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys


def connect(path):
    if path.is_symlink():
        raise ValueError("Symlink database refused")
    db = sqlite3.connect(f"file:{path}?mode=rw", uri=True, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA secure_delete=ON")
    return db


def safe(root, relative):
    if Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise ValueError("Unsafe maintenance path")
    target = root / relative
    for p in [target, *target.parents]:
        if p.is_symlink():
            raise ValueError("Symlink refused during maintenance")
    if not target.resolve().is_relative_to(root.resolve()) or target == root:
        raise ValueError("Maintenance path escapes its root")
    return target


def files(root, relative):
    target = safe(root, relative)
    if not target.exists():
        return []
    paths = [target] if target.is_file() else sorted(target.rglob("*"))
    result = []
    for path in paths:
        path = safe(root, str(path.relative_to(root)))
        if path.is_file():
            # WAL checkpointing at shutdown changes bytes without changing user
            # data. Compare SQLite's logical snapshot, not its storage layout.
            if path.name.endswith(("-wal", "-shm")):
                base = safe(root, str(path.with_name(path.name[:-4]).relative_to(root)))
                if base.is_file():
                    with base.open("rb") as stream:
                        if stream.read(16) == b"SQLite format 3\x00":
                            continue
            with path.open("rb") as stream:
                sqlite = stream.read(16) == b"SQLite format 3\x00"
                stream.seek(0)
                if not sqlite:
                    sha = hashlib.file_digest(stream, "sha256").hexdigest()
            if sqlite:
                db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
                try:
                    data = "\n".join(db.iterdump()).encode()
                finally:
                    db.close()
                sha, size = hashlib.sha256(data).hexdigest(), len(data)
            else:
                size = path.stat().st_size
            result.append({"path": str(path.relative_to(root)), "sha256": sha, "size": size})
        elif not path.is_dir():
            raise ValueError("Special file refused")
    return result


def remove(root, relative):
    path = safe(root, relative)
    if path.is_dir():
        files(root, relative)  # recursively reject symlinks before any deletion
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()


def slug(email):
    local = re.sub(r"[^A-Za-z0-9 _-]+", "", email.split("@", 1)[0]).strip().replace(" ", "-")
    local = re.sub(r"-{2,}", "-", local).strip("-.") or "user"
    return local[:40] + "-" + hashlib.sha256(email.encode()).hexdigest()[:8]


def sessions(body):
    root = Path(os.environ.get("DS_WORKSPACE_DIR", "/workspace"))
    database = Path(os.environ.get("DS_STATE_DIR", "/state")) / "sessions.sqlite3"
    email = body["email"]
    owned, memberships = [], []
    db = connect(database) if database.exists() else None
    if db:
        for row in db.execute("SELECT * FROM sessions ORDER BY id"):
            members = json.loads(row["members"])
            if row["owner"] == email:
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", row["id"]):
                    raise ValueError("Invalid persisted session ID")
                owned.append(dict(row))
            elif email in members:
                memberships.append(dict(row))
    relative = "discord/u/" + slug(email)
    inventory = files(root, relative)
    # Other users' shared-session trees require explicit residual review; do
    # not infer ownership merely from a matching filename or conversation ID.
    if body["action"] == "erase":
        remove(root, relative)
        if db:
            with db:
                db.execute("DELETE FROM sessions WHERE owner=?", (email,))
                for row in memberships:
                    members = [m for m in json.loads(row["members"]) if m != email]
                    db.execute(
                        "UPDATE sessions SET members=? WHERE id=?", (json.dumps(members), row["id"])
                    )
    if db:
        db.close()
    return {"owned_sessions": owned, "memberships": memberships, "files": inventory}


def catalog(body):
    root = Path(os.environ.get("DISCORD_FEED_DB_PATH", "/data/feeds/feeds.db")).parent
    path = root / "data-catalog.sqlite"
    result = {}
    if path.exists():
        db = connect(path)
        for table in ("assets", "proposals", "audit"):
            # table is a code-owned constant; actor is always a bound value.
            rows = [
                dict(r)
                for r in db.execute(
                    f"SELECT * FROM {table} WHERE actor=? ORDER BY id",  # noqa: S608
                    (body["email"],),
                )
            ]
            result[table] = rows
            if body["action"] == "erase":
                with db:
                    db.execute(f"DELETE FROM {table} WHERE actor=?", (body["email"],))  # noqa: S608
        db.close()
    return result


def graph(body):
    """Only exact, host-reviewed element IDs; arbitrary Cypher is never accepted."""
    from neo4j import GraphDatabase

    ids = body.get("graph_nodes", [])
    if len(ids) > 1000 or any(not isinstance(v, str) or not 1 <= len(v) <= 200 for v in ids):
        raise ValueError("Invalid graph selection")
    if not ids:
        return {"nodes": [], "relationships": [], "unattributed_graph_requires_review": True}
    with (
        GraphDatabase.driver(
            os.environ["DISCORD_GRAPH_URL"], auth=("neo4j", os.environ["DISCORD_GRAPH_PASSWORD"])
        ) as driver,
        driver.session() as session,
    ):
        nodes = session.run(
            "MATCH (n) WHERE elementId(n) IN $ids RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS properties ORDER BY id",
            ids=ids,
        ).data()
        relationships = session.run(
            "MATCH (n)-[r]-() WHERE elementId(n) IN $ids RETURN DISTINCT elementId(r) AS id, type(r) AS type, properties(r) AS properties ORDER BY id",
            ids=ids,
        ).data()
        if body["action"] == "erase":
            session.execute_write(
                lambda tx: tx.run(
                    "MATCH (n) WHERE elementId(n) IN $ids DETACH DELETE n", ids=ids
                ).consume()
            )
            if session.run(
                "MATCH (n) WHERE elementId(n) IN $ids RETURN count(n) AS n", ids=ids
            ).single()["n"]:
                raise RuntimeError("Selected graph nodes remain")
    return {
        "nodes": nodes,
        "relationships": relationships,
        "unattributed_graph_requires_review": True,
    }


def docling(body):
    import yaml

    email, uid = body["email"], body.get("uid")
    root = Path(os.environ.get("INGEST_DATA_DIR", "/data/docling"))
    vault = Path(os.environ.get("INGEST_TICKET_DIR", "/data/tickets"))
    result = {"private_files": [], "documents": [], "tickets": [], "accepted_jobs": []}
    if uid:
        if not re.fullmatch(r"[0-9a-f]{32}", uid):
            raise ValueError("Invalid tenant UUID")
        result["private_files"] = files(root, "private/" + uid)
    path = root / "registry.db"
    db = connect(path) if path.exists() else None
    if db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='job_authorizations'").fetchone():
            result["accepted_jobs"] = [
                row[0]
                for row in db.execute(
                    "SELECT job_id FROM job_authorizations WHERE json_extract(manifest,'$.actor')=? ORDER BY job_id",
                    (email,),
                )
            ]
        for row in db.execute("SELECT doc_id,metadata FROM documents ORDER BY doc_id"):
            if json.loads(row["metadata"]).get("ingested_by") == email:
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", row["doc_id"]):
                    raise ValueError("Invalid document ID")
                result["documents"].append(row["doc_id"])
    for path in sorted(vault.glob("WI-*.md")):
        safe(vault, path.name)
        content = path.read_text()
        parts = content.split("---", 2)
        metadata = yaml.safe_load(parts[1]) if len(parts) == 3 and not parts[0].strip() else {}
        if isinstance(metadata, dict) and metadata.get("requester") == email:
            result["tickets"].append(
                {
                    "path": path.name,
                    "id": metadata["id"],
                    "sha256": hashlib.sha256(content.encode()).hexdigest(),
                }
            )
    # Malware hash gate records (app/scanner.py): submissions this person made, and
    # release/deny decisions they took as curator. Verdicts are keyed by hash only.
    scan_path = root / "scan.db"
    scan = connect(scan_path) if scan_path.exists() else None
    result["scan_submissions"] = []
    result["scan_decisions"] = []
    if scan and scan.execute("SELECT 1 FROM sqlite_master WHERE name='scan_jobs'").fetchone():
        result["scan_submissions"] = [
            {"workspace": r["workspace"], "job_id": r["job_id"], "sha256": r["sha256"]}
            for r in scan.execute(
                "SELECT workspace,job_id,sha256 FROM scan_jobs WHERE actor=? ORDER BY job_id",
                (email,),
            )
        ]
        result["scan_decisions"] = [
            {"id": r["id"], "sha256": r["sha256"], "decision": r["decision"]}
            for r in scan.execute(
                "SELECT id,sha256,decision FROM scan_decisions WHERE actor=? ORDER BY id",
                (email,),
            )
        ]
    if body["action"] == "erase" and scan:
        with scan:
            scan.execute("DELETE FROM scan_jobs WHERE actor=?", (email,))
            # Curator decisions stay as audit evidence under a pseudonym.
            scan.execute(
                "UPDATE scan_decisions SET actor=? WHERE actor=?",
                ("erased:" + hashlib.sha256(email.encode()).hexdigest()[:12], email),
            )
    if scan:
        scan.close()
    if body["action"] == "erase":
        if db:
            with db:
                for job_id in result["accepted_jobs"]:
                    db.execute(
                        "UPDATE jobs SET state='cancelled',error='authority erased' WHERE job_id=? AND state NOT IN ('completed','failed','cancelled')",
                        (job_id,),
                    )
                    db.execute("DELETE FROM job_authorizations WHERE job_id=?", (job_id,))
        if uid:
            remove(root, "private/" + uid)
        if db and body.get("remove_shared", False):
            with db:
                for ident in result["documents"]:
                    if db.execute(
                        "SELECT 1 FROM sqlite_master WHERE name='job_authorizations'"
                    ).fetchone():
                        db.execute(
                            "DELETE FROM job_authorizations WHERE job_id IN (SELECT job_id FROM jobs WHERE doc_id=?)",
                            (ident,),
                        )
                    # table is one of the three literals in this tuple; doc_id is bound.
                    for table in ("jobs", "idempotency", "documents"):
                        db.execute(f"DELETE FROM {table} WHERE doc_id=?", (ident,))  # noqa: S608
                    for path in (root / "originals").glob(ident + ".*"):
                        remove(root, str(path.relative_to(root)))
                    remove(root, "parsed/" + ident + ".md")
                    remove(root, "evidence/" + ident)
        if body.get("remove_shared", False):
            for ticket in result["tickets"]:
                remove(vault, ticket["path"])
    if db:
        db.close()
    return result


def qdrant(body):
    from qdrant_client import QdrantClient, models

    root = Path(os.environ.get("INGEST_DATA_DIR", "/data/docling"))
    db = connect(root / "tenants.sqlite3")
    row = db.execute("SELECT uid FROM tenants WHERE principal=?", (body["email"],)).fetchone()
    uid = row[0] if row else body.get("uid")
    if uid and not re.fullmatch(r"[0-9a-f]{32}", uid):
        raise ValueError("Invalid tenant UUID")
    client = QdrantClient(
        url=os.environ["INGEST_QDRANT_URL"],
        api_key=os.environ["INGEST_QDRANT_API_KEY"],
        verify=os.environ["INGEST_QDRANT_CA_CERT"],
        timeout=60,
    )
    names = {c.name for c in client.get_collections().collections}
    private = "private_" + uid if uid else None
    result = {
        "uid": uid,
        "private_collection": private,
        "private_exists": private in names,
        "private_points": 0,
        "shared_points": {},
    }
    if private in names:
        result["private_points"] = client.count(private, exact=True).count
        if body["action"] == "erase":
            client.delete_collection(private)
            if client.collection_exists(private):
                raise RuntimeError("Private collection still exists")
    for name in (
        os.environ.get("INGEST_COLLECTION", "research-docs"),
        os.environ.get("INGEST_WORK_COLLECTION", "work-items"),
    ):
        if name not in names:
            continue
        conditions = [
            models.FieldCondition(
                key="metadata.ingested_by", match=models.MatchValue(value=body["email"])
            ),
            models.FieldCondition(
                key="metadata.requester", match=models.MatchValue(value=body["email"])
            ),
        ]
        for ident in body.get("documents", []) + body.get("tickets", []):
            conditions.append(
                models.FieldCondition(key="doc_id", match=models.MatchValue(value=ident))
            )
        query = models.Filter(should=conditions)
        result["shared_points"][name] = client.count(name, count_filter=query, exact=True).count
        if body["action"] == "erase" and body.get("remove_shared", False):
            client.delete(name, points_selector=models.FilterSelector(filter=query), wait=True)
            if client.count(name, count_filter=query, exact=True).count:
                raise RuntimeError("Shared vectors still present")
    if body["action"] == "erase":
        with db:
            db.execute("DELETE FROM tenants WHERE principal=?", (body["email"],))
    db.close()
    client.close()
    return result


def identity(body):
    from app.config import settings
    from app.privacy import Requests
    from app.auth_store import AuthorizationStore

    store = Requests(settings.data_dir / "bindings.sqlite", settings.dashboard_owner)
    try:
        action = body["action"]
        if action == "request":
            row = store.request(body["email"], body["id"])
        elif action == "plan":
            row = store.plan(body["id"], body["plan"])
        elif action == "claim":
            row = store.claim(body["id"], body["sha"])
            auth = AuthorizationStore(settings.data_dir / "bindings.sqlite")
            auth.render(settings.roster_path)
            auth.close()
        elif action == "check":
            row = store.check_approval(body["id"], body["sha"])
        elif action == "finish":
            row = store.finish(body["id"], body["result"])
        else:
            row = store.get(body["id"])
        return row
    finally:
        store.close()


def main():
    body = json.load(sys.stdin)
    if body["service"] != "identity" and (
        not re.fullmatch(r"[^\s@/\\]{1,128}@[^\s@/\\]{1,125}", body["email"])
        or body["action"] not in {"inventory", "erase"}
    ):
        raise ValueError("Invalid maintenance request")
    function = {
        "identity": identity,
        "sessions": sessions,
        "catalog": catalog,
        "docling": docling,
        "qdrant": qdrant,
        "graph": graph,
    }[body["service"]]
    print(json.dumps(function(body), sort_keys=True, default=str))


if __name__ == "__main__":
    main()
