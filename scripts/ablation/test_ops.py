"""Run in the Docling image, offline, with real SQLite and official local Qdrant."""

import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

import ops


class AblationTest(unittest.TestCase):
    def test_sqlite_checkpoint_does_not_change_plan(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            private = root / "private"
            private.mkdir()
            db = sqlite3.connect(private / "registry.db")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE data(value TEXT)")
            db.execute("INSERT INTO data VALUES ('test')")
            db.commit()
            before = ops.files(root, "private")
            db.close()
            self.assertEqual(before, ops.files(root, "private"))

    def test_sessions_catalog_isolation_and_symlinks(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {
                "DS_WORKSPACE_DIR": tmp,
                "DS_STATE_DIR": tmp,
                "DISCORD_FEED_DB_PATH": str(root / "feeds.db"),
            }
            with patch.dict(os.environ, env):
                with sqlite3.connect(root / "sessions.sqlite3") as db:
                    db.execute("CREATE TABLE sessions(id TEXT,owner TEXT,members TEXT)")
                    db.executemany(
                        "INSERT INTO sessions VALUES (?,?,?)",
                        [
                            ("mine", "a@example.com", '["a@example.com","b@example.com"]'),
                            ("other", "b@example.com", '["a@example.com","b@example.com"]'),
                        ],
                    )
                for email in ["a@example.com", "b@example.com"]:
                    path = root / "discord/u" / ops.slug(email) / "mine"
                    path.mkdir(parents=True)
                    (path / "artifact.txt").write_text(email)
                body = {"email": "a@example.com", "action": "inventory"}
                before = ops.sessions(body)
                self.assertEqual(len(before["files"]), 1)
                link = root / "discord/u" / ops.slug("a@example.com") / "escape"
                link.symlink_to(
                    root / "discord/u" / ops.slug("b@example.com"), target_is_directory=True
                )
                with self.assertRaises(ValueError):
                    ops.sessions({**body, "action": "erase"})
                self.assertTrue((root / before["files"][0]["path"]).exists())
                link.unlink()
                ops.sessions({**body, "action": "erase"})
                self.assertFalse(ops.sessions(body)["files"])
                with sqlite3.connect(root / "sessions.sqlite3") as db:
                    self.assertEqual(
                        db.execute("SELECT members FROM sessions").fetchone()[0],
                        '["b@example.com"]',
                    )
                self.assertEqual(
                    len(ops.sessions({"email": "b@example.com", "action": "inventory"})["files"]), 1
                )
                with self.assertRaises(ValueError):
                    ops.remove(root, "../unrelated")
                with sqlite3.connect(root / "data-catalog.sqlite") as db:
                    # Test fixture: table is one of the three literals in this list.
                    for table in ["assets", "proposals", "audit"]:
                        db.execute(f"CREATE TABLE {table}(id TEXT,actor TEXT)")
                        db.executemany(
                            f"INSERT INTO {table} VALUES (?,?)",  # noqa: S608
                            [("1", "a@example.com"), ("2", "b@example.com")],
                        )
                ops.catalog({**body, "action": "erase"})
                self.assertFalse(any(ops.catalog(body).values()))
                self.assertEqual(
                    len(ops.catalog({"email": "b@example.com", "action": "inventory"})["assets"]), 1
                )

    def test_official_qdrant_sdk_retention_and_explicit_shared_removal(self):
        from qdrant_client import QdrantClient, models

        with TemporaryDirectory() as tmp:
            uid = "a" * 32
            with sqlite3.connect(Path(tmp) / "tenants.sqlite3") as db:
                db.execute("CREATE TABLE tenants(principal TEXT,uid TEXT)")
                db.executemany(
                    "INSERT INTO tenants VALUES (?,?)",
                    [("a@example.com", uid), ("b@example.com", "b" * 32)],
                )
            client = QdrantClient(":memory:")
            for collection in [
                "private_" + uid,
                "private_" + "b" * 32,
                "research-docs",
                "work-items",
            ]:
                client.create_collection(
                    collection,
                    vectors_config=models.VectorParams(size=2, distance=models.Distance.COSINE),
                )
                client.upsert(
                    collection,
                    points=[
                        models.PointStruct(
                            id=1,
                            vector=[1.0, 0.0],
                            payload={"metadata": {"ingested_by": "a@example.com"}},
                        ),
                        models.PointStruct(
                            id=2,
                            vector=[0.0, 1.0],
                            payload={"metadata": {"ingested_by": "b@example.com"}},
                        ),
                    ],
                )
            env = {
                "INGEST_DATA_DIR": tmp,
                "INGEST_QDRANT_URL": "https://unused.invalid",
                "INGEST_QDRANT_API_KEY": "synthetic",
                "INGEST_QDRANT_CA_CERT": "/unused",
            }
            with (
                patch.dict(os.environ, env),
                patch("qdrant_client.QdrantClient", return_value=client),
                patch.object(client, "close"),
            ):
                body = {"email": "a@example.com", "action": "erase"}
                ops.qdrant(body)
                self.assertFalse(client.collection_exists("private_" + uid))
                self.assertEqual(client.count("private_" + "b" * 32).count, 2)
                self.assertEqual(client.count("research-docs").count, 2)
                self.assertEqual(client.count("work-items").count, 2)
                ops.qdrant({**body, "uid": uid})  # default retry retains shared data
                self.assertEqual(client.count("research-docs").count, 2)
                ops.qdrant({**body, "uid": uid, "remove_shared": True})
                self.assertEqual(client.count("research-docs").count, 1)
                self.assertEqual(client.count("work-items").count, 1)
                self.assertEqual(
                    client.retrieve("research-docs", [2])[0].payload["metadata"]["ingested_by"],
                    "b@example.com",
                )
                ops.qdrant({**body, "uid": uid, "remove_shared": True})  # retry explicit removal
            client.close()

    def test_docling_private_and_ticket_files(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            uid = "a" * 32
            private = root / "private" / uid
            private.mkdir(parents=True)
            (private / "data.txt").write_text("a")
            vault = root / "tickets"
            vault.mkdir()
            with sqlite3.connect(root / "registry.db") as db:
                db.execute("CREATE TABLE documents(doc_id TEXT, metadata TEXT)")
                db.executemany(
                    "INSERT INTO documents VALUES (?,?)",
                    [
                        ("doc-a", '{"ingested_by":"a@example.com"}'),
                        ("doc-b", '{"ingested_by":"b@example.com"}'),
                    ],
                )
                # Test fixture: table is one of the two literals in this tuple.
                for table in ("jobs", "idempotency"):
                    db.execute(f"CREATE TABLE {table}(doc_id TEXT)")
                    sql = f"INSERT INTO {table} VALUES (?)"  # noqa: S608
                    db.executemany(sql, [("doc-a",), ("doc-b",)])
            (root / "parsed").mkdir()
            for ident in ("doc-a", "doc-b"):
                (root / "parsed" / (ident + ".md")).write_text("Shared research")
            for name, email in [("WI-0001", "a@example.com"), ("WI-0002", "b@example.com")]:
                (vault / (name + ".md")).write_text(
                    f"---\nid: {name}\nrequester: {email}\n---\nprivate contents"
                )
            with patch.dict(os.environ, {"INGEST_DATA_DIR": tmp, "INGEST_TICKET_DIR": str(vault)}):
                ops.docling({"email": "a@example.com", "uid": uid, "action": "erase"})
                self.assertFalse(private.exists())
                self.assertTrue((vault / "WI-0001.md").exists())
                self.assertEqual((root / "parsed/doc-a.md").read_text(), "Shared research")
                ops.docling(
                    {"email": "a@example.com", "uid": uid, "action": "erase", "remove_shared": True}
                )
                self.assertFalse((vault / "WI-0001.md").exists())
                self.assertTrue((vault / "WI-0002.md").exists())
                self.assertFalse((root / "parsed/doc-a.md").exists())
                self.assertTrue((root / "parsed/doc-b.md").exists())
                with sqlite3.connect(root / "registry.db") as db:
                    # Test fixture: table is one of the three literals in this tuple.
                    for table in ("documents", "jobs", "idempotency"):
                        rows = db.execute(f"SELECT doc_id FROM {table}").fetchall()  # noqa: S608
                        self.assertEqual(rows, [("doc-b",)])


if __name__ == "__main__":
    unittest.main()
