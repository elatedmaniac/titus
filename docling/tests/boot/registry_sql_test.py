"""Registry SQL binds hostile values and rejects caller-supplied identifiers."""

import tempfile
import unittest
from pathlib import Path

from app.registry import Registry


class RegistrySQL(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.registry = Registry(root=Path(directory.name))
        self.addCleanup(self.registry._conn.close)
        self.registry.upsert_document("safe", filename="safe.md", title="Original")
        self.registry.create_job("job", "safe", "queued", "safe.md")

    def test_identifier_injection_rejected_before_sql(self):
        for method, key, fields in (
            (self.registry.upsert_document, "safe", {"title) VALUES ('x'); --": "bad"}),
            (self.registry.update_job, "job", {"state='done' WHERE 1=1 --": "bad"}),
            (self.registry.upsert_document, "safe", {"created_at": "forged"}),
            (self.registry.update_job, "job", {"doc_id": "forged"}),
        ):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                method(key, **fields)
        self.assertEqual(self.registry.get_document("safe")["title"], "Original")
        self.assertEqual(self.registry.get_job("job")["state"], "queued")

    def test_values_and_ids_are_literal(self):
        hostile = "x'; DROP TABLE documents; -- $(touch /tmp/pwned)"
        self.registry.upsert_document(
            hostile, filename=hostile, title=hostile, metadata={"note": hostile}
        )
        self.registry.update_job("job", detail=hostile, state="failed", error=hostile)
        self.registry.update_job("' OR 1=1 --", state="completed")
        doc = self.registry.get_document(hostile)
        self.assertEqual(doc["title"], hostile)
        self.assertEqual(doc["metadata"]["note"], hostile)
        self.assertEqual(self.registry.get_job("job")["detail"], hostile)
        self.assertEqual(self.registry.get_job("job")["state"], "failed")
        self.registry.delete_document("' OR 1=1 --")
        self.assertEqual(self.registry.list_documents(10, 0)[0], 2)


result = unittest.TextTestRunner().run(
    unittest.defaultTestLoader.loadTestsFromTestCase(RegistrySQL)
)
failures = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failures} passed, {failures} failed")
raise SystemExit(bool(failures))
