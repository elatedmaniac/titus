import json
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from beepboop_security import revocations, task_http, workload
from beepboop_security.keyring import public_key
from beepboop_security.task_http import operation


class GraphRoutes(unittest.TestCase):
    def test_each_graph_path_is_its_own_scope(self):
        for method in ("POST", "GET", "DELETE"):
            with self.subTest(method=method):
                self.assertEqual(operation("neo4j-graph", method, "/graph/read/mcp"), "graph.read")
                self.assertEqual(
                    operation("neo4j-graph", method, "/graph/write/mcp"), "graph.write"
                )

    def test_nearby_paths_and_methods_have_no_scope(self):
        for method, path in (
            ("POST", "/graph/read"),
            ("POST", "/graph/read/mcp/"),
            ("POST", "/graph/admin/mcp"),
            ("POST", "/mcp"),
            ("PUT", "/graph/write/mcp"),
        ):
            with self.subTest(method=method, path=path), self.assertRaises(ValueError):
                operation("neo4j-graph", method, path)

    def test_graph_paths_mean_nothing_to_other_services(self):
        for audience in ("docling-ingest", "ds-kernel"):
            with self.subTest(audience=audience), self.assertRaises(ValueError):
                operation(audience, "POST", "/graph/write/mcp")


class DoclingRoutes(unittest.TestCase):
    """The bot's client-side table for docling. Completeness and agreement with each
    route's declared scope (authz.grant) are proven at docling boot (selfcheck
    `every route declares exactly one grant scope`); here, representative mappings and
    the rule that nearby paths inherit nothing."""

    SHA = "a" * 64

    def test_representative_mappings(self):
        d = "docling-ingest"
        for method, path, scope in (
            ("POST", "/search", "read"),
            ("GET", "/work/WI-0012", "read"),
            ("PUT", "/work/WI-0012/checkpoint", "ingest"),
            ("DELETE", "/documents/d1", "delete"),
            (("POST", f"/quarantine/{self.SHA}/deny", "quarantine.release")),
            ("POST", "/admin/scan-backfill", "admin"),
        ):
            with self.subTest(method=method, path=path):
                self.assertEqual(operation(d, method, path), scope)

    def test_nearby_paths_have_no_scope(self):
        d = "docling-ingest"
        for method, path in (
            ("GET", "/healthz"),
            ("GET", f"/quarantine/{self.SHA.upper()}"),
            ("POST", f"/quarantine/{self.SHA}/purge"),
            ("GET", "/tickets/search"),
            ("POST", "/work/WI-0012/delete"),
            ("PUT", "/work/WI-0012/close"),
        ):
            with self.subTest(method=method, path=path), self.assertRaises(ValueError):
                operation(d, method, path)
        with self.assertRaises(ValueError):
            operation("ds-kernel", "GET", "/quarantine")


# Service authentication refuses with ValueError; grant verification with PyJWTError.
REFUSED = (ValueError, jwt.PyJWTError)


class ActorSets(unittest.TestCase):
    """The workload token's client must be the grant's actor, from a fixed set."""

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.jwk = public_key(self.key)
        self.configured = json.dumps({"keys": [self.jwk]})
        patcher = mock.patch.object(revocations, "require_current", lambda *_: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def sign(self, typ, claims):
        return jwt.encode(
            claims, self.key, algorithm="EdDSA", headers={"kid": self.jwk["kid"], "typ": typ}
        )

    def service(self, sub, audience):
        now = int(time.time())
        return self.sign(
            workload.WORKLOAD_TYPE,
            {
                "iss": workload.WORKLOAD_ISSUER,
                "sub": sub,
                "aud": audience,
                "iat": now,
                "nbf": now,
                "exp": now + 300,
                "jti": "b" * 32,
                "gen": 1,
            },
        )

    def grant(self, actor, audience, extra=None):
        now = int(time.time())
        return self.sign(
            "beepboop-task+jwt",
            (extra or {})
            | {
                "iss": "discord-link",
                "sub": "0ff0c972-bcca-470f-a26e-607ca24d1ac9",
                "storage_alias": "ops@example.com",
                "aud": audience,
                "actor": actor,
                "task_id": "t",
                "parent_id": "t",
                "resource": "workspace:public",
                "operations": ["read"],
                "iat": now,
                "issued_ns": now * 1_000_000_000,
                "exp": now + 300,
                "task_deadline": now + 900,
                "jti": "c" * 32,
            },
        )

    def check(self, sub, actor, audience="docling-ingest", static="", extra=None, request=None):
        request = request or SimpleNamespace(
            headers={
                "x-service-token": self.service(sub, audience) if sub else static,
                "authorization": "Bearer " + self.grant(actor, audience, extra),
            },
            state=SimpleNamespace(),
        )
        return task_http.verify_request(
            request,
            key=self.configured,
            audience=audience,
            actor_secret=static,
            resource="workspace:public",
            action="read",
        )

    def test_rag_mcp_is_an_actor_on_docling_only(self):
        self.assertEqual(self.check("rag-mcp", "rag-mcp").actor, "rag-mcp")
        self.assertEqual(self.check("discord-bot", "discord-bot").actor, "discord-bot")
        with self.assertRaises(REFUSED):
            self.check("rag-mcp", "rag-mcp", audience="ds-kernel")

    def test_workload_must_be_the_grants_actor(self):
        for sub, actor in (("rag-mcp", "discord-bot"), ("discord-bot", "rag-mcp")):
            with self.subTest(sub=sub, actor=actor), self.assertRaises(REFUSED):
                self.check(sub, actor)

    def test_static_secret_identifies_only_the_bot(self):
        secret = "s" * 40
        self.assertEqual(self.check(None, "discord-bot", static=secret).actor, "discord-bot")
        with self.assertRaises(REFUSED):
            self.check(None, "rag-mcp", static=secret)

    def test_an_approved_grant_is_spent_only_on_its_effect(self):
        approval = {"id": "APR-00000000000a", "tool": "rag_delete", "bind": {"doc_id": "d-91"}}
        request = SimpleNamespace(
            headers={
                "x-service-token": self.service("discord-bot", "docling-ingest"),
                "authorization": "Bearer "
                + self.grant("discord-bot", "docling-ingest", {"approval": approval}),
            },
            state=SimpleNamespace(),
        )
        self.check("discord-bot", "discord-bot", request=request)
        self.assertEqual(request.state.task_approval, approval)
        task_http.require_bound(request.state.task_approval, {"doc_id": "d-91"})
        for observed in ({"doc_id": "d-92"}, {"url": "https://example.org"}, {}):
            with self.subTest(observed=observed), self.assertRaises(ValueError):
                task_http.require_bound(request.state.task_approval, observed)
        # Empty bind is malformed; partial observed cannot skip a pinned field.
        with self.assertRaises(ValueError):
            task_http.require_bound(
                {"id": "APR-00000000000b", "tool": "rag_delete", "bind": {}},
                {"doc_id": "d-91"},
            )
        with self.assertRaises(ValueError):
            task_http.require_bound(
                {
                    "id": "APR-00000000000c",
                    "tool": "rag_delete",
                    "bind": {"doc_id": "d-91", "scope": "private"},
                },
                {"doc_id": "d-91"},
            )
        # Ordinary grants carry no approval and are not constrained by this check.
        plain = SimpleNamespace(
            headers={
                "x-service-token": self.service("discord-bot", "docling-ingest"),
                "authorization": "Bearer " + self.grant("discord-bot", "docling-ingest"),
            },
            state=SimpleNamespace(),
        )
        self.check("discord-bot", "discord-bot", request=plain)
        self.assertIsNone(plain.state.task_approval)
        task_http.require_bound(plain.state.task_approval, {"doc_id": "anything"})


if __name__ == "__main__":
    unittest.main()
