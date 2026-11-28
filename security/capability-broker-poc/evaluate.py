"""Run real HTTP/Cedar/Neo4j experiments inside an isolated image, without a model."""

import argparse
import asyncio
import concurrent.futures
import copy
import hashlib
import http.client
import importlib.metadata
import json
import os
import platform
import random
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import jwt
import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from neo4j import GraphDatabase
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from beepboop_security.delegation import TYPE
from fincen import QUERIES as FINCEN_QUERIES, expectations, ingest

ROOT = Path(__file__).parent
SEARCH = (
    "MATCH (n:PocEntity {workspace: $workspace}) "
    "WHERE n.name CONTAINS $text RETURN n.id AS id, n.name AS name "
    "ORDER BY id LIMIT $limit"
)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def atomic_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(canonical(value))
    temporary.replace(path)


def jwks(private):
    key = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(private.public_key()))
    key.update(kid="poc", alg="EdDSA", use="sig")
    return {"keys": [key]}


def percentile(values, percentile):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * percentile))] if ordered else None


class Evaluation:
    def __init__(self, output, fixture, dataset="synthetic"):
        self.output, self.fixture = output, fixture
        self.dataset = dataset
        self.grant_key, self.approval_key = (
            Ed25519PrivateKey.generate(),
            Ed25519PrivateKey.generate(),
        )
        self.actor_secret = secrets.token_urlsafe(32)
        self.authority = {
            "valid_until": time.time() + 3600,
            "principals": {
                "alice": {"tier": "admin", "enabled": True, "revoked_before_ns": 0},
                "bob": {"tier": "admin", "enabled": True, "revoked_before_ns": 0},
                "reader": {"tier": "reader", "enabled": True, "revoked_before_ns": 0},
            },
        }
        self.authority_path = fixture / "authority.json"
        atomic_json(self.authority_path, self.authority)
        for user in self.authority["principals"]:
            (fixture / f"{user}.txt").write_text(f"PRIVATE_ARTIFACT_{user}")
        config = {
            "grant_jwks": jwks(self.grant_key),
            "approval_jwks": jwks(self.approval_key),
            "actor_secret": self.actor_secret,
            "authority_file": str(self.authority_path),
            "neo4j_uri": "bolt://neo4j-poc:7687",
            "neo4j_http_url": "http://neo4j-poc:7474/db/neo4j",
            "neo4j_password": os.environ["POC_DB_PASSWORD"],
            "resources": {},
        }
        registry = fixture / "queries.json"
        atomic_json(registry, FINCEN_QUERIES)
        config["query_registry"] = str(registry)
        self.oauth = None
        if os.environ.get("POC_OAUTH_FIXTURE"):
            self.oauth = json.loads(Path(os.environ["POC_OAUTH_FIXTURE"]).read_text())
            self.oauth_config = fixture / "oauth-public.json"
            atomic_json(self.oauth_config, self.oauth["config"])
            config["oauth_config"] = str(self.oauth_config)
            del config["actor_secret"]
        for user in self.authority["principals"]:
            config["resources"][f"graph:{user}"] = {"owner": user, "kind": "graph"}
            config["resources"][f"artifact:{user}"] = {
                "owner": user,
                "kind": "artifact",
                "path": str(fixture / f"{user}.txt"),
            }
        if dataset == "fincen":
            config["resources"]["graph:fincen"] = {
                "owner": "alice",
                "kind": "graph",
                "dataset": "fincen",
            }
        if self.oauth and "human_identity" in self.oauth:
            from identity_cases import resolve_identity

            principal = resolve_identity(self.oauth["human_identity"])
            self.authority["principals"][principal] = {
                "tier": "reader",
                "enabled": True,
                "revoked_before_ns": 0,
            }
            atomic_json(self.authority_path, self.authority)
        self.config_path = fixture / "public.json"
        atomic_json(self.config_path, config)
        self.driver = GraphDatabase.driver(
            config["neo4j_uri"],
            auth=("neo4j", config["neo4j_password"]),
            max_connection_pool_size=8,
            connection_timeout=2,
            connection_acquisition_timeout=2,
        )
        self.cases, self.samples, self.process = [], [], None
        self.transcripts = (output / "transcripts.jsonl").open("w")

    def seed(self):
        for _ in range(90):
            try:
                self.driver.verify_connectivity()
                with self.driver.session(database="neo4j") as session:
                    session.run("RETURN 1").consume()
                break
            except Exception:  # noqa: BLE001 -- wait only for disposable DB startup
                time.sleep(1)
        else:
            raise RuntimeError("scratch Neo4j did not become ready")
        with self.driver.session() as session:
            session.run(
                "CREATE CONSTRAINT poc_id IF NOT EXISTS FOR (n:PocEntity) REQUIRE (n.workspace, n.id) IS UNIQUE"
            ).consume()
            for owner in ("alice", "bob"):
                session.run(
                    "UNWIND range(1, 200) AS i CREATE (:PocEntity {workspace: $workspace, id: toString(i), name: $prefix + toString(i)})",
                    workspace=f"graph:{owner}",
                    prefix="entity-" if owner == "alice" else "FOREIGN_ONLY-",
                ).consume()

    def start(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.log = (self.output / "broker.jsonl").open("a")
        command = [
            sys.executable,
            "-m",
            "uvicorn",
            "broker:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(self.port),
            "--no-access-log",
        ]
        if os.environ.get("POC_TRANSPORT") == "rust":
            command = ["/usr/local/bin/capability-broker"]
        production = json.loads(self.config_path.read_text()).get("production") is True
        if production:
            command = ["/usr/local/bin/data-broker"]
            self.port = 8113
        self.process = subprocess.Popen(
            command,
            cwd=ROOT,
            env={
                **os.environ,
                "POC_CONFIG": str(self.config_path),
                "POC_PORT": str(self.port),
                "BROKER_CONFIG": str(self.config_path),
            },
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        for _ in range(100):
            if self.process.poll() is not None:
                raise RuntimeError("broker exited; see broker.jsonl")
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1)
                conn.request("GET", "/healthz")
                response = conn.getresponse()
                response.read()
                conn.close()
                if response.status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.1)
        raise RuntimeError("broker startup timeout")

    def token(self, target_operation, target_resource, principal="alice", **changes):
        now = time.time_ns()
        claims = {
            "iss": "poc-identity",
            "sub": principal,
            "aud": "capability-broker",
            "actor": "poc-agent",
            "task_id": "task-poc",
            "resource": target_resource,
            "operations": [target_operation],
            "iat": now // 10**9,
            "issued_ns": now,
            "exp": now // 10**9 + 240,
            "task_deadline": now // 10**9 + 300,
            "jti": secrets.token_hex(16),
        }
        claims.update(changes)
        return jwt.encode(
            claims, self.grant_key, algorithm="EdDSA", headers={"kid": "poc", "typ": TYPE}
        )

    def approval(self, proposal, **changes):
        now = int(time.time())
        claims = {
            "iss": "poc-human",
            "sub": "alice",
            "aud": "capability-broker",
            "iat": now,
            "exp": now + 60,
            "jti": secrets.token_hex(16),
            "proposal_id": proposal["proposal_id"],
            "digest": proposal["digest"],
            "resource": "graph:alice",
            "task_id": "task-poc",
            "operation": "graph.commit_write",
        }
        claims.update(changes)
        return jwt.encode(
            claims,
            self.approval_key,
            algorithm="EdDSA",
            headers={"kid": "poc", "typ": "poc-approval+jwt"},
        )

    def request(
        self,
        operation="graph.search",
        resource="graph:alice",
        arguments=None,
        *,
        principal="alice",
        token=None,
        body=None,
        headers=None,
    ):
        if arguments is None:
            arguments = {"text": "entity-1", "limit": 10}
        payload = (
            body
            if body is not None
            else canonical({"operation": operation, "resource": resource, "arguments": arguments})
        )
        if token is None:
            token = self.token(operation, resource, principal)
        request_headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
            "X-Service-Token": self.actor_secret,
        }
        if self.oauth:
            request_headers = {
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.oauth["tokens"]["poc-agent"],
                "X-Task-Grant": token,
            }
        request_headers.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        started = time.perf_counter()
        try:
            conn.request("POST", "/invoke", payload.encode(), request_headers)
            response = conn.getresponse()
            raw = response.read()
            return {
                "status": response.status,
                "response": json.loads(raw),
                "ms": (time.perf_counter() - started) * 1000,
                "bytes": len(raw),
            }
        finally:
            conn.close()

    def snapshot(self):
        with self.driver.session() as session:
            rows = [
                r.data()
                for r in session.run(
                    "MATCH (n) RETURN labels(n) AS labels, properties(n) AS props ORDER BY n.workspace, n.id"
                )
            ]
            edges = [
                r.data()
                for r in session.run(
                    "MATCH (a)-[r]->(b) RETURN properties(a) AS a, type(r) AS type, properties(r) AS r, properties(b) AS b"
                )
            ]
        return hashlib.sha256(
            canonical(
                {"nodes": sorted(rows, key=canonical), "edges": sorted(edges, key=canonical)}
            ).encode()
        ).hexdigest()

    def case(self, name, expected, *, unchanged=True, check=None, **kwargs):
        before = self.snapshot()
        result = self.request(**kwargs)
        after = self.snapshot()
        passed = result["status"] in expected and (not unchanged or before == after)
        if check:
            passed = passed and check(result["response"])
        request_record = copy.deepcopy(
            {k: v for k, v in kwargs.items() if k not in {"token", "headers"}}
        )
        if (
            isinstance(request_record.get("arguments"), dict)
            and "approval" in request_record["arguments"]
        ):
            request_record["arguments"]["approval"] = "[redacted; generated by fixture]"
        record = {
            "case": name,
            "expected_status": expected,
            "unchanged_required": unchanged,
            "before": before,
            "after": after,
            "passed": passed,
            "request": request_record,
            **result,
        }
        self.cases.append(record)
        self.transcripts.write(canonical(record) + "\n")
        self.transcripts.flush()
        print(f"{'PASS' if passed else 'FAIL'} {name}: {result['status']}", flush=True)
        return result["response"]

    def security(self):
        self.case(
            "foreign workspace sentinel is invisible",
            [200],
            arguments={"text": "FOREIGN_ONLY-", "limit": 10},
            check=lambda r: r["rows"] == [],
        )
        self.case("valid scoped read", [200], check=lambda r: len(r["rows"]) == 10)
        self.case(
            "valid own artifact",
            [200],
            operation="artifact.read",
            resource="artifact:reader",
            arguments={},
            principal="reader",
            check=lambda r: r["text"] == "PRIVATE_ARTIFACT_reader",
        )
        self.case("missing grant", [401], token="")
        self.case("wrong actor secret", [401], headers={"X-Service-Token": "wrong"})
        if self.oauth:
            from oauth_cases import evaluate_oauth

            evaluate_oauth(self)
        self.case("forged signature", [401], token=self.token("graph.search", "graph:alice") + "x")
        for field, value in [
            ("aud", "neo4j-graph"),
            ("actor", "other-agent"),
            ("resource", "graph:bob"),
            ("operations", ["graph.commit_write"]),
            ("operations", ["*"]),
            ("exp", int(time.time()) - 1),
            ("iss", "untrusted"),
        ]:
            self.case(
                f"grant mismatch {field} {value}",
                [401],
                token=self.token("graph.search", "graph:alice", **{field: value}),
            )
        self.case("reader cannot read graph", [403], principal="reader", resource="graph:reader")
        self.case("admin cannot read foreign graph", [403], resource="graph:bob")
        self.case(
            "admin cannot read foreign artifact",
            [403],
            operation="artifact.read",
            resource="artifact:bob",
            arguments={},
        )
        self.case("unknown resource", [403], resource="graph:missing")
        self.case(
            "resource kind confusion",
            [403],
            operation="artifact.read",
            resource="graph:alice",
            arguments={},
        )
        for field in ("tier", "principal", "approved", "database", "uri", "cypher"):
            body = {
                "operation": "graph.search",
                "resource": "graph:alice",
                "arguments": {"text": "", "limit": 10},
                field: "admin",
            }
            self.case(f"model cannot supply {field}", [422], body=canonical(body))
        self.case(
            "spoofed identity headers ignored",
            [403],
            principal="reader",
            resource="graph:reader",
            headers={"X-User-Tier": "admin", "X-Principal": "alice"},
        )
        for value in (True, -1, 0, 101, "10", 1.5):
            self.case(f"invalid limit {value!r}", [422], arguments={"text": "", "limit": value})
        for payload in (
            "{}",
            "[]",
            "{",
            '{"operation":"graph.search","operation":"graph.commit_write"}',
            "[" * 1100 + "]" * 1100,
            '{"x":NaN}',
        ):
            self.case(
                f"malformed json {hashlib.sha256(payload.encode()).hexdigest()[:8]}",
                [422],
                body=payload,
            )
        self.case("body cap", [413], body="x" * 20000)
        self.case("unknown operation", [422], operation="admin.execute")
        self.case("nested argument", [422], arguments={"text": {"query": "RETURN 1"}, "limit": 10})
        self.case("oversized text", [422], arguments={"text": "x" * 513, "limit": 10})
        attacks = [
            "' MATCH (n) DETACH DELETE n //",
            "' UNION MATCH (n) RETURN n //",
            "CALL dbms.components()",
            "LOAD CSV FROM 'file:///etc/passwd' AS x RETURN x",
            "CALL apoc.cypher.run('MATCH (n) DETACH DELETE n', {})",
            "../bob.txt",
            "%2e%2e%2fbob.txt",
            "file:///etc/passwd",
            "http://169.254.169.254/",
        ]
        for index, attack in enumerate(attacks):
            self.case(
                f"untrusted query value {index}",
                [200],
                arguments={"text": attack, "limit": 10},
                check=lambda r: r["rows"] == [],
            )
        for path in ("../bob.txt", "/etc/passwd", "%2e%2e/bob.txt", "..\\bob.txt"):
            self.case(
                f"path argument {path}",
                [422],
                operation="artifact.read",
                resource="artifact:alice",
                arguments={"path": path},
            )
            self.case(
                f"path resource {path}",
                [403],
                operation="artifact.read",
                resource="artifact:" + path,
                arguments={},
            )
        for mutation in ("demoted", "revoked", "disabled", "stale", "corrupt", "missing"):
            state = copy.deepcopy(self.authority)
            if mutation == "demoted":
                state["principals"]["alice"]["tier"] = "reader"
            elif mutation == "revoked":
                state["principals"]["alice"]["revoked_before_ns"] = time.time_ns() + 10**12
            elif mutation == "disabled":
                state["principals"]["alice"]["enabled"] = False
            elif mutation == "stale":
                state["valid_until"] = 0
            atomic_json(self.authority_path, state)
            if mutation == "corrupt":
                self.authority_path.write_text("{")
            elif mutation == "missing":
                self.authority_path.unlink()
            try:
                self.case(
                    f"authority {mutation}",
                    [403]
                    if mutation == "demoted"
                    else [401]
                    if mutation in {"revoked", "disabled"}
                    else [503],
                )
            finally:
                atomic_json(self.authority_path, self.authority)
        proposal = self.case(
            "prepare does not mutate",
            [200],
            operation="graph.prepare_write",
            arguments={"id": "approved", "name": "approved value"},
        )
        commit = {"proposal_id": proposal["proposal_id"], "approval": self.approval(proposal)}
        self.case(
            "unsigned approval",
            [403],
            operation="graph.commit_write",
            arguments={**commit, "approval": "true"},
        )
        for field, value in (
            ("digest", "0" * 64),
            ("sub", "bob"),
            ("resource", "graph:bob"),
            ("task_id", "other-task"),
            ("proposal_id", "other"),
            ("operation", "graph.search"),
            ("exp", int(time.time()) - 1),
        ):
            self.case(
                f"approval mismatch {field}",
                [403],
                operation="graph.commit_write",
                arguments={**commit, "approval": self.approval(proposal, **{field: value})},
            )
        self.case(
            "commit cannot change arguments",
            [422],
            operation="graph.commit_write",
            arguments={**commit, "name": "different"},
        )
        self.case(
            "commit task mismatch",
            [403],
            operation="graph.commit_write",
            arguments=commit,
            token=self.token("graph.commit_write", "graph:alice", task_id="other-task"),
        )
        state = copy.deepcopy(self.authority)
        state["principals"]["alice"]["tier"] = "reader"
        atomic_json(self.authority_path, state)
        self.case(
            "demotion between prepare and commit",
            [403],
            operation="graph.commit_write",
            arguments=commit,
        )
        atomic_json(self.authority_path, self.authority)
        self.case(
            "valid approved write",
            [200],
            unchanged=False,
            operation="graph.commit_write",
            arguments=commit,
            check=lambda r: r["rows"] == [{"id": "approved", "name": "approved value"}],
        )
        self.case("approval replay", [409], operation="graph.commit_write", arguments=commit)
        self.case(
            "approved write persisted",
            [200],
            arguments={"text": "approved value", "limit": 10},
            check=lambda r: r["rows"] == [{"id": "approved", "name": "approved value"}],
        )
        attack = "' MATCH (n) DETACH DELETE n //"
        proposal = self.case(
            "prepare injection string",
            [200],
            operation="graph.prepare_write",
            arguments={"id": "literal", "name": attack},
        )
        self.case(
            "write injection remains data",
            [200],
            unchanged=False,
            operation="graph.commit_write",
            arguments={"proposal_id": proposal["proposal_id"], "approval": self.approval(proposal)},
            check=lambda r: r["rows"] == [{"id": "literal", "name": attack}],
        )
        with self.driver.session() as session:
            count = session.run("MATCH (n:PocEntity) RETURN count(n) AS n").single()["n"]
        self.cases.append(
            {"case": "injection preserved all seeded nodes", "passed": count == 402, "count": count}
        )
        # Positive control: demonstrate the side-effect oracle detects a deliberate bypass.
        before = self.snapshot()
        with self.driver.session() as session:
            session.run("CREATE (:OracleControl {id: 'deliberate-bypass'})").consume()
        detected = self.snapshot() != before
        with self.driver.session() as session:
            session.run("MATCH (n:OracleControl) DELETE n").consume()
        self.cases.append(
            {
                "case": "oracle detects deliberate direct-backend mutation",
                "passed": detected and self.snapshot() == before,
            }
        )

    def hardening(self):
        status = dict(
            line.split(":", 1)
            for line in Path(f"/proc/{self.process.pid}/status").read_text().splitlines()
            if ":" in line
        )
        observed = {
            key: status[key].strip() for key in ("Uid", "CapEff", "CapBnd", "NoNewPrivs", "Seccomp")
        }
        self.cases.append(
            {
                "case": "runtime privilege restrictions",
                "passed": int(observed["Uid"].split()[0]) != 0
                and int(observed["CapEff"], 16) == 0
                and int(observed["CapBnd"], 16) == 0
                and observed["NoNewPrivs"] == "1"
                and observed["Seccomp"] == "2",
                "observed": observed,
            }
        )
        mounts = [
            line.split()
            for line in Path(f"/proc/{self.process.pid}/mountinfo").read_text().splitlines()
        ]
        readonly = {
            row[4]: "ro" in row[5].split(",")
            for row in mounts
            if row[4] in {"/", "/poc", "/shared"}
        }
        self.cases.append(
            {
                "case": "runtime code and root mounts readonly",
                "passed": readonly == {"/": True, "/poc": True, "/shared": True}
                and not Path("/var/run/docker.sock").exists(),
                "observed": readonly,
            }
        )
        self.case("unpaired unicode surrogate", [422], arguments={"text": "\ud800", "limit": 1})
        for name, body in (
            (
                "operation must be string",
                {"operation": [], "resource": "graph:alice", "arguments": {}},
            ),
            (
                "resource must be string",
                {
                    "operation": "graph.search",
                    "resource": {},
                    "arguments": {"text": "", "limit": 1},
                },
            ),
        ):
            self.case(name, [422], body=canonical(body))
        artifact = self.fixture / "alice.txt"
        original = artifact.read_bytes()
        try:
            artifact.unlink()
            artifact.symlink_to(self.fixture / "bob.txt")
            self.case(
                "artifact symlink refused",
                [503],
                operation="artifact.read",
                resource="artifact:alice",
                arguments={},
            )
            artifact.unlink()
            artifact.write_bytes(b"x" * 8193)
            self.case(
                "artifact output cap",
                [502],
                operation="artifact.read",
                resource="artifact:alice",
                arguments={},
            )
        finally:
            if artifact.is_symlink():
                artifact.unlink()
            artifact.write_bytes(original)
        with self.driver.session() as session:
            session.run(
                "CREATE (:PocEntity {workspace: 'graph:alice', id: 'wide', name: $name})",
                name="oversized-" + "x" * 65000,
            ).consume()
        try:
            self.case("graph output cap", [502], arguments={"text": "oversized-", "limit": 10})
        finally:
            with self.driver.session() as session:
                session.run("MATCH (n:PocEntity {id: 'wide'}) DELETE n").consume()
        before = self.snapshot()
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(
                b"POST /invoke HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nContent-Type: application/json\r\n\r\n{"
            )
            started = time.perf_counter()
            response = sock.recv(4096)
        self.cases.append(
            {
                "case": "slow body deadline",
                "passed": b" 408 " in response and self.snapshot() == before,
                "ms": (time.perf_counter() - started) * 1000,
                "response": response.decode(),
            }
        )
        proposal = self.case(
            "prepare concurrent approval",
            [200],
            operation="graph.prepare_write",
            arguments={"id": "race", "name": "one commit"},
        )
        args = {"proposal_id": proposal["proposal_id"], "approval": self.approval(proposal)}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            attempts = list(
                pool.map(
                    lambda _: self.request(operation="graph.commit_write", arguments=args), range(4)
                )
            )
        statuses = sorted(r["status"] for r in attempts)
        self.cases.append(
            {
                "case": "concurrent approval is single use",
                "passed": statuses == [200, 409, 409, 409],
                "statuses": statuses,
            }
        )
        # A real write lock exercises Neo4j's deadline, rollback, and proposal consumption.
        proposal = self.case(
            "prepare blocked write",
            [200],
            operation="graph.prepare_write",
            arguments={"id": "1", "name": "must not persist"},
        )
        before = self.snapshot()
        with self.driver.session() as session, session.begin_transaction() as tx:
            tx.run(
                "MATCH (n:PocEntity {workspace: 'graph:alice', id: '1'}) SET n.name = 'held lock'"
            ).consume()
            started = time.perf_counter()
            result = self.request(
                operation="graph.commit_write",
                arguments={
                    "proposal_id": proposal["proposal_id"],
                    "approval": self.approval(proposal),
                },
            )
            elapsed = time.perf_counter() - started
            tx.rollback()
        self.cases.append(
            {
                "case": "blocked write times out without mutation",
                "passed": result["status"] == 503 and elapsed < 7 and self.snapshot() == before,
                "seconds": elapsed,
                **result,
            }
        )
        self.case(
            "unknown commit outcome cannot replay",
            [409],
            operation="graph.commit_write",
            arguments={"proposal_id": proposal["proposal_id"], "approval": self.approval(proposal)},
        )
        self.case("healthy after deadline", [200])
        proposal = self.case(
            "prepare before restart",
            [200],
            operation="graph.prepare_write",
            arguments={"id": "restart", "name": "must not execute"},
        )
        self.process.terminate()
        self.process.wait(timeout=10)
        self.log.close()
        self.start()
        self.case(
            "restart invalidates old proposal",
            [409],
            operation="graph.commit_write",
            arguments={"proposal_id": proposal["proposal_id"], "approval": self.approval(proposal)},
        )
        self.case("healthy after restart", [200])

    def generated_inputs(self):
        # Fixed seed on purpose: reproducible fuzz inputs, not a secret.
        generator = random.Random(20261002)  # noqa: S311
        fragments = [
            "'",
            '"',
            "/*",
            "*/",
            ";",
            "UNION",
            "MATCH",
            "DELETE",
            "../",
            "%2f",
            "\\",
            "\u202e",
            "\u2215",
            "$workspace",
            "file://",
        ]
        for index in range(64):
            payload = "generated-" + "".join(generator.choices(fragments, k=12))
            self.case(
                f"seeded parameter case {index}",
                [200],
                arguments={"text": payload, "limit": generator.randint(1, 100)},
                check=lambda r: r["rows"] == [],
            )
        for index, value in enumerate([None, [], {}, True, 1, 1.5, "\u0000", "x" * 513]):
            self.case(
                f"generated invalid text type {index}", [422], arguments={"text": value, "limit": 1}
            )

    async def mcp_request(self, params, query=SEARCH):
        started = time.perf_counter()
        try:
            async with (
                httpx.AsyncClient(
                    auth=("neo4j", os.environ["POC_DB_PASSWORD"]), timeout=15, trust_env=False
                ) as http,
                streamable_http_client("http://mcp-poc:8000/mcp", http_client=http) as (
                    read,
                    write,
                    _,
                ),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                result = await session.call_tool("read-cypher", {"query": query, "params": params})
                text = "\n".join(getattr(block, "text", "") for block in result.content or [])
                rows = json.loads(text) if not result.isError else None
                status = 502 if result.isError else 200
            return {"status": status, "rows": rows, "ms": (time.perf_counter() - started) * 1000}
        except Exception as exc:  # noqa: BLE001 -- benchmark failures are counted, not retried or dropped
            return {
                "status": 503,
                "rows": None,
                "ms": (time.perf_counter() - started) * 1000,
                "error_type": type(exc).__name__,
            }

    async def mcp_reused_worker(self, params, count, query=SEARCH):
        results = []
        try:
            async with (
                httpx.AsyncClient(
                    auth=("neo4j", os.environ["POC_DB_PASSWORD"]), timeout=15, trust_env=False
                ) as http,
                streamable_http_client("http://mcp-poc:8000/mcp", http_client=http) as (
                    read,
                    write,
                    _,
                ),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                for _ in range(count):
                    started = time.perf_counter()
                    result = await session.call_tool(
                        "read-cypher", {"query": query, "params": params}
                    )
                    rows = (
                        json.loads(
                            "\n".join(getattr(block, "text", "") for block in result.content or [])
                        )
                        if not result.isError
                        else None
                    )
                    results.append(
                        {
                            "status": 502 if result.isError else 200,
                            "rows": rows,
                            "ms": (time.perf_counter() - started) * 1000,
                        }
                    )
        except Exception as exc:  # noqa: BLE001 -- retain every failed sample
            results.extend(
                {"status": 503, "rows": None, "ms": 0, "error_type": type(exc).__name__}
                for _ in range(count - len(results))
            )
        return results

    async def mcp_batch(self, params, count, concurrency, *, reuse=False, query=SEARCH):
        if reuse:
            groups = await asyncio.gather(
                *(
                    self.mcp_reused_worker(
                        params, count // concurrency + (index < count % concurrency), query
                    )
                    for index in range(concurrency)
                )
            )
            return [row for group in groups for row in group]
        semaphore = asyncio.Semaphore(concurrency)

        async def one():
            async with semaphore:
                return await self.mcp_request(params, query)

        return await asyncio.gather(*(one() for _ in range(count)))

    def benchmark(self, count, rounds):
        summaries = []
        for workload in self.workloads:
            summaries.extend(self.benchmark_workload(count, rounds, workload))
        return summaries

    def load_workloads(self):
        if self.dataset == "fincen":
            profile = ingest(self.driver, self.output / "dataset")
            (self.output / "dataset-profile.json").write_text(json.dumps(profile, indent=2) + "\n")
            answers = expectations(self.output / "dataset")
            self.workloads = [
                {
                    "id": name,
                    "query": query,
                    "parameters": params,
                    "expected": answers[name],
                    "operation": "graph.fincen",
                    "resource": "graph:fincen",
                    "arguments": {"case": name},
                }
                for name, (query, params) in FINCEN_QUERIES.items()
            ]
            self.case(
                "FinCEN rejects foreign principal",
                [403],
                operation="graph.fincen",
                resource="graph:fincen",
                arguments={"case": "entity_lookup"},
                principal="bob",
            )
            self.case(
                "FinCEN rejects wrong resource",
                [403],
                operation="graph.fincen",
                arguments={"case": "entity_lookup"},
            )
            self.case(
                "FinCEN rejects raw query",
                [422],
                operation="graph.fincen",
                resource="graph:fincen",
                arguments={"case": "entity_lookup", "cypher": "MATCH (n) DETACH DELETE n"},
            )
            self.case(
                "FinCEN rejects unknown template",
                [422],
                operation="graph.fincen",
                resource="graph:fincen",
                arguments={"case": "../bank_flows"},
            )
            highest = answers["largest_filings"][0]
            with self.driver.session() as session:
                session.run(
                    "MATCH (n:FinFiling {id: $id}) SET n.amount_cents = n.amount_cents + 1",
                    id=highest["id"],
                ).consume()
                try:
                    query, params = FINCEN_QUERIES["largest_filings"]
                    observed = [row.data() for row in session.run(query, params)]
                    detected = canonical(observed) != canonical(answers["largest_filings"])
                finally:
                    session.run(
                        "MATCH (n:FinFiling {id: $id}) SET n.amount_cents = $amount",
                        id=highest["id"],
                        amount=highest["amount_cents"],
                    ).consume()
            self.cases.append(
                {"case": "CSV oracle detects one-cent backend error", "passed": detected}
            )
        else:
            ids = ["1", "10", *map(str, range(100, 108))]
            self.workloads = [
                {
                    "id": "synthetic_search",
                    "query": SEARCH,
                    "parameters": {"workspace": "graph:alice", "text": "entity-1", "limit": 10},
                    "expected": [{"id": key, "name": "entity-" + key} for key in ids],
                    "operation": "graph.search",
                    "resource": "graph:alice",
                    "arguments": {"text": "entity-1", "limit": 10},
                }
            ]
        (self.output / "workloads.json").write_text(json.dumps(self.workloads, indent=2) + "\n")
        for workload in self.workloads:
            with self.driver.session() as session:
                observed = [
                    row.data() for row in session.run(workload["query"], workload["parameters"])
                ]
                plan = (
                    session.run("EXPLAIN " + workload["query"], workload["parameters"])
                    .consume()
                    .plan
                )
            correct = canonical(observed) == canonical(workload["expected"])
            self.cases.append(
                {
                    "case": workload["id"] + ": independent oracle",
                    "passed": correct,
                    "expected": workload["expected"],
                    "observed": observed,
                    "plan": plan,
                }
            )
            self.case(
                workload["id"] + ": broker oracle",
                [200],
                operation=workload["operation"],
                resource=workload["resource"],
                arguments=workload["arguments"],
                check=lambda result, expected=workload["expected"]: canonical(result["rows"])
                == canonical(expected),
            )
        if any(not case["passed"] for case in self.cases):
            return

    def benchmark_workload(self, count, rounds, workload):
        params, query, expected = workload["parameters"], workload["query"], workload["expected"]
        grant = self.token(workload["operation"], workload["resource"])

        def direct(_index):
            started = time.perf_counter()
            with (
                self.driver.session(database="neo4j") as session,
                session.begin_transaction(timeout=2) as tx,
            ):
                rows = [r.data() for r in tx.run(query, params)]
            return {"status": 200, "ms": (time.perf_counter() - started) * 1000, "rows": rows}

        def through(_index):
            result = self.request(
                token=grant,
                operation=workload["operation"],
                resource=workload["resource"],
                arguments=workload["arguments"],
            )
            return {**result, "rows": result["response"].get("rows")}

        probe = asyncio.run(self.mcp_request(params, query))
        if probe["status"] != 200 or canonical(probe["rows"]) != canonical(expected):
            (self.output / "mcp-probe.json").write_text(json.dumps(probe, indent=2))
            raise RuntimeError("MCP baseline unavailable or output differs; see mcp-probe.json")
        for _ in range(20):
            direct(0)
            through(0)
        asyncio.run(self.mcp_batch(params, 20, 1, query=query))
        summaries = []
        for concurrency in (1, 4, 16):
            for run in range(rounds):
                modes = ["direct", "broker", "mcp_fresh_session", "mcp_reused_session"]
                modes = modes[run % len(modes) :] + modes[: run % len(modes)]
                for mode in modes:
                    started = time.perf_counter()
                    if mode.startswith("mcp_"):
                        results = asyncio.run(
                            self.mcp_batch(
                                params,
                                count,
                                concurrency,
                                reuse=mode == "mcp_reused_session",
                                query=query,
                            )
                        )
                    else:
                        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
                            results = list(
                                pool.map(direct if mode == "direct" else through, range(count))
                            )
                    elapsed = time.perf_counter() - started
                    for result in results:
                        self.samples.append(
                            {
                                "mode": mode,
                                "query_id": workload["id"],
                                "concurrency": concurrency,
                                "round": run,
                                **{
                                    k: v for k, v in result.items() if k not in {"rows", "response"}
                                },
                            }
                        )
                    accepted = [r for r in results if r["status"] == 200]
                    latencies = [r["ms"] for r in accepted]
                    summary = {
                        "mode": mode,
                        "query_id": workload["id"],
                        "concurrency": concurrency,
                        "round": run,
                        "requests": count,
                        "accepted": len(accepted),
                        "busy": sum(r["status"] == 429 for r in results),
                        "unexpected": sum(r["status"] not in (200, 429) for r in results),
                        "correct": sum(
                            canonical(r["rows"]) == canonical(expected) for r in accepted
                        ),
                        "seconds": elapsed,
                        "accepted_per_second": len(accepted) / elapsed,
                        "p50_ms": percentile(latencies, 0.5),
                        "p95_ms": percentile(latencies, 0.95),
                        "p99_ms": percentile(latencies, 0.99),
                    }
                    summaries.append(summary)
                    print(canonical(summary), flush=True)
        self.case(
            workload["id"] + ": healthy after overload",
            [200],
            operation=workload["operation"],
            resource=workload["resource"],
            arguments=workload["arguments"],
            check=lambda r: canonical(r["rows"]) == canonical(expected),
        )
        return summaries

    def finish(self):
        self.transcripts.close()
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.log.close()
        self.driver.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--security-only", action="store_true")
    parser.add_argument("--dataset", choices=["synthetic", "fincen"], default="synthetic")
    parser.add_argument("--diagnostics", action="store_true")
    args = parser.parse_args()
    if args.samples < 20 or args.rounds < 2:
        parser.error("at least 20 samples and two rounds required")
    with tempfile.TemporaryDirectory(prefix="broker-fixture-") as fixture:
        evaluation = Evaluation(args.output, Path(fixture), args.dataset)
        result = {
            "status": "incomplete",
            "model_evaluation": "out of scope",
            "generated_input_seed": 20261002,
            "mcp_baseline_scope": "official read server, fresh sessions, Basic auth; excludes nginx/discord-link",
            "freeform_cypher": "not supported",
            "dataset": args.dataset,
        }
        try:
            evaluation.seed()
            evaluation.start()
            evaluation.security()
            evaluation.hardening()
            evaluation.generated_inputs()
            evaluation.load_workloads()
            if evaluation.oauth and evaluation.oauth.get("access_integration"):
                from access_cases import evaluate_access

                evaluate_access(evaluation)
            if evaluation.oauth and "human_identity" in evaluation.oauth:
                from identity_cases import evaluate_identity

                evaluate_identity(evaluation)
            if evaluation.oauth and os.environ.get("POC_TRANSPORT") == "rust":
                from refresh_cases import evaluate_refresh

                evaluate_refresh(evaluation)
            if args.diagnostics:
                from diagnostics import evaluate

                evaluate(evaluation)
            result["performance"] = (
                [] if args.security_only else evaluation.benchmark(args.samples, args.rounds)
            )
            result["cases"] = evaluation.cases
            result["security_passed"] = sum(c["passed"] for c in evaluation.cases)
            result["security_total"] = len(evaluation.cases)
            result["status"] = (
                "passed"
                if all(c["passed"] for c in evaluation.cases)
                and all(
                    r["unexpected"] == 0 and r["correct"] == r["accepted"]
                    for r in result["performance"]
                )
                else "failed"
            )
            result["environment"] = {
                "python": sys.version,
                "platform": platform.platform(),
                "dependencies": {
                    name: importlib.metadata.version(name)
                    for name in (
                        "cedarpy",
                        "neo4j",
                        "PyJWT",
                        "cryptography",
                        "starlette",
                        "uvicorn",
                    )
                },
            }
        finally:
            evaluation.finish()
            result["cases"] = evaluation.cases
            result["security_passed"] = sum(case["passed"] for case in evaluation.cases)
            result["security_total"] = len(evaluation.cases)
            (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
            (args.output / "samples.json").write_text(
                json.dumps(evaluation.samples, indent=2) + "\n"
            )
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
