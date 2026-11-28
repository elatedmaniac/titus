"""Isolated capability-broker experiment; never mount production credentials."""

import hashlib
import hmac
import json
import os
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import cedarpy
import jwt
from neo4j import GraphDatabase, Query
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from beepboop_security.admission import Admission, Limited
from beepboop_security.body_limit import BodyLimit
from beepboop_security.delegation import trusted_key, verify_grant
from fincen import QUERIES as FINCEN_QUERIES

ROOT = Path(__file__).parent
CONFIG = Path(os.environ.get("POC_CONFIG", "/fixture/public.json"))
SEARCH = (
    "MATCH (n:PocEntity {workspace: $workspace}) "
    "WHERE n.name CONTAINS $text RETURN n.id AS id, n.name AS name "
    "ORDER BY id LIMIT $limit"
)
WRITE = (
    "MERGE (n:PocEntity {workspace: $workspace, id: $id}) "
    "SET n.name = $name RETURN n.id AS id, n.name AS name"
)


class Refused(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def strict_json(data):
    def constant(_value):
        raise ValueError("nonfinite number")

    return json.loads(data, object_pairs_hook=unique_object, parse_constant=constant)


def exact(value, fields):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise Refused(422, "invalid_shape")


def bounded_text(value, maximum, *, empty=False):
    try:
        size = len(value.encode("utf-8")) if isinstance(value, str) else maximum + 1
    except UnicodeEncodeError:
        raise Refused(422, "invalid_text") from None
    if (
        not isinstance(value, str)
        or size > maximum
        or (not empty and not value)
        or any(ord(char) < 32 for char in value)
    ):
        raise Refused(422, "invalid_text")
    return value


def search_args(args):
    exact(args, {"text", "limit"})
    bounded_text(args["text"], 512, empty=True)
    if type(args["limit"]) is not int or not 1 <= args["limit"] <= 100:
        raise Refused(422, "invalid_limit")


def write_args(args):
    exact(args, {"id", "name"})
    bounded_text(args["id"], 64)
    bounded_text(args["name"], 512)


def fincen_args(args):
    exact(args, {"case"})
    name = bounded_text(args["case"], 64)
    if name not in FINCEN_QUERIES:
        raise Refused(422, "unknown_query_case")


def commit_args(args):
    exact(args, {"proposal_id", "approval"})
    bounded_text(args["proposal_id"], 64)
    bounded_text(args["approval"], 4096)


@dataclass(frozen=True)
class Operation:
    kind: str
    validator: object
    handler: str


OPERATIONS = {
    "graph.fincen": Operation("graph", fincen_args, "fincen_query"),
    "graph.search": Operation("graph", search_args, "search"),
    "graph.prepare_write": Operation("graph", write_args, "prepare"),
    "graph.commit_write": Operation("graph", commit_args, "commit"),
    "artifact.read": Operation("artifact", lambda args: exact(args, set()), "artifact"),
}


class Broker:
    def __init__(self):
        self.config = strict_json(CONFIG.read_text())
        policy = (ROOT / "policy.cedar").read_text()
        schema = (ROOT / "policy.cedarschema").read_text()
        if not cedarpy.validate_policies(policy, schema).validation_passed:
            raise RuntimeError("invalid policy")
        self.policy, self.schema = (
            cedarpy.PolicySet.from_str(policy),
            cedarpy.Schema.from_str(schema),
        )
        self.driver = GraphDatabase.driver(
            self.config["neo4j_uri"],
            auth=("neo4j", self.config["neo4j_password"]),
            max_connection_pool_size=8,
            connection_timeout=2,
            connection_acquisition_timeout=2,
            max_transaction_retry_time=0,
        )
        self.budgets = {
            kind: Admission(total=8, per_user=4, starts=100000, window=60)
            for kind in ("graph", "artifact")
        }
        self.lock = threading.Lock()
        self.authn_slots = threading.BoundedSemaphore(8)
        self.proposals = {}

    def authenticate_service(self, token):
        if not self.authn_slots.acquire(blocking=False):
            raise Limited()
        try:
            result = subprocess.run(
                ["/usr/local/bin/broker-authn", self.config["oauth_config"]],
                input=token,
                text=True,
                capture_output=True,
                timeout=2,
                check=False,
            )
        finally:
            self.authn_slots.release()
        if result.returncode == 1:
            raise Refused(401, "invalid_access_token")
        if result.returncode != 0:
            raise Refused(503, "oauth_unavailable")
        return json.loads(result.stdout)["actor"]

    def authorize(self, token, operation, resource, actor="poc-agent"):
        try:
            state = strict_json(Path(self.config["authority_file"]).read_text())
            if state["valid_until"] <= time.time():
                raise ValueError("stale authority")

            def current(principal, issued):
                entry = state["principals"][principal]
                if not entry["enabled"] or issued <= entry["revoked_before_ns"]:
                    raise ValueError("revoked")

            context = verify_grant(
                token,
                jwks=self.config["grant_jwks"],
                issuer="poc-identity",
                audience="capability-broker",
                authenticated_actor=actor,
                operation=operation,
                resource=resource,
                require_current=current,
            )
            principal = context.principal_id
            tier = state["principals"][principal]["tier"]
        except jwt.InvalidTokenError:
            raise Refused(401, "invalid_grant") from None
        except (OSError, ValueError, KeyError, TypeError):
            raise Refused(503, "authority_unavailable") from None
        target = self.config["resources"].get(resource)
        if not target or target["kind"] != OPERATIONS[operation].kind:
            raise Refused(403, "resource_denied")
        user = {"type": "Broker::User", "id": principal}
        owner = {"type": "Broker::User", "id": target["owner"]}
        decision = cedarpy.is_authorized(
            {
                "principal": f"Broker::User::{json.dumps(principal)}",
                "action": f"Broker::Action::{json.dumps(operation)}",
                "resource": f"Broker::Resource::{json.dumps(resource)}",
                "context": {},
            },
            self.policy,
            [
                {"uid": user, "attrs": {"tier": tier}, "parents": []},
                {
                    "uid": {"type": "Broker::Resource", "id": resource},
                    "attrs": {"owner": {"__entity": owner}},
                    "parents": [],
                },
            ],
            schema=self.schema,
        )
        if not decision.allowed:
            raise Refused(403, "policy_denied")
        return context, target

    def execute(self, body, token, actor="poc-agent"):
        exact(body, {"operation", "resource", "arguments"})
        operation = bounded_text(body["operation"], 64)
        resource = bounded_text(body["resource"], 128)
        spec = OPERATIONS.get(operation)
        if spec is None:
            raise Refused(422, "unknown_operation")
        spec.validator(body["arguments"])
        started = time.perf_counter()
        context, target = self.authorize(token, operation, resource, actor)
        authorized = time.perf_counter()
        with self.budgets[spec.kind].admit(context.principal_id):
            result = getattr(self, spec.handler)(body, context, target, token)
        if len(canonical(result).encode()) > 65536:
            raise Refused(502, "output_limit")
        return result, {
            "authorization_ms": (authorized - started) * 1000,
            "adapter_ms": (time.perf_counter() - authorized) * 1000,
        }

    def search(self, body, _context, _target, _token):
        params = {"workspace": body["resource"], **body["arguments"]}
        return self.read_rows(SEARCH, params)

    def fincen_query(self, body, _context, target, _token):
        if body["resource"] != "graph:fincen" or target.get("dataset") != "fincen":
            raise Refused(403, "dataset_denied")
        query, params = FINCEN_QUERIES[body["arguments"]["case"]]
        return self.read_rows(query, params)

    def read_rows(self, query, params):
        with (
            self.driver.session(database="neo4j") as session,
            session.begin_transaction(timeout=2) as tx,
        ):
            rows = []
            size = 0
            for record in tx.run(query, params):
                row = record.data()
                size += len(canonical(row).encode())
                if size > 60000:
                    raise Refused(502, "output_limit")
                rows.append(row)
        return {"rows": rows}

    def prepare(self, body, context, _target, _token):
        params = {"workspace": body["resource"], **body["arguments"]}
        with self.driver.session(database="neo4j") as session:
            session.run(Query("EXPLAIN " + WRITE, timeout=2), params).consume()
        binding = {
            "principal": context.principal_id,
            "task_id": context.task_id,
            "resource": body["resource"],
            "operation": "graph.commit_write",
            "query": WRITE,
            "parameters": params,
        }
        digest = hashlib.sha256(canonical(binding).encode()).hexdigest()
        with self.lock:
            now = time.time()
            self.proposals = {k: v for k, v in self.proposals.items() if v["expires"] > now}
            if len(self.proposals) >= 256:
                raise Refused(429, "proposal_capacity")
            proposal_id = uuid.uuid4().hex
            self.proposals[proposal_id] = {
                **binding,
                "digest": digest,
                "expires": min(now + 120, context.expires_at),
                "used": False,
            }
        return {"proposal_id": proposal_id, "digest": digest, "preview": binding}

    def commit(self, body, context, _target, token):
        args = body["arguments"]
        with self.lock:
            proposal = self.proposals.get(args["proposal_id"])
            if proposal is None or proposal["used"] or proposal["expires"] <= time.time():
                raise Refused(409, "proposal_unavailable")
            if (
                proposal["principal"] != context.principal_id
                or proposal["task_id"] != context.task_id
                or proposal["resource"] != body["resource"]
            ):
                raise Refused(403, "proposal_binding")
            try:
                approval = jwt.decode(
                    args["approval"],
                    trusted_key(
                        args["approval"],
                        self.config["approval_jwks"],
                        token_type="poc-approval+jwt",
                    ),
                    algorithms=["EdDSA"],
                    issuer="poc-human",
                    audience="capability-broker",
                    options={"require": ["exp", "iat", "sub", "jti"], "strict_aud": True},
                )
                expected = {
                    "sub": context.principal_id,
                    "task_id": context.task_id,
                    "proposal_id": args["proposal_id"],
                    "digest": proposal["digest"],
                    "resource": body["resource"],
                    "operation": "graph.commit_write",
                }
                if any(approval.get(key) != value for key, value in expected.items()):
                    raise ValueError("approval binding")
                if approval["exp"] > proposal["expires"] or approval["exp"] - approval["iat"] > 120:
                    raise ValueError("approval lifetime")
            except (jwt.InvalidTokenError, ValueError, TypeError):
                raise Refused(403, "approval_denied") from None
            self.authorize(token, body["operation"], body["resource"], context.actor)
            # Consume before dispatch: unknown commit outcomes cannot be replayed.
            proposal["used"] = True
        try:
            with (
                self.driver.session(database="neo4j") as session,
                session.begin_transaction(timeout=2) as tx,
            ):
                rows = [r.data() for r in tx.run(WRITE, proposal["parameters"])]
                if len(rows) != 1:
                    raise Refused(409, "write_impact")
                tx.commit()
        except Exception:  # noqa: BLE001 -- commit failures have deliberately unknown outcomes
            raise Refused(503, "commit_outcome_unknown") from None
        return {"rows": rows, "proposal_id": args["proposal_id"]}

    def artifact(self, _body, _context, target, _token):
        # Only operator-configured filenames are resolved; model arguments contain no paths.
        fd = os.open(target["path"], os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            content = source.read(8193)
        if len(content) > 8192:
            raise Refused(502, "output_limit")
        return {"text": content.decode("utf-8")}


broker = Broker()


async def invoke(request: Request):
    started = time.perf_counter()
    status, result, operation = 500, {"error": "internal_error"}, "invalid"
    timings = {}
    try:
        oauth = "oauth_config" in broker.config
        grant_header = "x-task-grant" if oauth else "authorization"
        service_header = "authorization" if oauth else "x-service-token"
        for header in (grant_header, service_header, "content-type"):
            if len(request.headers.getlist(header)) != 1:
                raise Refused(401, "invalid_headers")
        if oauth:
            access = request.headers["authorization"]
            if (
                "x-service-token" in request.headers
                or not access.startswith("Bearer ")
                or len(access) > 8199
            ):
                raise Refused(401, "invalid_access_token")
            actor = await run_in_threadpool(broker.authenticate_service, access[7:])
            token = request.headers["x-task-grant"]
        else:
            if not hmac.compare_digest(
                request.headers["x-service-token"], broker.config["actor_secret"]
            ):
                raise Refused(401, "invalid_actor")
            authorization = request.headers["authorization"]
            if not authorization.startswith("Bearer "):
                raise Refused(401, "invalid_grant")
            actor, token = "poc-agent", authorization[7:]
        if not token or len(token) > 8192:
            raise Refused(401, "invalid_grant")
        if request.headers["content-type"] != "application/json":
            raise Refused(415, "content_type")
        try:
            body = strict_json(await request.body())
        except (ValueError, RecursionError):
            raise Refused(422, "invalid_json") from None
        if (
            isinstance(body, dict)
            and isinstance(body.get("operation"), str)
            and body["operation"] in OPERATIONS
        ):
            operation = body["operation"]
        result, timings = await run_in_threadpool(broker.execute, body, token, actor)
        status = 200
    except Refused as exc:
        status, result = exc.status, {"error": exc.code}
    except Limited:
        status, result = 429, {"error": "busy"}
    except Exception as exc:  # noqa: BLE001 -- all unexpected dependency failures close the gate
        status, result = 503, {"error": "dependency_unavailable"}
        print(canonical({"event": "dependency_failure", "type": type(exc).__name__}), flush=True)
    elapsed = (time.perf_counter() - started) * 1000
    print(
        canonical(
            {"event": "request", "operation": operation, "status": status, "ms": elapsed, **timings}
        ),
        flush=True,
    )
    return JSONResponse(result, status_code=status, headers={"Cache-Control": "no-store"})


async def health(_request):
    return JSONResponse({"status": "poc", "operations": sorted(OPERATIONS)})


app = BodyLimit(
    Starlette(routes=[Route("/invoke", invoke, methods=["POST"]), Route("/healthz", health)]),
    {("POST", "/invoke"): 16384},
    read_timeout=2,
)
