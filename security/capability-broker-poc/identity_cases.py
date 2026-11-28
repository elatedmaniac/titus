"""Explicit test identity binding followed by real Rust broker authorization."""

import copy
import json
import time
import uuid


def resolve_identity(observation):
    now = int(time.time())
    if observation.get("source") != "local-keycloak-admin-session-observation":
        raise ValueError("Unknown trusted observation source")
    issued, expires = observation["observed_at"], observation["expires_at"]
    if not issued <= now < expires or not 0 < expires - issued <= 600:
        raise ValueError("Identity observation expired or invalid")
    binding = observation["binding"]
    for field in ("issuer", "subject"):
        if not isinstance(observation.get(field), str) or not observation[field]:
            raise ValueError("Missing identity")
        if observation[field] != binding[field]:
            raise ValueError("External identity has no explicit local binding")
    return str(uuid.UUID(binding["principal"]))


def evaluate_identity(evaluation):
    from evaluate import atomic_json

    observation = evaluation.oauth["human_identity"]
    principal = resolve_identity(observation)
    resource, operation = "graph:fincen", "graph.fincen"
    workload = evaluation.workloads[0]
    arguments = workload["arguments"]

    def issue(identity):
        resolved = resolve_identity(identity)
        return evaluation.token(
            operation,
            resource,
            resolved,
            exp=min(int(time.time()) + 240, identity["expires_at"]),
        )

    for name, changes in (
        ("changed issuer", {"issuer": "https://untrusted.example.invalid"}),
        ("changed subject", {"subject": "unbound-subject"}),
        ("expired observation", {"expires_at": int(time.time()) - 1}),
        ("unknown source", {"source": "agent-supplied"}),
    ):
        rejected = False
        try:
            issue({**observation, **changes})
        except ValueError:
            rejected = True
        evaluation.cases.append(
            {
                "case": "Human identity binding rejects " + name,
                "passed": rejected,
                "phase": "trusted-host-binding; no HTTP request",
            }
        )
    decorated = {**observation, "email": "another@example.invalid", "tier": "admin"}
    evaluation.cases.append(
        {
            "case": "Human identity binding ignores email and claimed tier",
            "passed": resolve_identity(decorated) == principal,
            "phase": "trusted-host-binding; no HTTP request",
        }
    )
    grant = issue(observation)

    def case(name, expected, **kwargs):
        return evaluation.case(
            "Human delegation " + name,
            expected,
            operation=kwargs.pop("operation", operation),
            resource=kwargs.pop("resource", resource),
            arguments=kwargs.pop("arguments", arguments),
            token=kwargs.pop("token", grant),
            **kwargs,
        )

    original = copy.deepcopy(evaluation.authority)
    original_config = json.loads(evaluation.config_path.read_text())

    def restart(config):
        evaluation.process.terminate()
        evaluation.process.wait(timeout=10)
        evaluation.log.close()
        atomic_json(evaluation.config_path, config)
        evaluation.start()

    try:
        owned = copy.deepcopy(original_config)
        owned["resources"][resource]["owner"] = principal
        restart(owned)
        case("login alone does not grant graph tier", [403])
        # Explicit fixture permission, never derived from provider/email claims.
        evaluation.authority["principals"][principal]["tier"] = "admin"
        atomic_json(evaluation.authority_path, evaluation.authority)
        case(
            "scoped FinCEN answer matches oracle",
            [200],
            check=lambda r: r["rows"] == workload["expected"],
        )
        case("foreign graph rejected", [401], resource="graph:bob")
        case(
            "foreign owner rejected despite broader signed scope",
            [403],
            resource="graph:bob",
            token=evaluation.token(operation, "graph:bob", principal),
        )
        case(
            "write outside read grant rejected",
            [401],
            operation="graph.prepare_write",
            arguments={"id": "1", "name": "forbidden"},
        )
        case(
            "wrong runtime actor rejected",
            [401],
            headers={"Authorization": "Bearer " + evaluation.oauth["tokens"]["other-agent"]},
        )
        case("missing human grant rejected", [401], headers={"X-Task-Grant": ""})
        evaluation.authority["principals"][principal]["enabled"] = False
        atomic_json(evaluation.authority_path, evaluation.authority)
        case("live local disable rejects existing grant", [401])
        evaluation.authority["principals"][principal]["enabled"] = True
        evaluation.authority["principals"][principal]["revoked_before_ns"] = time.time_ns()
        atomic_json(evaluation.authority_path, evaluation.authority)
        case("revocation rejects existing grant", [401])
    finally:
        evaluation.authority = original
        atomic_json(evaluation.authority_path, original)
        restart(original_config)
