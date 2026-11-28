"""Bounded, intraprocedural origin/version analysis over exported Joern CFGs.

Results describe operands under explicit call models, never auth enforcement.
"""

from collections import deque
from copy import deepcopy
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Value:
    origin: str | None = None
    roots: frozenset = frozenset()


@dataclass
class State:
    env: dict = field(default_factory=dict)
    values: dict = field(default_factory=dict)
    versions: dict = field(default_factory=dict)
    checks: list = field(default_factory=list)
    path: tuple = ()


def validate_spec(spec):
    if not isinstance(spec, dict) or set(spec) != {"checks", "effects"}:
        raise ValueError("Reasoning spec requires checks and effects lists")
    for kind in ("checks", "effects"):
        if not isinstance(spec[kind], list) or len(spec[kind]) > 32:
            raise ValueError("At most 32 check/effect models are allowed")
        for model in spec[kind]:
            if not isinstance(model, dict) or set(model) - {
                "callee",
                "call_id",
                "argument_index",
                "argument_name",
                "property",
                "pure",
            }:
                raise ValueError("Unknown model fields")
            if ("callee" in model) == ("call_id" in model):
                raise ValueError("Select exactly one exact callee or callsite ID")
            if ("argument_index" in model) == ("argument_name" in model):
                raise ValueError("Select exactly one argument index or name")
            if "argument_index" in model and type(model["argument_index"]) is not int:
                raise ValueError("argument_index must be an integer")
            for key in ("callee", "call_id", "argument_name", "property"):
                if key in model and (not isinstance(model[key], str) or not model[key]):
                    raise ValueError(f"{key} must be a nonempty string")
            if "property" not in model or type(model.get("pure")) is not bool:
                raise ValueError("Models require a property and explicit pure boolean assumption")
    return spec


def matches(call, model):
    if "call_id" in model:
        return call["id"] == model["call_id"]
    targets = call.get("callee_candidates", [])
    return len(targets) == 1 and targets[0]["symbol"] == model["callee"]


def snapshot(value, state):
    return {
        "origin": value.origin,
        "versions": {root: state.versions.get(root, "initial") for root in sorted(value.roots)},
    }


def relation(checked, used):
    if checked["origin"] is None or used["origin"] is None:
        return "unknown"
    if checked["origin"] != used["origin"]:
        return "different_origin"
    changes = [
        used["versions"].get(root)
        for root in checked["versions"]
        if used["versions"].get(root) != checked["versions"][root]
    ]
    if any(v is None or v.startswith("unknown:") for v in changes):
        return "unknown"
    return "write_since_check" if changes else "same_origin_no_modeled_write"


def analyze(method, spec, language, max_states=2048):
    validate_spec(spec)
    if type(max_states) is not int or not 1 <= max_states <= 10000:
        raise ValueError("max_states must be 1..10000")
    nodes = {n["id"]: n for n in method.get("ast", [])}
    calls = {c["id"]: c for c in method["calls"]}
    cfg = {n["id"]: [s["id"] for s in n["successors"]] for n in method["cfg"]}
    issues, observations = set(), {}
    selected = {
        kind: {
            key: [model for model in spec[kind] if matches(call, model)]
            for key, call in calls.items()
        }
        for kind in ("checks", "effects")
    }
    coverage = {
        kind: [
            {"model": model, "matched_calls": sum(matches(c, model) for c in calls.values())}
            for model in spec[kind]
        ]
        for kind in ("checks", "effects")
    }
    if not any(selected["effects"].values()):
        issues.add("no_matching_effects")
    if any(n.get("control_type") in ("TRY", "CATCH", "FINALLY", "THROW") for n in nodes.values()):
        issues.add("exception_cfg_not_established")
    initial = State()
    for parameter in method["parameters"]:
        origin = "parameter:" + parameter["id"]
        initial.env[parameter["id"]] = Value(origin, frozenset({origin}))
    queue = deque((entry, deepcopy(initial)) for entry in method.get("entry_nodes", []))
    if not nodes or not queue:
        issues.add("missing_ast_or_cfg_entry")
    visited_calls, steps = set(), 0

    def arguments(node):
        return {a["position"]: a["id"] for a in node.get("arguments", []) if not a["name"]}

    def value_at(key, state):
        return state.values.get(key, Value())

    def selected_argument(call, model, state):
        args = [
            a
            for a in call["arguments"]
            if (
                a["name"] == model["argument_name"]
                if "argument_name" in model
                else a["position"] == model["argument_index"] and not a["name"]
            )
        ]
        if len(args) != 1:
            issues.add("unmatched_or_ambiguous_model_argument")
            return Value()
        value = value_at(args[0]["id"], state)
        if value.origin is None:
            issues.add("unresolved_model_operand")
        return value

    def havoc(state, key):
        roots = set(state.versions)
        for value in (*state.env.values(), *state.values.values()):
            roots.update(value.roots)
        for root in roots:
            state.versions[root] = "unknown:" + key

    def observe(call, model, state):
        used = snapshot(selected_argument(call, model, state), state)
        checks = [c for c in state.checks if c["property"] == model["property"]]
        for check in checks or [None]:
            status = relation(check["value"], used) if check else "no_check_on_modeled_path"
            key = (
                call["id"],
                model["property"],
                check["call_id"] if check else None,
                status,
                repr(check["value"]) if check else None,
                repr(used),
            )
            if key not in observations:
                if len(observations) >= 256:
                    issues.add("observation_limit")
                    continue
                observations[key] = {
                    "effect_call": call["id"],
                    "property": model["property"],
                    "check_call": check["call_id"] if check else None,
                    "relation": status,
                    "checked": check["value"] if check else None,
                    "used": used,
                    "check_result_consumers": check["consumers"] if check else [],
                    "witness_cfg_nodes": list(state.path),
                    "modeled_path_count": 0,
                }
            observations[key]["modeled_path_count"] += 1

    def transfer(node, state):
        key, kind = node["id"], node["kind"]
        if kind == "IDENTIFIER":
            refs = node.get("references", [])
            return state.env.get(refs[0], Value()) if len(refs) == 1 else Value()
        if kind == "LITERAL":
            if node.get("code_truncated", False):
                issues.add("truncated_literal_origin")
                return Value()
            return Value("literal:" + node["code"])
        if kind != "CALL":
            if kind == "UNKNOWN":
                issues.add("frontend_unknown_node")
                havoc(state, key)
            return Value()
        visited_calls.add(key)
        call = calls.get(key, node)
        args = arguments(node)
        if not node["name"].startswith("<operator>"):
            for model in selected["checks"].get(key, []):
                consumers = [
                    {"id": n["id"], "kind": n["kind"], "name": n.get("name")}
                    for n in nodes.values()
                    if key in n.get("children", [])
                ]
                state.checks.append(
                    {
                        "call_id": key,
                        "property": model["property"],
                        "value": snapshot(selected_argument(call, model, state), state),
                        "consumers": consumers,
                    }
                )
            for model in selected["effects"].get(key, []):
                observe(call, model, state)
            models = selected["checks"].get(key, []) + selected["effects"].get(key, [])
            if not models or not all(m["pure"] for m in models):
                issues.add("unmodeled_or_impure_call")
                havoc(state, key)
            return Value()
        name = node["name"]
        if name == "<operator>.assignment":
            lhs, rhs = nodes.get(args.get(1), {}), value_at(args.get(2), state)
            refs = lhs.get("references", [])
            if lhs.get("kind") == "IDENTIFIER" and len(refs) == 1:
                state.env[refs[0]] = rhs
            elif lhs.get("name") in ("<operator>.fieldAccess", "<operator>.indexAccess"):
                base = value_at(arguments(lhs).get(1), state)
                if base.roots:
                    if language in ("python", "javascript"):
                        issues.add("dynamic_setter_effects_unknown")
                        havoc(state, key)
                    for root in base.roots:
                        state.versions[root] = "write:" + key
                else:
                    issues.add("unresolved_write_target")
                    havoc(state, key)
            else:
                issues.add("unsupported_assignment_target")
                havoc(state, key)
            return rhs
        if name == "<operator>.addressOf" and language == "rust":
            inner = nodes.get(args.get(1), {})
            if inner.get("name") == "<operator>.indirection":
                return value_at(arguments(inner).get(1), state)
        if name in ("<operator>.fieldAccess", "<operator>.indexAccess"):
            # Used as a write target, this keeps alias roots without claiming read semantics.
            parents = [
                n
                for n in nodes.values()
                if n.get("name") == "<operator>.assignment" and arguments(n).get(1) == key
            ]
            if not parents:
                issues.add("unmodeled_field_read_or_getter")
                havoc(state, key)
            return Value(None, value_at(args.get(1), state).roots)
        if name in ("<operator>.logicalNot", "<operator>.indirection"):
            # Only Boolean primitive conditions and Rust reborrow pairs are modeled.
            if name.endswith("indirection") and not (
                language == "rust"
                and any(
                    n.get("name") == "<operator>.addressOf" and arguments(n).get(1) == key
                    for n in nodes.values()
                )
            ):
                issues.add("unmodeled_indirection")
                havoc(state, key)
            return Value()
        issues.add("unsupported_operator:" + name)
        havoc(state, key)
        return Value()

    while queue and steps < max_states:
        key, state = queue.popleft()
        steps += 1
        if key in state.path:
            issues.add("cycle_not_unrolled")
            continue
        state.path += (key,)
        node = nodes.get(key)
        if node is None:
            issues.add("missing_cfg_node")
            continue
        state.values[key] = transfer(node, state)
        successors = cfg.get(key, [])
        for successor in successors:
            if steps + len(queue) >= max_states:
                issues.add("state_limit")
                break
            queue.append((successor, deepcopy(state)))
    if queue:
        issues.add("state_limit")
    unseen_effects = [
        key for key, models in selected["effects"].items() if models and key not in visited_calls
    ]
    if unseen_effects:
        issues.add("selected_effect_not_visited")
    return {
        "schema": "value-relations-v1",
        "method": method["symbol"],
        "language": language,
        "status": "partial" if issues else "modeled_paths_explored",
        "enforcement": "not_assessed",
        "issues": sorted(issues),
        "visited_states": steps,
        "max_states": max_states,
        "model_coverage": coverage,
        "unvisited_effects": unseen_effects,
        "observations": list(observations.values()),
        "assumptions": [
            "Explicit check/effect models, including purity, are caller-supplied assumptions",
            "Logical negation models primitive Boolean semantics, not overloaded truthiness",
            "Rust addressOf(indirection(x)) preserves referent provenance, not pointer equality",
        ],
        "limitations": [
            "Intraprocedural bounded CFG-path exploration; no SMT or feasibility proof",
            "Check outcomes and branch polarity are not used to establish enforcement",
            "Different origins need not be unequal runtime values; literal origins preserve source spelling",
            "Alias tracking follows direct assignments and REF edges; heap reads, complex writes and unknown calls are conservative",
            "Frontend exception, closure, async and macro coverage limits still apply",
            "No matched effects is not a passed security requirement",
        ],
    }
