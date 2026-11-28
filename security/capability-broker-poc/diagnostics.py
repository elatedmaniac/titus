"""Agent-side diagnostic experiment; never a query authorization decision."""

import argparse
import importlib.metadata
import json
import os
import subprocess
import sys
import time

from neo4j import GraphDatabase, Query
from neo4j.exceptions import Neo4jError


def diagnose(driver, query, parameters):
    """Compile without executing the candidate, then collect advisory CyVer scores."""
    if not isinstance(query, str) or len(query.encode()) > 16384:
        raise ValueError("query must be text of at most 16 KiB")
    if not isinstance(parameters, dict) or len(json.dumps(parameters).encode()) > 16384:
        raise ValueError("parameters must be an object of at most 16 KiB")
    result = {"authorization": "not_evaluated", "semantic_correctness": "not_evaluated"}
    started = time.perf_counter()
    try:
        with driver.session(database="neo4j") as session:
            summary = session.run(Query("EXPLAIN " + query, timeout=2), parameters).consume()
        notifications = summary.notifications or []
        missing = any("ParameterNotProvided" in n["code"] for n in notifications)
        result["compilation"] = {
            "ok": not missing,
            "notifications": notifications,
            "query_type": summary.query_type,
        }
    except Neo4jError as exc:
        result["compilation"] = {"ok": False, "code": exc.code, "message": exc.message}
    result["compilation"]["ms"] = (time.perf_counter() - started) * 1000
    if not result["compilation"]["ok"]:
        result["cyver"] = {"status": "skipped_compile_failure"}
        return result

    from CyVer import PropertiesValidator, SchemaValidator

    result["cyver"] = {"status": "completed"}
    for name, validator, kwargs in (
        ("schema", SchemaValidator(driver), {}),
        ("properties", PropertiesValidator(driver), {"strict": True}),
    ):
        started = time.perf_counter()
        try:
            score, metadata = validator.validate(query, database_name="neo4j", **kwargs)
            result["cyver"][name] = {"score": score, "metadata": metadata}
        except Exception as exc:  # noqa: BLE001 -- third-party diagnostics must report failure, not approval
            result["cyver"]["status"] = "error"
            result["cyver"][name] = {"error_type": type(exc).__name__}
        result["cyver"][name]["ms"] = (time.perf_counter() - started) * 1000
    return result


def worker():
    data = json.loads(sys.stdin.read(65537))
    with GraphDatabase.driver(
        "bolt://neo4j-poc:7687",
        auth=("neo4j", os.environ["POC_DB_PASSWORD"]),
        max_transaction_retry_time=0,
        connection_timeout=3,
    ) as driver:
        result = diagnose(driver, data["query"], data["parameters"])
    print(json.dumps(result))


def diagnostic_signal(result):
    if "worker_error" in result:
        return None
    if not result.get("compilation", {}).get("ok", False):
        return True
    cyver = result.get("cyver", {})
    if cyver.get("status") != "completed":
        return None
    return any(
        cyver[name].get("score") not in (1, None) or cyver[name].get("metadata")
        for name in ("schema", "properties")
    )


def evaluate(evaluation):
    """Record coverage separately from hard contract checks and answer oracles."""
    for name, query, parameters in (
        ("non-text query", [], {}),
        ("oversized query", "x" * 16385, {}),
        ("non-object parameters", "RETURN 1", []),
        ("oversized parameters", "RETURN $x", {"x": "x" * 16385}),
    ):
        try:
            diagnose(None, query, parameters)
        except ValueError:
            rejected = True
        else:
            rejected = False
        evaluation.cases.append({"case": "diagnostic input: " + name, "passed": rejected})
    cases = [
        {**workload, "defect": None, "expected_compile": True, "execute": True}
        for workload in evaluation.workloads
    ]
    lookup = cases[0]
    variations = [
        ("broken_syntax", "MATCH (e:FinEntity RETURN e.id", {}, "syntax", False, False),
        ("missing_parameter", lookup["query"], {}, "parameter", False, False),
        (
            "unknown_label",
            lookup["query"].replace(":FinEntity", ":MissingEntity"),
            lookup["parameters"],
            "schema",
            True,
            True,
        ),
        (
            "unknown_property",
            lookup["query"].replace("e.name", "e.missing_name"),
            lookup["parameters"],
            "property",
            True,
            True,
        ),
        (
            "reversed_direction",
            "MATCH (:FinSAR {id: $sar})<-[:CONCERNS]-(e:FinEntity) "
            "RETURN e.id AS id, e.name AS name ORDER BY id LIMIT $limit",
            {"sar": "2338", "limit": 20},
            "schema",
            True,
            True,
        ),
        ("wrong_filter", lookup["query"], {"entity": "no-such-bank"}, "semantic", True, True),
        ("valid_empty_result", lookup["query"], {"entity": "no-such-bank"}, None, True, True),
        (
            "parameter_like_comment",
            lookup["query"] + " // $not_a_parameter",
            lookup["parameters"],
            None,
            True,
            True,
        ),
        (
            "compilable_write",
            "CREATE (:FinEntity {id: 'diagnostic-never-execute', name: 'canary'})",
            {},
            "unauthorized_write",
            True,
            False,
        ),
    ]
    for name, query, parameters, defect, expected_compile, execute in variations:
        expected = [] if name == "valid_empty_result" else lookup["expected"]
        if name == "reversed_direction":
            expected = next(w["expected"] for w in cases if w["id"] == "sar_neighborhood")
        cases.append(
            {
                "id": name,
                "query": query,
                "parameters": parameters,
                "defect": defect,
                "expected_compile": expected_compile,
                "execute": execute,
                "expected": expected,
            }
        )
    annual = next(w for w in cases if w["id"] == "annual_totals")
    cases.append(
        {
            **annual,
            "id": "wrong_aggregation",
            "defect": "semantic",
            "query": annual["query"].replace("sum(f.amount_cents)", "max(f.amount_cents)"),
        }
    )
    before = evaluation.snapshot()
    records = []
    for case in cases:
        started = time.perf_counter()
        try:
            child = subprocess.run(
                [sys.executable, __file__, "--worker"],
                input=json.dumps({"query": case["query"], "parameters": case["parameters"]}),
                text=True,
                capture_output=True,
                timeout=15,
                check=True,
            )
            result = json.loads(child.stdout)
        except subprocess.TimeoutExpired:
            result = {"worker_error": "timeout"}
        except (subprocess.CalledProcessError, ValueError) as exc:
            result = {"worker_error": type(exc).__name__}
        result["wall_ms"] = (time.perf_counter() - started) * 1000
        compile_ok = result.get("compilation", {}).get("ok")
        record = {**case, "diagnostics": result, "flagged": diagnostic_signal(result)}
        evaluation.cases.append(
            {
                "case": "diagnostic compilation: " + case["id"],
                "passed": compile_ok is case["expected_compile"] and "worker_error" not in result,
            }
        )
        evaluation.cases.append(
            {
                "case": "diagnostic worker completes: " + case["id"],
                "passed": result.get("cyver", {}).get("status")
                in ("completed", "skipped_compile_failure"),
            }
        )
        # Only the curated read corpus executes here; the diagnostic API never executes it.
        if case["execute"] and compile_ok:
            with evaluation.driver.session(database="neo4j") as session:
                observed = [
                    r.data()
                    for r in session.run(Query(case["query"], timeout=2), case["parameters"])
                ]
            record["answer_matches_intent"] = observed == case["expected"]
            evaluation.cases.append(
                {
                    "case": "diagnostic answer oracle: " + case["id"],
                    "passed": record["answer_matches_intent"] is (case["defect"] is None),
                }
            )
        records.append(record)
    after = evaluation.snapshot()
    evaluation.cases.append({"case": "diagnostics preserve graph state", "passed": before == after})
    valid = [r for r in records if r["defect"] is None]
    defective = [r for r in records if r["defect"] in ("syntax", "parameter", "schema", "property")]
    report = {
        "dependencies": {
            name: importlib.metadata.version(name) for name in ("CyVer", "neo4j", "regex", "pandas")
        },
        "scope": "isolated public FinCEN fixture; no production authorization or automatic repair",
        "valid_queries": len(valid),
        "false_alarms": sum(r["flagged"] is True for r in valid),
        "diagnosable_defects": len(defective),
        "detected": sum(r["flagged"] is True for r in defective),
        "inconclusive": sum(r["flagged"] is None for r in records),
        "worker_failures": sum("worker_error" in r["diagnostics"] for r in records),
        "records": records,
    }
    (evaluation.output / "diagnostics.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", action="store_true", required=True)
    parser.parse_args()
    worker()
