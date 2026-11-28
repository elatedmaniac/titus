"""Require a clean control run and a named failing check for each guard mutation."""

import datetime
import json
import subprocess
import sys
import uuid
from pathlib import Path

from mutations import MUTATIONS

SOURCE = Path(__file__).resolve().parent
ROOT = SOURCE.parents[1]


def main():
    stamp = (
        datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    )
    output = ROOT / ".agents/benchmarks/runs/capability-broker" / ("mutation-suite-" + stamp)
    output.mkdir(parents=True)
    results = []
    print(f"Mutation evidence: {output}", flush=True)
    for name in [None, *MUTATIONS]:
        command = [sys.executable, str(SOURCE / "run.py"), "--security-only"]
        if name:
            command.extend(["--mutation", name])
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=660, check=False
        )
        log = completed.stdout + completed.stderr
        (output / f"{name or 'control'}.log").write_text(log)
        paths = [
            line.removeprefix("Evidence: ")
            for line in completed.stdout.splitlines()
            if line.startswith("Evidence: ")
        ]
        verdict = {"mutation": name, "passed": False, "exit_code": completed.returncode}
        if len(paths) == 1:
            evidence = Path(paths[0])
            verdict["evidence"] = str(evidence)
            if (evidence / "results.json").exists():
                result = json.loads((evidence / "results.json").read_text())
                manifest = json.loads((evidence / "manifest.json").read_text())
                clean = not manifest.get("cleanup_failures") and not manifest.get("timeout")
                if name is None:
                    verdict["passed"] = (
                        clean and completed.returncode == 0 and result["status"] == "passed"
                    )
                else:
                    target = MUTATIONS[name][3]
                    failures = [
                        case["case"] for case in result.get("cases", []) if not case["passed"]
                    ]
                    target_case = next(
                        (case for case in result.get("cases", []) if case["case"] == target), {}
                    )
                    verdict.update(
                        expected_failure=target,
                        observed_failures=failures,
                        target_status=target_case.get("status"),
                    )
                    verdict["passed"] = (
                        clean
                        and completed.returncode == 1
                        and result["status"] == "failed"
                        and target in failures
                        and target_case.get("status") == 200
                    )
        results.append(verdict)
        (output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        print(json.dumps(verdict), flush=True)
        if name is None and not verdict["passed"]:
            break
    passed = len(results) == len(MUTATIONS) + 1 and all(row["passed"] for row in results)
    print(f"{'passed' if passed else 'failed'}: {output}", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
