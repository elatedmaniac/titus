"""A workflow that builds one image stage runs only when that stage's inputs change, and
its path filter names every input: each file the stage copies in, its Dockerfile, and the
workflow file itself. An input missing from the filter would let a change skip its check.
"""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
# workflow, Dockerfile, build context (relative to the repo), the last stage it builds
BUILDS = [
    ("rust.yml", "control-plane/Dockerfile", ".", "check"),
    ("go.yml", "discord-bot/Dockerfile", "discord-bot", "reasoner"),
]


def filters(workflow: str) -> dict[str, list[str]]:
    """`paths` under each trigger of `workflow`: {"pull_request": [...], "push": [...]}."""
    found: dict[str, list[str]] = {}
    trigger, listing = None, False
    for line in (ROOT / ".github/workflows" / workflow).read_text().splitlines():
        if line.startswith("jobs:"):
            break
        if match := re.fullmatch(r"  (\w+):.*", line):
            trigger, listing = match.group(1), False
        elif re.fullmatch(r"    paths:", line):
            listing = True
            found[trigger] = []
        elif listing and (match := re.fullmatch(r"    - '?([^']+)'?", line)):
            found[trigger].append(match.group(1))
        elif listing and not line.startswith("    -"):
            listing = False
    return found


def inputs(dockerfile: str, context: str, stage: str) -> list[str]:
    """Repo-relative sources copied from the build context up to the end of `stage`."""
    sources, reached = [], False
    for line in (ROOT / dockerfile).read_text().splitlines():
        if line.startswith("FROM "):
            if reached:
                break
            reached = line.rstrip().endswith(f" AS {stage}")
        elif line.startswith("COPY ") and "--from=" not in line:
            for source in line.split()[1:-1]:
                sources.append((Path(context) / source).as_posix().rstrip("/"))
    assert reached, f"{dockerfile} has no stage {stage}"
    return sources


def covered(path: str, patterns: list[str]) -> bool:
    return any(
        path == p or (p.endswith("/**") and (path + "/").startswith(p[:-2])) for p in patterns
    )


class PathFilters(unittest.TestCase):
    def test_each_build_workflow_is_filtered_to_its_stage_inputs(self):
        for workflow, dockerfile, context, stage in BUILDS:
            triggers = filters(workflow)
            needed = [
                *inputs(dockerfile, context, stage),
                dockerfile,
                f".github/workflows/{workflow}",
            ]
            for trigger in ("pull_request", "push"):
                with self.subTest(workflow=workflow, trigger=trigger):
                    patterns = triggers.get(trigger)
                    self.assertTrue(patterns, "no path filter")
                    missing = [path for path in needed if not covered(path, patterns)]
                    self.assertEqual(missing, [])

    def test_a_filter_names_only_paths_that_exist(self):
        for workflow, *_ in BUILDS:
            for patterns in filters(workflow).values():
                for pattern in patterns:
                    with self.subTest(workflow=workflow, pattern=pattern):
                        self.assertTrue((ROOT / pattern.removesuffix("/**")).exists())

    def test_coverage_is_by_directory_not_by_prefix_of_a_name(self):
        self.assertTrue(covered("control-plane/src", ["control-plane/**"]))
        self.assertTrue(covered("ds-kernel/policies", ["ds-kernel/policies/**"]))
        self.assertFalse(covered("control-plane-old/src", ["control-plane/**"]))
        self.assertFalse(covered("ds-kernel/session_query.py", ["ds-kernel/policies/**"]))


if __name__ == "__main__":
    unittest.main()
