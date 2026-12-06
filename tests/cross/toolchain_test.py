"""mise.toml gives a contributor the toolchain the images build with. The versions are written
in both places (a Dockerfile cannot read mise.toml), so this fails when one moves alone.
"""

from pathlib import Path
import re
import subprocess
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
MISE = tomllib.loads((ROOT / "mise.toml").read_text())


def image_versions(image: str) -> set[str]:
    """Every version of `image` a tracked Dockerfile builds from, e.g. {"1.100"}."""
    tracked = subprocess.check_output(
        ["git", "ls-files", "Dockerfile", "*/Dockerfile"], cwd=ROOT, text=True
    ).splitlines()
    found = set()
    for name in tracked:
        found |= set(re.findall(rf"^FROM {image}:([0-9][0-9.]*)", (ROOT / name).read_text(), re.M))
    return found


def pinned(tool: str) -> str:
    value = MISE["tools"][tool]
    return value["version"] if isinstance(value, dict) else value


class Toolchain(unittest.TestCase):
    def test_host_versions_are_the_ones_the_images_build_with(self):
        for tool, image in (("go", "golang"), ("rust", "rust"), ("node", "node")):
            with self.subTest(tool=tool):
                self.assertEqual({pinned(tool)}, image_versions(image))

    def test_rust_comes_with_the_components_the_checks_call(self):
        self.assertEqual(MISE["tools"]["rust"]["components"], "clippy,rustfmt")

    def test_python_is_the_floor_the_linter_targets(self):
        target = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["ruff"][
            "target-version"
        ]
        self.assertEqual("py" + pinned("python").replace(".", ""), target)
        doctor = (ROOT / "scripts/doctor.py").read_text()
        major, minor = pinned("python").split(".")
        self.assertIn(f"MINIMUM_PYTHON = ({major}, {minor})", doctor)

    def test_no_tool_floats(self):
        for tool in MISE["tools"]:
            with self.subTest(tool=tool):
                self.assertRegex(pinned(tool), r"^[0-9]")

    def test_every_task_runs_something_that_exists(self):
        for name, task in MISE["tasks"].items():
            runs = task["run"] if isinstance(task["run"], list) else [task["run"]]
            for run in runs:
                for path in re.findall(r"\b(scripts/[\w.-]+)", run):
                    with self.subTest(task=name, path=path):
                        self.assertTrue((ROOT / path).is_file())
                for directory in re.findall(r"--prefix (\S+)", run):
                    with self.subTest(task=name, directory=directory):
                        self.assertTrue((ROOT / directory / "package.json").is_file())

    def test_setup_installs_every_front_end_the_doctor_checks(self):
        doctor = (ROOT / "scripts/doctor.py").read_text()
        listed = re.search(r"FRONT_ENDS = \(([^)]*)\)", doctor).group(1)
        setup = " ".join(MISE["tasks"]["setup"]["run"])
        self.assertEqual(
            sorted(re.findall(r'"([\w-]+)"', listed)),
            sorted(re.findall(r"npm --prefix (\S+) ci", setup)),
        )


if __name__ == "__main__":
    unittest.main()
