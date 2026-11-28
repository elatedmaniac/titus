"""Names-only environment/pass reference audit; never decrypts or emits values."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
KEY = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=", re.M)


def audit(root=ROOT, store=None):
    store = store or Path(
        os.environ.get("PASSWORD_STORE_DIR", str(Path.home() / ".password-store"))
    )
    env_names = set(KEY.findall((root / ".env").read_text())) if (root / ".env").exists() else set()
    pass_names = {path.stem for path in (store / "strands").glob("*.gpg")}
    loaded = {
        line
        for line in (root / "config/pass-entries.txt").read_text().splitlines()
        if line and not line.startswith("#")
    }
    files = []
    for area in [
        "scripts",
        "discord-bot/app",
        "docling/app",
        "ds-kernel/app",
        "rag-mcp/app",
        "monitoring",
        "data-broker",
        "control-plane/src",
        "sandbox-broker/src",
        "security/capability-broker-poc/authn-rust/src",
    ]:
        for path in (root / area).rglob("*"):
            if (
                path.is_file()
                and path.suffix in {".py", ".rs", ".sh", ".json", ".yml", ".yaml"}
                and "tests" not in path.parts
                and path.name != Path(__file__).name
            ):
                files.append(path)
    files.extend(root.glob("docker-compose*.yml"))
    result = []
    for name in sorted(env_names | pass_names | loaded):
        references = []
        token = re.compile(r"\b" + re.escape(name) + r"\b")
        for path in files:
            if token.search(path.read_text()):
                references.append(str(path.relative_to(root)))
        result.append(
            {
                "name": name,
                "in_dotenv": name in env_names,
                "in_pass": name in pass_names,
                "pass_auto_loaded": name in loaded,
                "references": sorted(references),
            }
        )
    return {
        "scope": "Names and repository references only. References can be declarations or test/setup use; absence does not establish non-use by external systems or local skills.",
        "entries": result,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    content = json.dumps(audit(), indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content)
    else:
        print(content, end="")


if __name__ == "__main__":
    main()
