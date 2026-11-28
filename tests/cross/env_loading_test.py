"""Synthetic host loader checks: no real pass entries, .env, or Discord calls."""

import sys as _sys  # noqa: E402
from pathlib import Path as _P  # noqa: E402

_sys.path.insert(0, str(_P(__file__).resolve().parents[2] / "shared"))
from _check import check_true, summary  # noqa: E402

import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def load(root, env_text, *, pass_failure=False, entry="TEST_TOKEN"):
    (root / ".env").write_text(env_text)
    (root / "config").mkdir(exist_ok=True)
    (root / "config/pass-entries.txt").write_text(entry + "\n")
    store = root / "store" / "strands"
    store.mkdir(parents=True, exist_ok=True)
    for file in store.glob("*.gpg"):
        file.unlink()
    (store / (entry + ".gpg")).touch()
    (store / "UNUSED_CREDENTIAL.gpg").touch()
    binary = root / "bin"
    binary.mkdir(exist_ok=True)
    fake = binary / "pass"
    fake.write_text(
        "#!/bin/sh\n" + ("exit 9\n" if pass_failure else "printf 'synthetic-secret\\n'\n")
    )
    fake.chmod(0o700)
    env = {
        "PATH": str(binary) + os.pathsep + os.environ["PATH"],
        "HOME": str(root),
        "PASSWORD_STORE_DIR": str(store.parent),
    }
    return subprocess.run(
        [
            "bash",
            "-c",
            'watch_file() { :; }; source "$1" || exit $?; python -c \'import os,json; print(json.dumps({k:os.environ.get(k) for k in ["PRINCIPALS","TEST_TOKEN","PAYLOAD","BEEPBOOP_DISCORD_CLIENT_ID","UNUSED_CREDENTIAL"]}))\'',
            "loader",
            str(ROOT / ".envrc"),
        ],
        check=False,
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
    )


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    result = load(
        root,
        "PRINCIPALS=\"alice@example.com operator\\nbob@example.com reader\"\nTEST_TOKEN=stale\nBEEPBOOP_DISCORD_CLIENT_ID=123\nPAYLOAD='$(touch escaped) `touch escaped`'\n",
    )
    check_true(result.stderr, result.returncode == 0)
    values = json.loads(result.stdout)
    check_true(
        'values["PRINCIPALS"] == "alice@example.com operator\\nbob@example.com reader"',
        values["PRINCIPALS"] == "alice@example.com operator\nbob@example.com reader",
    )
    check_true(
        'values["TEST_TOKEN"] == "synthetic-secret"', values["TEST_TOKEN"] == "synthetic-secret"
    )
    check_true('values["UNUSED_CREDENTIAL"] is None', values["UNUSED_CREDENTIAL"] is None)
    # Compose reads .env itself: only the host-side allowlist (PRINCIPALS above) stays
    # exported; every other parsed name is unset again, and nothing was executed.
    check_true(
        'values["BEEPBOOP_DISCORD_CLIENT_ID"] is None', values["BEEPBOOP_DISCORD_CLIENT_ID"] is None
    )
    check_true('values["PAYLOAD"] is None', values["PAYLOAD"] is None)
    check_true('not (root / "escaped").exists()', not (root / "escaped").exists())
    check_true(
        'load(root, "TEST_TOKEN=stale\\n", pass_failure=True).returncode != 0',
        load(root, "TEST_TOKEN=stale\n", pass_failure=True).returncode != 0,
    )
    check_true(
        'load(root, "not an assignment\\n").returncode != 0',
        load(root, "not an assignment\n").returncode != 0,
    )
    check_true(
        'load(root, "TEST_TOKEN=stale\\n", entry="invalid-name").returncode != 0',
        load(root, "TEST_TOKEN=stale\n", entry="invalid-name").returncode != 0,
    )

    module = runpy.run_path(str(ROOT / "scripts/discord-smoke.py"))
    config = module["configuration"]
    config.__globals__["__file__"] = str(root / "scripts/discord-smoke.py")
    (root / ".env").write_text("BEEPBOOP_DISCORD_CLIENT_ID='123'\nDISCORD_GUILD_ID='456'\n")
    with patch.dict(os.environ, {"PATH": os.environ["PATH"]}, clear=True):
        check_true(
            'config("BEEPBOOP_DISCORD_CLIENT_ID") == "123"',
            config("BEEPBOOP_DISCORD_CLIENT_ID") == "123",
        )
        check_true('config("DISCORD_GUILD_ID") == "456"', config("DISCORD_GUILD_ID") == "456")
        os.environ["BEEPBOOP_DISCORD_CLIENT_ID"] = "789"
        check_true(
            'config("BEEPBOOP_DISCORD_CLIENT_ID") == "789"',
            config("BEEPBOOP_DISCORD_CLIENT_ID") == "789",
        )

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / "config").mkdir()
    (root / "config/pass-entries.txt").write_text("EXAMPLE_TOKEN\n")
    (root / ".env").write_text("EXAMPLE_TOKEN=must-never-appear-in-audit\n")
    module = runpy.run_path(str(ROOT / "scripts/audit-configuration.py"))
    result = module["audit"](root, root / "empty-store")
    check_true(
        '"must-never-appear-in-audit" not in json.dumps(result)',
        "must-never-appear-in-audit" not in json.dumps(result),
    )
    check_true(
        'result["entries"][0]["name"] == "EXAMPLE_TOKEN"',
        result["entries"][0]["name"] == "EXAMPLE_TOKEN",
    )

raise SystemExit(summary())  # placeholder for the converter
