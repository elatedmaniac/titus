"""The secret scan finds each credential shape this project handles, wherever it appears.

Every sample is generated at run time and is never a real credential: nothing here could be
committed as a literal without the scan (and GitHub's push protection) refusing it.
Explicit invocation; requires Docker and the Gitleaks image scripts/check-secrets.sh pins.
"""

import base64
import json
from pathlib import Path
import re
import secrets
import string
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
IMAGE = re.search(
    r"^\s+(\S+/gitleaks:\S+@sha256:[0-9a-f]{64})",
    (ROOT / "scripts/check-secrets.sh").read_text(),
    re.M,
).group(1)
LETTERS = string.ascii_letters + string.digits
URLSAFE = LETTERS + "-_"


def chars(n, alphabet=LETTERS):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def tunnel_token():
    body = {
        "a": secrets.token_hex(16),
        "t": "e4f5f5b5-0000-4000-8000-" + secrets.token_hex(6),
        "s": base64.b64encode(secrets.token_bytes(32)).decode(),
    }
    return base64.b64encode(json.dumps(body, separators=(",", ":")).encode()).decode()


def jwt():
    parts = (
        b'{"alg":"EdDSA","typ":"JWT"}',
        json.dumps({"iss": "urn:x", "sub": chars(12), "exp": 1999999999}).encode(),
        secrets.token_bytes(64),
    )
    return ".".join(base64.urlsafe_b64encode(p).decode().rstrip("=") for p in parts)


# name -> (the line as it might appear in a file, the rule that must report it). The shapes
# are split in the source so this file holds no token-shaped literal itself.
def samples():
    return {
        # With no telling name beside them: a command line, a URL, a header, a log line.
        "tunnel token in a command": (
            "command: tunnel run --token " + tunnel_token(),
            "cloudflare-tunnel-token",
        ),
        "google client secret": (
            "returned GOC" + "SPX-" + chars(28, URLSAFE),
            "google-oauth-client-secret",
        ),
        "google access token": (
            "sent ya" + "29." + chars(120, URLSAFE),
            "google-oauth-access-token",
        ),
        "google refresh token": (
            "stored 1/" + "/0" + chars(60, URLSAFE),
            "google-oauth-refresh-token",
        ),
        "docker access token": (
            "login with dckr" + "_pat_" + chars(27, URLSAFE),
            "docker-access-token",
        ),
        "tavily key": ("used tv" + "ly-" + chars(32), "tavily-api-key"),
        "hugging face token": ("pulled with h" + "f_" + chars(34), "huggingface-token"),
        "discord webhook": (
            "https://discord.com/api/web"
            + "hooks/1"
            + chars(18, string.digits)
            + "/"
            + chars(68, URLSAFE),
            "discord-webhook-url",
        ),
        "discord bot token": (
            "started as "
            + base64.b64encode(b"1234567890123456789").decode().rstrip("=")
            + "."
            + chars(6)
            + "."
            + chars(38, URLSAFE),
            "discord-bot-token",
        ),
        "bearer header": (
            'curl -H "Authorization: Bearer ' + chars(48, URLSAFE) + '"',
            "http-bearer-token",
        ),
        "bearer hex key": ("Authorization: Bearer " + secrets.token_hex(16), "http-bearer-token"),
        "signed token": ("got " + jwt(), "jwt"),
        # The value on the next line, indented: YAML, and pretty-printed JSON.
        "yaml value on the next line": (
            "FEC_API_KEY:\n  " + secrets.token_hex(20),
            "credential-by-name",
        ),
        "json value on the next line": (
            '"refresh_token":\n    "' + chars(60, URLSAFE) + '"',
            "oauth-field-value",
        ),
        # Outside test code a hyphenated phrase may be a passphrase, so it is reported.
        "passphrase by name": (
            "OFFSHORE_GRAPH_PASSWORD="
            + "-".join(chars(6, string.ascii_lowercase) for _ in range(4)),
            "credential-by-name",
        ),
        # Beside one of the names this stack gives its credentials (.env.example, pass).
        "service token by name": (
            "DOCLING_AGENT_TOKEN=" + chars(43, URLSAFE),
            "credential-by-name",
        ),
        "database password by name": ("TICKETS_DB_PASSWORD=" + chars(32), "credential-by-name"),
        # Letters only: nothing but the name says it is a credential.
        "letters-only password by name": (
            "CONGRESS_DB_PASSWORD=" + chars(32, string.ascii_letters),
            "credential-by-name",
        ),
        "letters-only oauth secret": (
            '"client_secret": "' + chars(40, string.ascii_letters) + '"',
            "oauth-field-value",
        ),
        "token with PUBLIC_KEY in its value": (
            "RAG_MCP_TOKEN=" + chars(12) + "PUBLIC_KEY" + chars(12),
            "credential-by-name",
        ),
        "api key by name": ("FRED_API_KEY=" + secrets.token_hex(16), "credential-by-name"),
        "oauth client secret in json": (
            '{"client_secret": "' + chars(40) + '"}',
            "oauth-field-value",
        ),
        "signing seed by name": (
            "LINK_TOKEN_SIGNING_KEY="
            + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="),
            "credential-by-name",
        ),
    }


# What the tree is full of and must not be reported.
HARMLESS = [
    "DISCORD_BOT_TOKEN: ${BEEPBOOP_DISCORD_BOT_TOKEN:-}",
    "QDRANT_API_KEY=  # Qdrant API credential.",
    '"Authorization": "Bearer " + token',
    "Authorization: Bearer <token>",
    'curl -H "Authorization: Bearer $TOKEN" https://agent.example.com/api/tickets',
    "https://discord.com/api/webhooks/<id>/<token>",
    "see https://arxiv.org/abs/2403.04651 and commit 3d3c42e5aac5ba805825da76410c181273ba90b1",
    # Beside a credential's name, and still not one.
    '"LINK_INTERNAL_TOKEN": secrets.token_urlsafe(32),',
    "QDRANT__TLS__KEY: /qdrant/tls/key.pem",
    "NEO4J_AUTH: neo4j/${OFFSHORE_GRAPH_PASSWORD:-unset-offshore-graph-password}",
    'const COLLECTION_KEY = "titusAgent.rules.collection";',
    "AGENT_TOKEN_PUBLIC_KEY=MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE",
    '{"access_token": token, "refresh_token": refresh_token_value}',
    "refresh_token = load_refresh_token_from_store",
    # An empty value, with another credential's name on the next line.
    "LINK_TOKEN_SIGNING_KEYS=\nAGENT_TOKEN_PUBLIC_KEY=  # the public half",
    "        refresh_token: tokens.refresh_token,",
    "      access_token: data.access_token,",
]


# Harmless where tests keep them, and only there (the two lists are scanned from different
# paths: `tests/` and the top level).
TEST_PLACEHOLDERS = [
    '"INGEST_QDRANT_API_KEY": "not-used-nothing-connects",',
    "Authorization: Bearer token-from-the-control-plane-goes-here",
]


def scan(folder: Path) -> dict[str, set[str]]:
    report = folder / "report.json"
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
         "-v", f"{folder}:/scan", "-v", f"{ROOT / '.gitleaks.toml'}:/config.toml:ro", "-w", "/scan", IMAGE,
         "dir", "/scan/in", "--config", "/config.toml", "--redact=100", "--no-banner",
         "--report-format", "json", "--report-path", "/scan/report.json", "--exit-code", "0"],
        check=True, capture_output=True, timeout=180,
    )  # fmt: skip
    found: dict[str, set[str]] = {}
    for row in json.loads(report.read_text()):
        found.setdefault(Path(row["File"]).name, set()).add(row["RuleID"])
    return found


class SecretPatterns(unittest.TestCase):
    def test_each_shape_is_found_and_placeholders_are_not(self):
        wanted = samples()
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            folder.chmod(0o777)  # the scanner's user writes the report here
            (folder / "in").mkdir()
            names = {}
            for i, (label, (line, _rule)) in enumerate(wanted.items()):
                names[label] = f"sample-{i}.txt"
                (folder / "in" / names[label]).write_text(line + "\n")
            (folder / "in" / "harmless.txt").write_text("\n".join(HARMLESS) + "\n")
            (folder / "in" / "tests").mkdir()
            (folder / "in" / "tests" / "placeholders.txt").write_text(
                "\n".join(TEST_PLACEHOLDERS) + "\n"
            )
            (folder / "in" / "outside-tests.txt").write_text("\n".join(TEST_PLACEHOLDERS) + "\n")
            found = scan(folder)
        for label, (_line, rule) in wanted.items():
            with self.subTest(shape=label):
                self.assertIn(rule, found.get(names[label], set()))
        self.assertEqual(found.get("harmless.txt", set()), set())
        self.assertEqual(found.get("placeholders.txt", set()), set())
        self.assertEqual(
            found.get("outside-tests.txt", set()), {"credential-by-name", "http-bearer-token"}
        )

    def test_the_scan_is_what_the_hook_and_ci_run(self):
        # One scanner pin and one rule file: the workflow calls the script the hook calls.
        workflow = (ROOT / ".github/workflows/secrets.yml").read_text()
        self.assertIn("bash scripts/check-secrets.sh checkout", workflow)
        self.assertIn("bash scripts/check-secrets.sh history", workflow)
        self.assertNotIn("@sha256:", workflow.replace("actions/checkout@", ""))


if __name__ == "__main__":
    unittest.main()
