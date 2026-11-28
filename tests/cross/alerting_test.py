"""Alert delivery: configs parse, rules behave, and Alertmanager refuses to run without a target.

Explicit invocation; requires Docker and the pinned Prometheus and Alertmanager images.
"""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOOK = "/run/secrets/alertmanager-discord-webhook"


def compose() -> dict:
    out = subprocess.run(
        ["docker", "compose", "config", "--format", "json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout)["services"]


def docker(*args: str, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=check, timeout=120
    )


@unittest.skipUnless(shutil.which("docker"), "docker is required")
class AlertDelivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        services = compose()
        cls.am = services["alertmanager"]
        # `compose config` keeps `$$` escaped; the container receives a single `$`.
        cls.entrypoint = [arg.replace("$$", "$") for arg in cls.am["entrypoint"]]
        cls.prom = services["prometheus"]

    def test_prometheus_sends_to_alertmanager(self):
        text = (ROOT / "monitoring/prometheus/prometheus.yml").read_text()
        self.assertIn("alerting:", text)
        self.assertIn('targets: ["alertmanager:9093"]', text)

    def test_alertmanager_api_is_isolated(self):
        # The unauthenticated API can silence alerts; only the monitoring pair may reach it.
        services = compose()
        members = sorted(n for n, s in services.items() if "alert-net" in (s.get("networks") or {}))
        self.assertEqual(members, ["alertmanager", "grafana", "prometheus"])
        self.assertEqual(sorted(self.am["networks"]), ["alert-egress", "alert-net"])
        egress = sorted(
            n for n, s in services.items() if "alert-egress" in (s.get("networks") or {})
        )
        self.assertEqual(egress, ["alertmanager"])
        self.assertIn("@sha256:", self.am["image"])

    def test_rules_and_config_validate(self):
        rules = docker(
            "run", "--rm", "--network", "none",
            "-v", f"{ROOT}/monitoring/prometheus:/etc/prometheus:ro",
            "-w", "/etc/prometheus/tests", "--entrypoint", "/bin/promtool",
            self.prom["image"], "test", "rules", "delivery_test.yml",
        )  # fmt: skip
        self.assertEqual(rules.returncode, 0, rules.stdout + rules.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            hook = Path(tmp) / "hook"
            hook.write_text("https://discord.com/api/webhooks/123/abc_DEF-1\n")
            check = docker(
                "run", "--rm", "--network", "none",
                "-v", f"{ROOT}/monitoring/alertmanager/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro",
                "-v", f"{hook}:{HOOK}:ro", "--entrypoint", "/bin/amtool",
                self.am["image"], "check-config", "/etc/alertmanager/alertmanager.yml",
            )  # fmt: skip
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)

    def test_every_rule_says_what_to_do_and_links_somewhere_reachable(self):
        text = (ROOT / "monitoring/prometheus/rules/alerts.yml").read_text()
        blocks = text.split("      - alert: ")[1:]
        self.assertGreater(len(blocks), 10)
        for block in blocks:
            name = block.split("\n", 1)[0].strip()
            with self.subTest(alert=name):
                for key in ("summary:", "description:", "action:"):
                    self.assertIn(key, block)
                self.assertIn("link: '{{ $externalLabels.dashboard }}/", block)

    def test_discord_message_carries_the_action_and_no_internal_url(self):
        config = (ROOT / "monitoring/alertmanager/alertmanager.yml").read_text()
        self.assertIn('template "titus.discord.message"', config)
        template = (ROOT / "monitoring/alertmanager/templates/discord.tmpl").read_text()
        self.assertNotIn("GeneratorURL", template)
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data.json"
            data.write_text(
                json.dumps(
                    {
                        "status": "firing",
                        "commonLabels": {"alertname": "Example", "severity": "critical"},
                        "alerts": [
                            {
                                "status": "firing",
                                "labels": {},
                                "annotations": {
                                    "summary": "S",
                                    "description": "D",
                                    "action": "Do this",
                                    "link": "https://dashboards.example.com/x",
                                },
                            }
                        ],
                    }
                )
            )
            data.chmod(0o644)
            out = docker(
                "run", "--rm", "--network", "none",
                "-v", f"{ROOT}/monitoring/alertmanager/templates:/t:ro", "-v", f"{data}:/d.json:ro",
                "--entrypoint", "/bin/amtool", self.am["image"], "template", "render",
                "--template.glob=/t/*.tmpl", "--template.data=/d.json",
                '--template.text={{ template "titus.discord.message" . }}',
            )  # fmt: skip
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("**What to do:** Do this", out.stdout)
        self.assertIn("[Open in Grafana](https://dashboards.example.com/x)", out.stdout)

    def test_rule_tests_match_the_rules(self):
        # Expected annotations are generated from alerts.yml; stale copies must fail here.
        generated = docker(
            "run", "--rm", "--network", "none",
            "-v", f"{ROOT}/monitoring/prometheus:/w:ro",
            "-v", f"{ROOT}/scripts/alert-tests.py:/gen.py:ro",
            "--entrypoint", "python", "strands-agents-discord-bot", "/gen.py",
        )  # fmt: skip
        self.assertEqual(generated.returncode, 0, generated.stderr)
        committed = (ROOT / "monitoring/prometheus/tests/delivery_test.yml").read_text()
        self.assertEqual(
            generated.stdout,
            committed,
            "regenerate with scripts/alert-tests.py (see its docstring)",
        )

    def test_a_stack_wide_feed_outage_suppresses_per_feed_alerts(self):
        config = (ROOT / "monitoring/alertmanager/alertmanager.yml").read_text()
        self.assertIn('source_matchers: [alertname="FeedPollingBroken"]', config)
        self.assertIn('target_matchers: [alertname="FeedSourceFailing"]', config)

    def _start(self, content: str | None) -> tuple[int | None, str]:
        """Run the compose entrypoint against `content`; None means no file at all."""
        with tempfile.TemporaryDirectory() as tmp:
            mounts = [
                "-v",
                f"{ROOT}/monitoring/alertmanager/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro",
            ]
            if content is not None:
                hook = Path(tmp) / "hook"
                hook.write_text(content)
                hook.chmod(0o644)
                mounts += ["-v", f"{hook}:{HOOK}:ro"]
            name = f"alerting-test-{time.monotonic_ns()}"
            run = docker(
                "run", "-d", "--name", name, "--network", "none", "--read-only",
                "--tmpfs", "/alertmanager", *mounts,
                "--entrypoint", self.entrypoint[0], self.am["image"], *self.entrypoint[1:],
            )  # fmt: skip
            self.assertEqual(run.returncode, 0, run.stderr)
            try:
                for _ in range(40):
                    state = json.loads(docker("inspect", name, check=True).stdout)[0]["State"]
                    logs = docker("logs", name)
                    text = logs.stdout + logs.stderr
                    if not state["Running"]:
                        return state["ExitCode"], text
                    if "Listening on" in text:
                        return None, text
                    time.sleep(0.25)
                return None, text
            finally:
                docker("rm", "-f", name)

    def test_refuses_to_start_without_a_webhook(self):
        for label, content in (
            ("missing", None),
            ("empty", ""),
            ("not a Discord webhook", "https://attacker.example/api/webhooks/1/x\n"),
            (
                "two lines",
                "https://discord.com/api/webhooks/1/x\nhttps://discord.com/api/webhooks/2/y\n",
            ),
        ):
            with self.subTest(label):
                code, text = self._start(content)
                self.assertEqual(code, 1, text)
                self.assertIn(f"{HOOK} must hold one Discord webhook URL; refusing to start", text)

    def test_starts_with_a_webhook(self):
        code, text = self._start("https://discord.com/api/webhooks/123/abc_DEF-1\n")
        self.assertIsNone(code, text)
        self.assertIn("Listening on", text)


if __name__ == "__main__":
    unittest.main()
