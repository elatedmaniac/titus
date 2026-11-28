"""Run in exporter image: python -m unittest discover -s tests -p '*_test.py'."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import httpx
from cloudflare_audit import AuditCollector

ACCOUNT = "a" * 32
NOW = 1789257600.0
AT = "2026-09-12T12:00:00Z"


def access(**extra):
    return {
        "created_at": AT,
        "action": "login",
        "allowed": True,
        "app_uid": "app-id",
        "ray_id": "ray-id",
        "connection": "google",
        "user_email": "owner@example.com",
        **extra,
    }


class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.collector = AuditCollector(
            ACCOUNT, "/unused", Path(self.temp.name), {"owner@example.com"}
        )

    def test_allow_is_not_mfa_evidence_and_sensitive_fields_never_retained(self):
        _, _, event = self.collector.sanitize(
            "access", access(token="secret", ip_address="192.0.2.1")
        )
        self.assertEqual(event["outcome"], "allow")
        self.assertNotIn("mfa", event)
        self.assertFalse(event["unexpected_allow"])
        self.assertNotIn("owner@example.com", json.dumps(event))
        self.assertNotIn("192.0.2.1", json.dumps(event))
        self.assertNotIn("secret", json.dumps(event))
        self.assertTrue(
            self.collector.sanitize("access", access(user_email="other@example.com"))[2][
                "unexpected_allow"
            ]
        )

    def test_identity_only_app_counts_unrostered_not_unexpected(self):
        roster = Path(self.temp.name) / "principals"
        roster.write_text("# rendered\nowner@example.com admin\nfriend@example.com reader\n")
        collector = AuditCollector(
            ACCOUNT,
            "/unused",
            Path(self.temp.name) / "state2",
            {"owner@example.com"},
            {"link.example.com"},
            roster,
        )
        link = {"app_domain": "link.example.com"}
        friend = collector.sanitize("access", access(user_email="friend@example.com", **link))[2]
        self.assertEqual((friend["unexpected_allow"], friend["unrostered_allow"]), (False, False))
        stranger = collector.sanitize("access", access(user_email="new@example.com", **link))[2]
        self.assertEqual(
            (stranger["unexpected_allow"], stranger["unrostered_allow"]), (False, True)
        )
        denied = collector.sanitize(
            "access", access(user_email="new@example.com", allowed=False, **link)
        )[2]
        self.assertFalse(denied["unrostered_allow"])
        # Owner-only apps keep the critical signal, rostered or not.
        dash = collector.sanitize(
            "access", access(user_email="friend@example.com", app_domain="dashboards.example.com")
        )[2]
        self.assertTrue(dash["unexpected_allow"])
        roster.write_text(
            "owner@example.com admin\nfriend@example.com reader\nnew@example.com reader\n"
        )
        import os

        os.utime(roster, (NOW + 5, NOW + 5))
        again = collector.sanitize("access", access(user_email="new@example.com", **link))[2]
        self.assertFalse(again["unrostered_allow"])

    def test_admin_body_and_uri_are_discarded(self):
        row = {
            "id": "admin-event",
            "action": {"time": AT, "type": "update", "result": "success"},
            "actor": {"email": "admin@example.com", "token_name": "SECRET"},
            "raw": {"uri": "/link?t=SECRET"},
            "resource": {
                "id": "app",
                "product": "access",
                "request": {"token": "SECRET"},
                "response": {"key": "SECRET"},
            },
        }
        encoded = json.dumps(self.collector.sanitize("admin", row)[2])
        self.assertNotIn("SECRET", encoded)
        self.assertNotIn("admin@example.com", encoded)
        self.assertIn("access", encoded)

    def test_cloudflare_automation_is_not_counted_as_a_change(self):
        def admin(event_id, actor_type):
            return {
                "id": event_id,
                "action": {"time": AT, "type": "update", "result": "success"},
                "actor": {"id": event_id, "type": actor_type},
                "resource": {"product": "dns", "type": "record"},
            }

        rows = [admin("renewal", "system"), admin("person", "user"), admin("token", "account")]
        rows.append(admin("unknown", "something-new"))
        self.collector.fetch = Mock(return_value=iter(rows))
        self.collector.poll(None, "admin", NOW)
        metrics = self.collector.metrics()
        self.assertIn('cloudflare_audit_events_total{stream="admin"} 4', metrics)
        self.assertIn("cloudflare_audit_admin_changes_total 3", metrics)

    def test_restarts_and_overlapping_pages_do_not_duplicate(self):
        self.collector.fetch = Mock(return_value=iter([access(), access()]))
        self.collector.poll(None, "access", NOW)
        restarted = AuditCollector(ACCOUNT, "/unused", Path(self.temp.name), {"owner@example.com"})
        restarted.fetch = Mock(return_value=iter([access()]))
        restarted.poll(None, "access", NOW + 60)
        with restarted.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 1)
            self.assertEqual(
                db.execute("SELECT value FROM counts WHERE name='access'").fetchone()[0], 1
            )
        self.assertEqual(self.collector.fingerprint("person"), restarted.fingerprint("person"))

    def test_pagination_failure_does_not_advance_checkpoint(self):
        def broken(*_):
            yield access()
            raise ValueError("page 2 failed")

        self.collector.fetch = broken
        with self.assertRaises(ValueError):
            self.collector.poll(None, "access", NOW)
        with self.collector.connect() as db:
            self.assertIsNone(db.execute("SELECT value FROM state WHERE name='access'").fetchone())
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 0)

    def test_failed_loki_delivery_stays_pending_until_acknowledged(self):
        self.collector.fetch = Mock(return_value=iter([access()]))
        self.collector.poll(None, "access", NOW)
        failures = [503, 204]
        captured = []

        def handler(request):
            self.assertEqual(str(request.url), "http://loki:3100/loki/api/v1/push")
            self.assertNotIn("Authorization", request.headers)
            captured.append(json.loads(request.content))
            return httpx.Response(failures.pop(0))

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            with self.assertRaises(httpx.HTTPStatusError):
                self.collector.deliver(client, NOW)
            self.assertIn("cloudflare_audit_pending_events 1", self.collector.metrics())
            self.collector.deliver(client, NOW + 60)
        self.assertIn("cloudflare_audit_pending_events 0", self.collector.metrics())
        self.assertEqual(
            captured[0]["streams"][0]["values"][0][1], captured[1]["streams"][0]["values"][0][1]
        )
        self.assertEqual(
            captured[0]["streams"][0]["stream"], {"job": "cloudflare-audit", "stream": "access"}
        )

    def test_access_pagination_and_admin_cursor_contract(self):
        seen = []

        def handler(request):
            seen.append(request)
            if "access_requests" in request.url.path:
                rows = [access()] * 100 if request.url.params["page"] == "1" else []
                return httpx.Response(200, json={"success": True, "result": rows})
            cursor = request.url.params.get("cursor")
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "result": [],
                    "result_info": {"cursor": "next" if cursor is None else None},
                },
            )

        with httpx.Client(
            base_url="https://api.cloudflare.com/client/v4", transport=httpx.MockTransport(handler)
        ) as client:
            self.assertEqual(
                len(list(self.collector.fetch(client, "access", NOW - 3600, NOW))), 100
            )
            self.assertEqual(list(self.collector.fetch(client, "admin", NOW - 3600, NOW)), [])
        self.assertTrue(
            all(request.url.path.startswith("/client/v4/accounts/") for request in seen)
        )
        self.assertEqual(seen[-1].url.params["cursor"], "next")
        self.assertEqual(seen[-1].url.params["action_type.not"], "view")

    def test_repeated_cursor_fails_instead_of_silent_data_loss(self):
        with (
            httpx.Client(
                base_url="https://api.cloudflare.com/client/v4",
                transport=httpx.MockTransport(
                    lambda _: httpx.Response(
                        200, json={"success": True, "result": [], "result_info": {"cursor": "same"}}
                    )
                ),
            ) as client,
            self.assertRaises(ValueError),
        ):
            list(self.collector.fetch(client, "admin", NOW - 3600, NOW))

    def test_status_logging_does_not_disclose_api_response(self):
        import contextlib
        import io

        output = io.StringIO()
        request = httpx.Request(
            "GET", "https://api.cloudflare.com/SECRET", headers={"Authorization": "Bearer SECRET"}
        )
        response = httpx.Response(403, request=request, text="SECRET")
        with contextlib.redirect_stdout(output):
            self.collector.failure(
                "admin", httpx.HTTPStatusError("SECRET", request=request, response=response)
            )
        self.assertNotIn("SECRET", output.getvalue())
        self.assertIn("status=403", output.getvalue())


if __name__ == "__main__":
    unittest.main()
