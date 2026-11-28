"""Generate monitoring/prometheus/tests/delivery_test.yml from rules/alerts.yml.

Expected annotations are copied from the rules, so rewording an alert only needs a regeneration.
Needs PyYAML; the service images have it:

  docker run --rm --network none -v "$PWD/monitoring/prometheus:/w:ro" \
    -v "$PWD/scripts/alert-tests.py:/gen.py:ro" --entrypoint python \
    strands-agents-discord-bot /gen.py > monitoring/prometheus/tests/delivery_test.yml
"""

import sys
from pathlib import Path

import yaml

RULES = Path("/w/rules/alerts.yml")
# What the tests give Prometheus for the `dashboard` external label (prometheus.yml), which
# every alert link starts with.
DASHBOARD = "https://dashboards.example.com"
rules = {r["alert"]: r for g in yaml.safe_load(RULES.read_text())["groups"] for r in g["rules"]}


def ann(name, **labels):
    out = {}
    for key, value in rules[name]["annotations"].items():
        value = value.replace("{{ $externalLabels.dashboard }}", DASHBOARD)
        for label, filled in labels.items():
            value = value.replace(f"{{{{ $labels.{label} }}}}", filled)
        assert "{{" not in value, (name, key, value)
        out[key] = value
    return out


def alert(name, extra=None, **labels):
    return {
        "exp_labels": {**rules[name]["labels"], **(extra or {})},
        "exp_annotations": ann(name, **labels),
    }


def stale(source, series):
    return {"series": f'feed_last_success_timestamp_seconds{{source="{source}"}}', "values": series}


tests = [
    {
        "interval": "30s",
        "input_series": [
            {"series": "prometheus_notifications_alertmanagers_discovered", "values": "0x20"},
            {
                "series": 'prometheus_notifications_errors_total{alertmanager="alertmanager:9093"}',
                "values": "0x20",
            },
        ],
        "alert_rule_test": [
            {
                "eval_time": "6m",
                "alertname": "AlertmanagerUnreachable",
                "exp_alerts": [alert("AlertmanagerUnreachable")],
            }
        ],
    },
    {
        "interval": "30s",
        "input_series": [
            {"series": "prometheus_notifications_alertmanagers_discovered", "values": "1x20"},
            {
                "series": 'prometheus_notifications_errors_total{alertmanager="alertmanager:9093"}',
                "values": "0x20",
            },
            {
                "series": 'alertmanager_notifications_failed_total{integration="discord"}',
                "values": "0x20",
            },
        ],
        "alert_rule_test": [
            {"eval_time": "10m", "alertname": "AlertmanagerUnreachable", "exp_alerts": []},
            {"eval_time": "10m", "alertname": "AlertNotificationsFailing", "exp_alerts": []},
        ],
    },
    {
        "interval": "30s",
        "input_series": [
            {
                "series": 'alertmanager_notifications_failed_total{integration="discord"}',
                "values": "0 0 1 2 3 4 5 6 7 8",
            }
        ],
        "alert_rule_test": [
            {
                "eval_time": "4m",
                "alertname": "AlertNotificationsFailing",
                "exp_alerts": [
                    alert(
                        "AlertNotificationsFailing",
                        {"integration": "discord"},
                        integration="discord",
                    )
                ],
            }
        ],
    },
    # A missing Cloudflare token is one alert, not one per stream per symptom.
    {
        "interval": "1m",
        "input_series": [
            {"series": "cloudflare_audit_enabled", "values": "1x60"},
            {"series": "cloudflare_audit_credential_ready", "values": "0x60"},
            {
                "series": 'cloudflare_audit_last_success_timestamp_seconds{stream="admin"}',
                "values": "0x60",
            },
            {
                "series": 'cloudflare_audit_window_end_timestamp_seconds{stream="admin"}',
                "values": "0x60",
            },
        ],
        "alert_rule_test": [
            {
                "eval_time": "45m",
                "alertname": "CloudflareAuditCredentialMissing",
                "exp_alerts": [alert("CloudflareAuditCredentialMissing")],
            },
            {"eval_time": "45m", "alertname": "CloudflareAuditStale", "exp_alerts": []},
            {"eval_time": "45m", "alertname": "CloudflareAuditBehind", "exp_alerts": []},
        ],
    },
    # With a working credential, a stalled stream still alerts.
    {
        "interval": "1m",
        "input_series": [
            {"series": "cloudflare_audit_enabled", "values": "1x60"},
            {"series": "cloudflare_audit_credential_ready", "values": "1x60"},
            {
                "series": 'cloudflare_audit_last_success_timestamp_seconds{stream="admin"}',
                "values": "0x60",
            },
        ],
        "alert_rule_test": [
            {
                "eval_time": "20m",
                "alertname": "CloudflareAuditStale",
                "exp_alerts": [alert("CloudflareAuditStale", {"stream": "admin"}, stream="admin")],
            }
        ],
    },
    # Cloudflare's own automation moves only the raw event count; no one is alerted.
    {
        "interval": "1m",
        "input_series": [
            {"series": 'cloudflare_audit_events_total{stream="admin"}', "values": "0 0 3 5 5 5 5"},
            {"series": "cloudflare_audit_admin_changes_total", "values": "0x6"},
        ],
        "alert_rule_test": [
            {"eval_time": "5m", "alertname": "CloudflareConfigurationChanged", "exp_alerts": []}
        ],
    },
    # A change by a person or token alerts, once, and says what to do.
    {
        "interval": "1m",
        "input_series": [
            {"series": "cloudflare_audit_admin_changes_total", "values": "0 0 1 1 1 1 1"}
        ],
        "alert_rule_test": [
            {
                "eval_time": "5m",
                "alertname": "CloudflareConfigurationChanged",
                "exp_alerts": [alert("CloudflareConfigurationChanged")],
            }
        ],
    },
    # One failed poll: the last success stops advancing for an hour, then moves on. Silent.
    {
        "interval": "1m",
        "input_series": [stale("mssecurity", "0x90 5400x30")],
        "alert_rule_test": [
            {"eval_time": "89m", "alertname": "FeedSourceFailing", "exp_alerts": []},
            {"eval_time": "120m", "alertname": "FeedSourceFailing", "exp_alerts": []},
        ],
    },
    # Six hours without a successful read alerts, per source.
    {
        "interval": "1m",
        "input_series": [stale("mssecurity", "0x480")],
        "alert_rule_test": [
            {"eval_time": "6h", "alertname": "FeedSourceFailing", "exp_alerts": []},
            {
                "eval_time": "6h20m",
                "alertname": "FeedSourceFailing",
                "exp_alerts": [
                    alert("FeedSourceFailing", {"source": "mssecurity"}, source="mssecurity")
                ],
            },
        ],
    },
    # Most sources stale together is one stack-wide alert.
    {
        "interval": "1m",
        "input_series": [stale("a", "0x300"), stale("b", "0x300"), stale("c", "0+60x300")],
        "alert_rule_test": [
            {"eval_time": "3h", "alertname": "FeedPollingBroken", "exp_alerts": []},
            {
                "eval_time": "3h20m",
                "alertname": "FeedPollingBroken",
                "exp_alerts": [alert("FeedPollingBroken")],
            },
        ],
    },
    # One stale source out of three is that publisher's problem, not the stack's.
    {
        "interval": "1m",
        "input_series": [stale("a", "0x300"), stale("b", "0+60x300"), stale("c", "0+60x300")],
        "alert_rule_test": [
            {"eval_time": "4h", "alertname": "FeedPollingBroken", "exp_alerts": []}
        ],
    },
    # Malware hash gate: a missing key alerts only while the gate is on.
    {
        "interval": "1m",
        "input_series": [
            {"series": "docling_vt_credential_ready", "values": "0x40"},
            {"series": 'docling_vt_mode{mode="off"}', "values": "0x40"},
        ],
        "alert_rule_test": [
            {
                "eval_time": "20m",
                "alertname": "VirusTotalCredentialMissing",
                "exp_alerts": [alert("VirusTotalCredentialMissing")],
            }
        ],
    },
    {
        "interval": "1m",
        "input_series": [
            {"series": "docling_vt_credential_ready", "values": "0x40"},
            {"series": 'docling_vt_mode{mode="off"}', "values": "1x40"},
        ],
        "alert_rule_test": [
            {"eval_time": "20m", "alertname": "VirusTotalCredentialMissing", "exp_alerts": []}
        ],
    },
    {
        "interval": "1m",
        "input_series": [
            {"series": 'docling_vt_quota_used{window="day"}', "values": "500x20"},
            {"series": 'docling_vt_quota_limit{window="day"}', "values": "500x20"},
            {"series": 'docling_vt_lookups_total{result="malicious"}', "values": "0 0 1x10"},
            {"series": "docling_vt_oldest_pending_seconds", "values": "30000x20"},
            {
                "series": 'docling_scan_decisions_total{decision="released",override="true"}',
                "values": "0 0 1x10",
            },
        ],
        "alert_rule_test": [
            {
                "eval_time": "10m",
                "alertname": "VirusTotalDailyQuotaExhausted",
                "exp_alerts": [alert("VirusTotalDailyQuotaExhausted", {"window": "day"})],
            },
            {
                "eval_time": "5m",
                "alertname": "VirusTotalMaliciousDetected",
                "exp_alerts": [alert("VirusTotalMaliciousDetected", {"result": "malicious"})],
            },
            {
                "eval_time": "15m",
                "alertname": "VirusTotalScanBacklogStale",
                "exp_alerts": [alert("VirusTotalScanBacklogStale")],
            },
            {
                "eval_time": "5m",
                "alertname": "VirusTotalMaliciousOverride",
                "exp_alerts": [
                    alert(
                        "VirusTotalMaliciousOverride",
                        {"decision": "released", "override": "true"},
                    )
                ],
            },
        ],
    },
    {
        "interval": "1m",
        "input_series": [{"series": 'docling_scan_parked_jobs{state="held"}', "values": "2x1700"}],
        "alert_rule_test": [
            {"eval_time": "12h", "alertname": "CorpusHeldAwaitingReview", "exp_alerts": []},
            {
                "eval_time": "26h",
                "alertname": "CorpusHeldAwaitingReview",
                "exp_alerts": [alert("CorpusHeldAwaitingReview", {"state": "held"})],
            },
        ],
    },
    {
        "interval": "1m",
        "input_series": [
            {"series": "control_plane_work_chain_verified", "values": "1 1 0x20"},
            {"series": "docling_ticket_index_lag_events", "values": "10x5 80x30"},
            {"series": 'control_plane_ticket_shadow{state="halted"}', "values": "0x20 1x20"},
            {"series": 'control_plane_ticket_shadow{state="unavailable"}', "values": "0x40"},
            {"series": "control_plane_ticket_shadow_events_behind", "values": "0x5 3x40"},
        ],
        "alert_rule_test": [
            {"eval_time": "15m", "alertname": "TicketShadowMismatch", "exp_alerts": []},
            {
                "eval_time": "22m",
                "alertname": "TicketShadowMismatch",
                "exp_alerts": [alert("TicketShadowMismatch", {"state": "halted"})],
            },
            {"eval_time": "10m", "alertname": "TicketShadowBehind", "exp_alerts": []},
            {
                "eval_time": "20m",
                "alertname": "TicketShadowBehind",
                "exp_alerts": [alert("TicketShadowBehind")],
            },
            {"eval_time": "3m", "alertname": "TicketChainVerificationFailed", "exp_alerts": []},
            {
                "eval_time": "10m",
                "alertname": "TicketChainVerificationFailed",
                "exp_alerts": [alert("TicketChainVerificationFailed")],
            },
            {"eval_time": "12m", "alertname": "TicketIndexLagging", "exp_alerts": []},
            {
                "eval_time": "25m",
                "alertname": "TicketIndexLagging",
                "exp_alerts": [alert("TicketIndexLagging")],
            },
        ],
    },
    {
        "interval": "1m",
        "input_series": [{"series": "control_plane_tickets_stale", "values": "1x1700"}],
        "alert_rule_test": [
            {"eval_time": "12h", "alertname": "TicketsStale", "exp_alerts": []},
            {
                "eval_time": "26h",
                "alertname": "TicketsStale",
                "exp_alerts": [alert("TicketsStale")],
            },
        ],
    },
]

tests.append(
    {
        "interval": "1m",
        "input_series": [
            {
                "series": 'discord_bot_egress_watch_total{indicator="aliyun-oss"}',
                "values": "0 0 1x10",
            },
            {
                "series": 'discord_bot_egress_watch_total{indicator="routify-proxy"}',
                "values": "0x12",
            },
        ],
        "alert_rule_test": [
            {"eval_time": "1m", "alertname": "ModelEgressIndicator", "exp_alerts": []},
            {
                "eval_time": "5m",
                "alertname": "ModelEgressIndicator",
                "exp_alerts": [
                    alert(
                        "ModelEgressIndicator", {"indicator": "aliyun-oss"}, indicator="aliyun-oss"
                    )
                ],
            },
            {"eval_time": "20m", "alertname": "ModelEgressIndicator", "exp_alerts": []},
        ],
    }
)

# Boot suites: one passed only on retry (fires, then clears after 7 days); a steady one never fires.
tests.append(
    {
        "interval": "1h",
        "input_series": [
            {
                "series": 'selftest_flaky_total{service="discord-bot",suite="wobbly_test"}',
                "values": "0 1 0x200",
            },
            {
                "series": 'selftest_flaky_total{service="discord-bot",suite="steady_test"}',
                "values": "0x200",
            },
        ],
        "alert_rule_test": [
            {"eval_time": "0h", "alertname": "SelftestFlaky", "exp_alerts": []},
            {
                "eval_time": "2h",
                "alertname": "SelftestFlaky",
                "exp_alerts": [
                    alert(
                        "SelftestFlaky",
                        {"service": "discord-bot", "suite": "wobbly_test"},
                        service="discord-bot",
                        suite="wobbly_test",
                    )
                ],
            },
            {"eval_time": "8d", "alertname": "SelftestFlaky", "exp_alerts": []},
        ],
    }
)

# Congress store: a daily job silent for 36 hours; a refused load; a graph behind for 3 hours.
tests += [
    {
        "interval": "5m",
        "input_series": [
            {
                "series": 'congress_sync_last_success_timestamp_seconds{job="legislators"}',
                "values": "0x576",
            },
            {
                "series": 'congress_sync_last_success_timestamp_seconds{job="votes_full"}',
                "values": "0x576",
            },
        ],
        "alert_rule_test": [
            {"eval_time": "30h", "alertname": "CongressSyncStale", "exp_alerts": []},
            {
                "eval_time": "40h",
                "alertname": "CongressSyncStale",
                "exp_alerts": [
                    alert("CongressSyncStale", {"job": "legislators"}, job="legislators")
                ],
            },
        ],
    },
    {
        "interval": "1m",
        "input_series": [
            {"series": 'congress_sync_refused_total{job="bills_current"}', "values": "0x10 1x30"}
        ],
        "alert_rule_test": [
            {
                "eval_time": "30m",
                "alertname": "CongressSyncRefused",
                "exp_alerts": [
                    alert("CongressSyncRefused", {"job": "bills_current"}, job="bills_current")
                ],
            },
        ],
    },
    {
        "interval": "1m",
        "input_series": [{"series": "congress_graph_behind", "values": "1x300"}],
        "alert_rule_test": [
            {"eval_time": "2h", "alertname": "CongressGraphBehind", "exp_alerts": []},
            {
                "eval_time": "4h",
                "alertname": "CongressGraphBehind",
                "exp_alerts": [alert("CongressGraphBehind")],
            },
        ],
    },
]

for test in tests:
    test["external_labels"] = {"dashboard": DASHBOARD}
doc = {"rule_files": ["../rules/alerts.yml"], "evaluation_interval": "30s", "tests": tests}
sys.stdout.write(
    "# Generated by scripts/alert-tests.py from rules/alerts.yml; do not edit by hand.\n"
)
yaml.safe_dump(doc, sys.stdout, sort_keys=False, width=100, allow_unicode=True)
