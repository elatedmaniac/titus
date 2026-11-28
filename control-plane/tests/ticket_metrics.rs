// A test file: a failed assumption here is a failed test, so unwrap, expect and panic are the
// right tools, and a fixture's numbers and slices are written by hand.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::string_slice,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]
//! The ticket gauges and close-time histogram in the Prometheus output. Kept in its
//! own test binary because the metrics are process-wide.
use serde_json::json;
use std::{fs, os::unix::fs::PermissionsExt};
use titus_control_plane::{
    metrics,
    ticket::{
        stats::{self, Stats},
        store::{Actor, CloseRequest, OpenRequest, WorkStore},
    },
};
use uuid::Uuid;

fn line<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find(|l| l.starts_with(name) && l[name.len()..].starts_with(' '))
        .unwrap_or_else(|| panic!("missing {name}"))
}

fn value(text: &str, name: &str) -> u64 {
    line(text, name)
        .rsplit(' ')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn ticket_metrics_are_exported_with_fixed_names() {
    metrics::set_ticket_stats(&Stats {
        open: 3,
        blocked: 1,
        done: 7,
        stale: 2,
        without_handoff: 1,
        proposals_pending: 4,
    });
    for seconds in [60, 3_600, 3_601, 90_000, 10_000_000] {
        metrics::observe_ticket_close(seconds);
    }
    let text = metrics::prometheus();
    assert_eq!(value(&text, "control_plane_tickets{status=\"open\"}"), 3);
    assert_eq!(value(&text, "control_plane_tickets{status=\"blocked\"}"), 1);
    assert_eq!(value(&text, "control_plane_tickets{status=\"done\"}"), 7);
    assert_eq!(value(&text, "control_plane_tickets_stale"), 2);
    assert_eq!(value(&text, "control_plane_tickets_without_handoff"), 1);
    assert_eq!(
        value(&text, "control_plane_ticket_close_proposals_pending"),
        4
    );
    // Cumulative buckets: 60 and 3600 fall at or below 1 h.
    assert_eq!(
        value(
            &text,
            "control_plane_ticket_close_seconds_bucket{le=\"3600\"}"
        ),
        2
    );
    assert_eq!(
        value(
            &text,
            "control_plane_ticket_close_seconds_bucket{le=\"14400\"}"
        ),
        3
    );
    assert_eq!(
        value(
            &text,
            "control_plane_ticket_close_seconds_bucket{le=\"259200\"}"
        ),
        4
    );
    assert_eq!(
        value(
            &text,
            "control_plane_ticket_close_seconds_bucket{le=\"7776000\"}"
        ),
        4
    );
    assert_eq!(
        value(
            &text,
            "control_plane_ticket_close_seconds_bucket{le=\"+Inf\"}"
        ),
        5
    );
    assert_eq!(value(&text, "control_plane_ticket_close_seconds_count"), 5);
    assert_eq!(
        value(&text, "control_plane_ticket_close_seconds_sum"),
        60 + 3_600 + 3_601 + 90_000 + 10_000_000
    );
    assert!(text.contains("# TYPE control_plane_ticket_close_seconds histogram\n"));
    assert!(text.contains("# TYPE control_plane_tickets gauge\n"));

    // A real close is timed from the ticket's opening and refreshes the gauges.
    let dir = std::env::temp_dir().join(format!("ticket-metrics-{}", Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let times = std::sync::Mutex::new(vec![
        "2026-10-01T10:00:00+00:00".to_string(),
        "2026-10-01T12:00:00+00:00".to_string(),
    ]);
    let mut store = WorkStore::open(&dir.join("work.sqlite3"))
        .unwrap()
        .with_clock(move || times.lock().unwrap().remove(0));
    let actor = Actor {
        alias: "owner@example.com".into(),
        principal: "p".into(),
        workload: "discord-bot".into(),
        task_id: "t".into(),
        admin: false,
    };
    let request: OpenRequest = serde_json::from_value(
        json!({"summary": "time me", "exit_criteria": "closed", "thread": "x"}),
    )
    .unwrap();
    let id = store.open_item(&actor, &request, None, "o").unwrap().body["id"]
        .as_str()
        .unwrap()
        .to_string();
    let close: CloseRequest =
        serde_json::from_value(json!({"commits": [], "reason": "r"})).unwrap();
    store.close(&actor, &id, &close, None, "c").unwrap();
    let text = metrics::prometheus();
    assert_eq!(value(&text, "control_plane_ticket_close_seconds_count"), 6);
    // Two hours: inside the 4 h bucket, outside the 1 h bucket.
    assert_eq!(
        value(
            &text,
            "control_plane_ticket_close_seconds_bucket{le=\"3600\"}"
        ),
        2
    );
    assert_eq!(
        value(
            &text,
            "control_plane_ticket_close_seconds_bucket{le=\"14400\"}"
        ),
        4
    );
    // The gauges now reflect this store: one done ticket.
    assert_eq!(value(&text, "control_plane_tickets{status=\"done\"}"), 1);
    assert_eq!(value(&text, "control_plane_tickets{status=\"open\"}"), 0);
    stats::publish(&store);
    let _ = fs::remove_dir_all(&dir);
}
