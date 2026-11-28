//! Fixed labels and aggregate timings; no principals, queries, resources or credentials.
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};
#[derive(Clone, Copy)]
pub enum Stage {
    Verify,
    Cedar,
    Transaction,
    GraphBackend,
    Read,
    ReadAudit,
    QueueTime,
    ProvisioningLatency,
    CollectionBackend,
    ExecutionDuration,
    /// Ticket reads, timed in the handler so the wait for the store's one connection counts.
    TicketSearch,
    TicketList,
    TicketRead,
    TicketEvents,
    /// From a ticket write's reply to that write being committed in tickets-db by the
    /// shadow follower (ticket/shadow.rs).
    TicketShadowLag,
}
const LABELS: [&str; 15] = [
    "verify",
    "cedar",
    "transaction",
    "graph_backend",
    "read",
    "read_audit",
    "queue_time",
    "provisioning_latency",
    "collection_backend",
    "execution_duration",
    "ticket_search",
    "ticket_list",
    "ticket_read",
    "ticket_events",
    "ticket_shadow_lag",
];
#[derive(Clone, Copy)]
pub enum Count {
    AuthorizationFailures,
    QuotaRefusals,
    ReconciliationFailures,
    CancelledOperations,
    ReadinessProbesFailed,
    /// A session upload refused for what it contains (upload_scan.rs).
    UploadsRefused,
}
const COUNT_LABELS: [&str; 6] = [
    "authorization_failures",
    "quota_refusals",
    "reconciliation_failures",
    "cancelled_operations",
    "readiness_probes_failed",
    "uploads_refused",
];
struct Counter {
    count: AtomicU64,
    micros: AtomicU64,
    buckets: [AtomicU64; 24],
}
impl Counter {
    const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            micros: AtomicU64::new(0),
            buckets: [const { AtomicU64::new(0) }; 24],
        }
    }
    fn observe(&self, micros: u64) {
        let index = if micros == 0 {
            0
        } else {
            (64 - micros.leading_zeros() as usize).min(23)
        };
        self.micros.fetch_add(micros, Relaxed);
        self.buckets[index].fetch_add(1, Relaxed);
        self.count.fetch_add(1, Relaxed);
    }
}
static COUNTERS: [Counter; 15] = [const { Counter::new() }; 15];
static COUNTS: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
/// Tool approval lifecycle events (`crate::approvals::Event`), in declaration order.
const APPROVAL_EVENTS: [&str; 7] = [
    "created",
    "approved",
    "declined",
    "cancelled",
    "consumed",
    "violation",
    "refused",
];
static APPROVALS: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];
pub fn approval(event: crate::approvals::Event) {
    APPROVALS[event as usize].fetch_add(1, Relaxed);
}
/// Gauge: resources whose backend state is not known to match the catalog.
static ORPHANED: AtomicU64 = AtomicU64::new(0);
/// Work-item events appended, by kind (a closed set of labels).
const WORK_KINDS: [&str; 22] = [
    "opened",
    "note",
    "checkpoint",
    "auto_trace",
    "close_proposed",
    "closed",
    "reopened",
    "amended",
    "imported_legacy",
    "decision",
    "finding",
    "blocker",
    "unblocked",
    "attached",
    "turn",
    "question",
    "answer",
    "file",
    "approval",
    "feedback",
    "feedback_consumed",
    "comment",
];
static WORK_EVENTS: [AtomicU64; WORK_KINDS.len()] = [const { AtomicU64::new(0) }; WORK_KINDS.len()];
/// Gauge: 1 when the last work-log chain verification passed, 0 when it failed,
/// 2 before any verification has run.
static WORK_CHAIN: AtomicU64 = AtomicU64::new(2);
pub fn work_event(kind: &str) {
    if let Some(index) = WORK_KINDS.iter().position(|k| *k == kind) {
        WORK_EVENTS[index].fetch_add(1, Relaxed);
    }
}
pub fn set_work_chain(ok: bool) {
    WORK_CHAIN.store(u64::from(ok), Relaxed);
}
/// Ticket gauges, published by `ticket::stats` (never computed at scrape time).
const TICKET_STATUSES: [&str; 3] = ["open", "blocked", "done"];
static TICKETS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static TICKETS_STALE: AtomicU64 = AtomicU64::new(0);
static TICKETS_WITHOUT_HANDOFF: AtomicU64 = AtomicU64::new(0);
static TICKET_PROPOSALS_PENDING: AtomicU64 = AtomicU64::new(0);
pub fn set_ticket_stats(stats: &crate::ticket::stats::Stats) {
    TICKETS[0].store(stats.open, Relaxed);
    TICKETS[1].store(stats.blocked, Relaxed);
    TICKETS[2].store(stats.done, Relaxed);
    TICKETS_STALE.store(stats.stale, Relaxed);
    TICKETS_WITHOUT_HANDOFF.store(stats.without_handoff, Relaxed);
    TICKET_PROPOSALS_PENDING.store(stats.proposals_pending, Relaxed);
}
/// The shadow follower (ticket/shadow.rs): what it is doing, how many events tickets-db is
/// behind SQLite, and how many times it found the two stores disagreeing.
pub const SHADOW_STATES: [&str; 4] = ["off", "following", "unavailable", "halted"];
static SHADOW_STATE: AtomicU64 = AtomicU64::new(0);
static SHADOW_BEHIND: AtomicU64 = AtomicU64::new(0);
static SHADOW_MISMATCH: AtomicU64 = AtomicU64::new(0);
/// `state` is one of `SHADOW_STATES`; anything else is recorded as "off".
pub fn set_ticket_shadow(state: &str, behind: u64) {
    let index = SHADOW_STATES.iter().position(|s| *s == state).unwrap_or(0);
    SHADOW_STATE.store(index as u64, Relaxed);
    SHADOW_BEHIND.store(behind, Relaxed);
}
pub fn ticket_shadow_mismatch() {
    SHADOW_MISMATCH.fetch_add(1, Relaxed);
}
/// The follower's state, events behind, and mismatches so far.
pub fn ticket_shadow() -> (&'static str, u64, u64) {
    let state = usize::try_from(SHADOW_STATE.load(Relaxed)).unwrap_or(0);
    (
        SHADOW_STATES.get(state).copied().unwrap_or("off"),
        SHADOW_BEHIND.load(Relaxed),
        SHADOW_MISMATCH.load(Relaxed),
    )
}
/// Open-to-closed time, in seconds. Upper bounds: 1 h, 4 h, 1 d, 3 d, 7 d, 14 d, 30 d,
/// 90 d, then +Inf.
pub const TICKET_CLOSE_BUCKETS: [u64; 8] = [
    3_600, 14_400, 86_400, 259_200, 604_800, 1_209_600, 2_592_000, 7_776_000,
];
static TICKET_CLOSE: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
static TICKET_CLOSE_SUM: AtomicU64 = AtomicU64::new(0);
static TICKET_CLOSE_COUNT: AtomicU64 = AtomicU64::new(0);
pub fn observe_ticket_close(seconds: u64) {
    let index = TICKET_CLOSE_BUCKETS
        .iter()
        .position(|bound| seconds <= *bound)
        .unwrap_or(TICKET_CLOSE_BUCKETS.len());
    TICKET_CLOSE[index].fetch_add(1, Relaxed);
    TICKET_CLOSE_SUM.fetch_add(seconds, Relaxed);
    TICKET_CLOSE_COUNT.fetch_add(1, Relaxed);
}
fn ticket_metrics(out: &mut String) {
    out.push_str("# TYPE control_plane_tickets gauge\n");
    for (index, status) in TICKET_STATUSES.iter().enumerate() {
        out.push_str(&format!(
            "control_plane_tickets{{status=\"{status}\"}} {}\n",
            TICKETS[index].load(Relaxed)
        ));
    }
    out.push_str(&format!(
        "# TYPE control_plane_tickets_stale gauge\ncontrol_plane_tickets_stale {}\n",
        TICKETS_STALE.load(Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE control_plane_tickets_without_handoff gauge\ncontrol_plane_tickets_without_handoff {}\n",
        TICKETS_WITHOUT_HANDOFF.load(Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE control_plane_ticket_close_proposals_pending gauge\ncontrol_plane_ticket_close_proposals_pending {}\n",
        TICKET_PROPOSALS_PENDING.load(Relaxed)
    ));
    let (state, behind, mismatches) = ticket_shadow();
    out.push_str("# TYPE control_plane_ticket_shadow gauge\n");
    for name in SHADOW_STATES {
        out.push_str(&format!(
            "control_plane_ticket_shadow{{state=\"{name}\"}} {}\n",
            u8::from(name == state)
        ));
    }
    out.push_str(&format!(
        "# TYPE control_plane_ticket_shadow_events_behind gauge\ncontrol_plane_ticket_shadow_events_behind {behind}\n\
         # TYPE control_plane_ticket_shadow_mismatch_total counter\ncontrol_plane_ticket_shadow_mismatch_total {mismatches}\n"
    ));
    out.push_str("# TYPE control_plane_ticket_close_seconds histogram\n");
    let mut cumulative = 0;
    for (index, bound) in TICKET_CLOSE_BUCKETS.iter().enumerate() {
        cumulative += TICKET_CLOSE[index].load(Relaxed);
        out.push_str(&format!(
            "control_plane_ticket_close_seconds_bucket{{le=\"{bound}\"}} {cumulative}\n"
        ));
    }
    cumulative += TICKET_CLOSE[TICKET_CLOSE_BUCKETS.len()].load(Relaxed);
    out.push_str(&format!(
        "control_plane_ticket_close_seconds_bucket{{le=\"+Inf\"}} {cumulative}\n\
         control_plane_ticket_close_seconds_sum {}\n\
         control_plane_ticket_close_seconds_count {}\n",
        TICKET_CLOSE_SUM.load(Relaxed),
        TICKET_CLOSE_COUNT.load(Relaxed)
    ));
}
pub struct Timer {
    stage: Stage,
    start: Instant,
}
pub fn measure(stage: Stage) -> Timer {
    Timer {
        stage,
        start: Instant::now(),
    }
}
impl Drop for Timer {
    fn drop(&mut self) {
        let micros = crate::safe::micros(self.start.elapsed());
        COUNTERS[self.stage as usize].observe(micros);
    }
}
pub fn observe_seconds(stage: Stage, seconds: u64) {
    COUNTERS[stage as usize].observe(seconds.saturating_mul(1_000_000));
}
pub fn observe_micros(stage: Stage, micros: u64) {
    COUNTERS[stage as usize].observe(micros);
}
pub fn count(which: Count) {
    COUNTS[which as usize].fetch_add(1, Relaxed);
}
pub fn set_orphaned(value: u64) {
    ORPHANED.store(value, Relaxed);
}
pub fn snapshot() -> serde_json::Value {
    let mut result = serde_json::Map::new();
    for (index, name) in LABELS.iter().enumerate() {
        let counter = &COUNTERS[index];
        result.insert((*name).into(), serde_json::json!({"count":counter.count.load(Relaxed),"total_us":counter.micros.load(Relaxed),"buckets":counter.buckets.iter().map(|v|v.load(Relaxed)).collect::<Vec<_>>()}));
    }
    let mut counts = serde_json::Map::new();
    for (index, name) in COUNT_LABELS.iter().enumerate() {
        counts.insert((*name).into(), COUNTS[index].load(Relaxed).into());
    }
    counts.insert("orphaned_resources".into(), ORPHANED.load(Relaxed).into());
    result.insert("counters".into(), serde_json::Value::Object(counts));
    serde_json::Value::Object(result)
}
/// Prometheus text exposition of the same fixed, label-free aggregates.
pub fn prometheus() -> String {
    let mut out = String::new();
    for (index, name) in LABELS.iter().enumerate() {
        let counter = &COUNTERS[index];
        // A histogram, so a percentile can be computed: bucket `i` holds observations
        // below 2^i microseconds, and the last one is everything larger.
        out.push_str(&format!("# TYPE control_plane_{name}_seconds histogram\n"));
        let mut cumulative = 0u64;
        for (bucket, held) in counter.buckets.iter().enumerate() {
            cumulative += held.load(Relaxed);
            if bucket + 1 == counter.buckets.len() {
                out.push_str(&format!(
                    "control_plane_{name}_seconds_bucket{{le=\"+Inf\"}} {cumulative}\n"
                ));
            } else {
                let le = (1u64 << bucket) as f64 / 1e6;
                out.push_str(&format!(
                    "control_plane_{name}_seconds_bucket{{le=\"{le}\"}} {cumulative}\n"
                ));
            }
        }
        out.push_str(&format!(
            "control_plane_{name}_seconds_count {}\ncontrol_plane_{name}_seconds_sum {}\n",
            counter.count.load(Relaxed),
            counter.micros.load(Relaxed) as f64 / 1e6
        ));
    }
    for (index, name) in COUNT_LABELS.iter().enumerate() {
        out.push_str(&format!(
            "# TYPE control_plane_{name}_total counter\ncontrol_plane_{name}_total {}\n",
            COUNTS[index].load(Relaxed)
        ));
    }
    out.push_str(&format!(
        "# TYPE control_plane_orphaned_resources gauge\ncontrol_plane_orphaned_resources {}\n",
        ORPHANED.load(Relaxed)
    ));
    out.push_str("# TYPE control_plane_work_events_total counter\n");
    for (index, kind) in WORK_KINDS.iter().enumerate() {
        out.push_str(&format!(
            "control_plane_work_events_total{{kind=\"{kind}\"}} {}\n",
            WORK_EVENTS[index].load(Relaxed)
        ));
    }
    out.push_str(&format!(
        "# TYPE control_plane_work_chain_verified gauge\ncontrol_plane_work_chain_verified {}\n",
        WORK_CHAIN.load(Relaxed)
    ));
    ticket_metrics(&mut out);
    out.push_str("# TYPE control_plane_tool_approvals_total counter\n");
    for (index, event) in APPROVAL_EVENTS.iter().enumerate() {
        out.push_str(&format!(
            "control_plane_tool_approvals_total{{event=\"{event}\"}} {}\n",
            APPROVALS[index].load(Relaxed)
        ));
    }
    out.push_str("# TYPE control_plane_credential_opens_total counter\n");
    for (name, count) in crate::identity_credentials::open_counts() {
        out.push_str(&format!(
            "control_plane_credential_opens_total{{name=\"{name}\"}} {count}\n"
        ));
    }
    out.push_str("# TYPE control_plane_access_sync_total counter\n");
    for (outcome, count) in crate::identity_access_sync::outcome_counts() {
        out.push_str(&format!(
            "control_plane_access_sync_total{{outcome=\"{outcome}\"}} {count}\n"
        ));
    }
    out.push_str("# TYPE control_plane_static_service_credentials_total counter\n");
    for (verifier, count) in crate::workload::static_counts() {
        out.push_str(&format!(
            "control_plane_static_service_credentials_total{{verifier=\"{verifier}\"}} {count}\n"
        ));
    }
    out
}
/// Mountable on a private listener; the output carries no labels or identifiers.
pub fn router() -> axum::Router {
    axum::Router::new().route(
        "/control-plane/metrics",
        axum::routing::get(|| async {
            (
                [("content-type", "text/plain; version=0.0.4")],
                prometheus(),
            )
        }),
    )
}
