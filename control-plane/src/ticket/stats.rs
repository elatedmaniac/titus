//! Dashboard gauges for tickets. Computed from the projection after each committed
//! event and on the anchor worker's timer, then held in atomics, so a scrape never
//! touches the database.
use super::backend::Backend;
use super::store::{Item, WorkStore};

/// A ticket counts as stale after seven days without any event.
pub const STALE_AFTER: i64 = 7 * 86_400;

/// Ticket counts behind the `control_plane_tickets*` gauges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub open: u64,
    pub blocked: u64,
    pub done: u64,
    /// Open or blocked with no event for `STALE_AFTER`.
    pub stale: u64,
    /// Open or blocked with no model-written handoff.
    pub without_handoff: u64,
    /// Open or blocked with a close proposal awaiting the owner or an admin.
    pub proposals_pending: u64,
}

impl Stats {
    /// Count one ticket. `last_event` is when its newest event happened, in seconds since
    /// the epoch; a ticket with no readable time counts as stale.
    pub fn count(&mut self, item: &Item, last_event: Option<i64>, now: i64, stale_after: i64) {
        match item.status.as_str() {
            "done" => {
                self.done += 1;
                return;
            }
            "blocked" => self.blocked += 1,
            _ => self.open += 1,
        }
        if item.handoff.is_null() {
            self.without_handoff += 1;
        }
        if !item.close_proposed_at.is_empty() {
            self.proposals_pending += 1;
        }
        if last_event.is_none_or(|last| now - last >= stale_after) {
            self.stale += 1;
        }
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| crate::safe::i64_of(d.as_secs()))
        .unwrap_or(0)
}

/// Recompute and publish the gauges. A failed read leaves the previous values.
pub fn publish<B: Backend>(store: &WorkStore<B>) {
    if let Ok(stats) = store.stats(now(), STALE_AFTER) {
        crate::metrics::set_ticket_stats(&stats);
    }
}
