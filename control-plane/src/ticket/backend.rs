//! What the ticket operations need from storage. `store::WorkStore` holds the rules of
//! every operation and is written against these two traits; `sqlite::Sqlite` and
//! `pg::Pg` implement them. What both backends do with a row once it is read (an event's
//! JSON, a page's cursor, the chain check) is here too, so it is written once.
//! docs/ticket-storage-roadmap.md describes the move from the first backend to the second.
use super::stats::Stats;
use super::store::{
    Actor, Draft, GENESIS, Item, Outcome, Scope, WorkError, WorkResult, event_hash, leak_kind,
};
use serde_json::{Value, json};

/// Which page of a ticket's events: after a sequence number oldest first, or before one
/// newest first.
pub enum Paging {
    After(i64),
    Before(i64),
}

/// The change one write makes, run by the backend inside that write's transaction.
pub type Change<'a> = Box<dyn FnOnce(&dyn Tx) -> WorkResult<Outcome> + 'a>;

/// One write's view of the store, valid until its transaction ends.
pub trait Tx {
    fn load(&self, id: &str) -> WorkResult<Option<Item>>;

    /// The open or blocked ticket a thread is bound to, by its most recent binding.
    fn thread_ticket(&self, thread: &str) -> WorkResult<Option<Item>>;

    /// The number the next new ticket takes: one past the highest under any prefix.
    fn next_number(&self) -> WorkResult<i64>;

    /// Append `event` to `item`: assign the next sequence number, apply the event to the
    /// ticket, chain its hash to the head, and update every projection.
    fn append(&self, item: &str, event: &Draft) -> WorkResult<Item>;

    fn existing(&self, id: &str) -> WorkResult<Item> {
        self.load(id)?
            .ok_or_else(|| WorkError::NotFound(format!("no such item {id:?}")))
    }
}

/// A scope as the two values each backend's ownership filter takes: the owner's principal
/// and address, or nulls for every ticket.
pub(super) fn owner_of(scope: &Scope) -> (Option<&str>, Option<&str>) {
    match scope {
        Scope::All => (None, None),
        Scope::Owner { principal, alias } => (Some(principal), Some(alias)),
    }
}

pub trait Backend: Send {
    /// Run `change` in one transaction. A repeated idempotency key returns the stored
    /// outcome (with no events) without running it; the same key with another digest is
    /// a conflict. Nothing is kept when `change` fails.
    fn write(
        &mut self,
        actor: &Actor,
        key: Option<&str>,
        digest: &str,
        change: Change<'_>,
    ) -> WorkResult<Outcome>;

    fn load(&self, id: &str) -> WorkResult<Option<Item>>;
    fn thread_ticket(&self, thread: &str) -> WorkResult<Option<Item>>;
    fn list(
        &self,
        scope: &Scope,
        status: &str,
        limit: usize,
        offset: usize,
    ) -> WorkResult<(usize, Vec<Value>)>;
    fn events(&self, reference: &str, paging: Paging, limit: usize) -> WorkResult<Value>;
    fn search(&self, scope: &Scope, query: &str, status: &str, limit: usize) -> WorkResult<Value>;
    fn feed(&self, after: i64, limit: usize) -> WorkResult<Value>;
    fn stats(&self, now: i64, stale_after: i64) -> WorkResult<Stats>;
    fn snapshot(&self) -> WorkResult<Vec<Item>>;

    fn head(&self) -> WorkResult<(i64, String)>;
    fn hash_at(&self, seq: i64) -> WorkResult<Option<String>>;
    /// The timestamp of event `seq`, if that event exists.
    fn event_at(&self, seq: i64) -> WorkResult<Option<String>>;
    fn verify_chain(&self) -> WorkResult<Value>;
    fn rebuild_projection(&mut self) -> WorkResult<()>;

    fn due_goal_wakeups(&self, now: i64) -> WorkResult<Vec<Value>>;
    fn goal_wakeup_delivered(&self, ticket: &str, wakeup: &str, now: i64) -> WorkResult<()>;
}

// The gate chooses the backend at run time, so the trait has to stay usable as `dyn`.
const _: Option<&dyn Backend> = None;

/// One row of `work_events` as stored. `payload` is the stored text.
pub struct StoredEvent {
    pub seq: i64,
    pub item: String,
    pub kind: String,
    pub at: String,
    pub actor: String,
    pub actor_principal: String,
    pub workload: String,
    pub task_id: String,
    pub payload: String,
    pub imported: bool,
    pub prev_hash: String,
    pub hash: String,
}

impl StoredEvent {
    pub fn payload(&self) -> Value {
        serde_json::from_str(&self.payload).unwrap_or(Value::Null)
    }

    /// The event as it was before it was chained: what `apply` and `event_hash` take.
    pub fn draft(&self) -> Draft {
        Draft {
            kind: leak_kind(&self.kind),
            at: self.at.clone(),
            actor: self.actor.clone(),
            actor_principal: self.actor_principal.clone(),
            workload: self.workload.clone(),
            task_id: self.task_id.clone(),
            payload: self.payload(),
            imported: self.imported,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "seq": self.seq,
            "item": self.item,
            "kind": self.kind,
            "at": self.at,
            "actor": self.actor,
            "actor_principal": self.actor_principal,
            "workload": self.workload,
            "task_id": self.task_id,
            "payload": self.payload(),
            "imported": self.imported,
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        })
    }
}

/// A page read with `limit + 1` rows: the events to serve, and the cursor for the next
/// page (`None` when the extra row was not there).
pub fn page_of(mut rows: Vec<StoredEvent>, limit: usize) -> (Vec<Value>, Option<i64>) {
    let next = if rows.len() > limit {
        rows.truncate(limit);
        rows.last().map(|e| e.seq)
    } else {
        None
    };
    (rows.iter().map(StoredEvent::to_json).collect(), next)
}

/// One ticket's page of events, as `GET /v1/tickets/{ref}/events` serves it.
pub fn events_page(rows: Vec<StoredEvent>, limit: usize) -> Value {
    let (events, next) = page_of(rows, limit);
    json!({"events": events, "next": next})
}

/// The indexer's feed: each event with its ticket's ref, current summary and status.
/// `ticket` loads a ticket by id and is called once per ticket on the page.
pub fn feed_page(
    rows: Vec<StoredEvent>,
    limit: usize,
    head: i64,
    mut ticket: impl FnMut(&str) -> WorkResult<Item>,
) -> WorkResult<Value> {
    let (mut events, next) = page_of(rows, limit);
    let mut seen: std::collections::HashMap<String, (String, String)> = Default::default();
    for event in &mut events {
        let id = event["item"].as_str().unwrap_or_default().to_string();
        if !seen.contains_key(&id) {
            let item = ticket(&id)?;
            seen.insert(id.clone(), (item.summary, item.status));
        }
        if let Some((summary, status)) = seen.get(&id) {
            event["summary"] = json!(summary);
            event["status"] = json!(status);
        }
        event["ref"] = json!(id);
    }
    Ok(json!({"events": events, "next": next, "head": head}))
}

/// Recompute the chain over events fed in order. `first_bad_seq` names the first row
/// whose position, link or hash does not match.
pub struct ChainCheck {
    prev: String,
    expected: i64,
    count: u64,
    first_bad: Option<i64>,
}

impl Default for ChainCheck {
    fn default() -> Self {
        Self {
            prev: GENESIS.to_string(),
            expected: 1,
            count: 0,
            first_bad: None,
        }
    }
}

impl ChainCheck {
    pub fn push(&mut self, event: &StoredEvent) {
        self.count += 1;
        if self.first_bad.is_none()
            && (event.seq != self.expected
                || event.prev_hash != self.prev
                || event_hash(event.seq, &event.item, &event.draft(), &event.prev_hash)
                    != event.hash)
        {
            self.first_bad = Some(event.seq);
        }
        self.prev.clone_from(&event.hash);
        self.expected = event.seq + 1;
    }

    /// The verification report; also sets the `control_plane_work_chain_verified` gauge.
    pub fn finish(self) -> Value {
        let ok = self.first_bad.is_none();
        crate::metrics::set_work_chain(ok);
        json!({"ok": ok, "events": self.count, "head": self.prev, "first_bad_seq": self.first_bad})
    }
}
