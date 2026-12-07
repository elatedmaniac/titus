//! The work-item event store: an append-only, hash-chained log and its projection.
//!
//! This file holds what does not depend on where rows live: the ticket model, how an
//! event changes a ticket (`apply`), the event hash, and every operation's rules
//! (`WorkStore`). Rows are read and written through `backend::Backend`; `sqlite::Sqlite`
//! is the implementation, and its header describes the tables.
use super::backend::{Backend, Paging, Tx};
use super::sqlite::Sqlite;
use super::text;
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const CATEGORIES: [&str; 3] = ["bug", "feature", "operational-excellence"];

#[derive(Debug, PartialEq)]
pub enum WorkError {
    NotFound(String),
    Forbidden(String),
    Conflict {
        detail: String,
        existing: Option<String>,
    },
    Invalid(String),
    Unavailable,
}
impl From<rusqlite::Error> for WorkError {
    fn from(_: rusqlite::Error) -> Self {
        WorkError::Unavailable
    }
}
pub type WorkResult<T> = std::result::Result<T, WorkError>;

pub(super) fn conflict(detail: impl Into<String>) -> WorkError {
    WorkError::Conflict {
        detail: detail.into(),
        existing: None,
    }
}

/// Who is acting. `admin` is the caller's live identity tier, never a token claim.
#[derive(Clone, Debug)]
pub struct Actor {
    pub alias: String,
    pub principal: String,
    pub workload: String,
    pub task_id: String,
    pub admin: bool,
}

/// One event before it is chained.
#[derive(Clone, Debug)]
pub struct Draft {
    pub kind: &'static str,
    pub at: String,
    pub actor: String,
    pub actor_principal: String,
    pub workload: String,
    pub task_id: String,
    pub payload: Value,
    pub imported: bool,
}

/// The projection row.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Item {
    pub id: String,
    pub num: i64,
    pub status: String,
    pub opened: String,
    pub requester: String,
    pub owner_principal: String,
    pub category: String,
    pub summary: String,
    pub exit_criteria: String,
    pub success_definition: String,
    pub constraints: Vec<String>,
    pub commits: Vec<String>,
    pub hints: Value,
    pub thread: String,
    pub close_proposed_at: String,
    pub close_proposed_by: String,
    pub body: String,
    pub revision: i64,
    pub last_event_seq: i64,
    /// Every thread or bridge session attached to this ticket, oldest first; the
    /// owning thread comes first when there is one.
    pub threads: Vec<String>,
    /// Open blockers `{at, text}`, oldest first.
    pub blockers: Vec<Value>,
    /// The last model-written handoff, or null.
    pub handoff: Value,
    /// Log entries `{kind, at, text}` since that handoff, oldest first, at most five.
    pub since: Vec<Value>,
    /// The newest automatic trace `{at, text}` since that handoff, or null.
    pub trace: Value,
    pub goal: Option<super::goal::Goal>,
    /// Open questions, unread feedback, files and turn counters (see `record`).
    pub record: super::record::Record,
}

/// How many log entries since the last handoff the projection keeps for the pack.
pub const SINCE_KEPT: usize = 5;

/// Event kinds `POST /v1/tickets/{ref}/log` accepts.
pub const LOG_KINDS: [&str; 4] = ["note", "decision", "finding", "blocker"];

impl Item {
    pub fn prefix(&self) -> &str {
        self.id.split('-').next().unwrap_or("")
    }

    pub fn context(&self) -> String {
        super::context::build(
            &super::context::Pack {
                reference: &self.id,
                status: &self.status,
                summary: &self.summary,
                exit_criteria: &self.exit_criteria,
                constraints: &self.constraints,
                handoff: &self.handoff,
                blockers: &self.blockers,
                since: &self.since,
                trace: &self.trace,
                goal: self.goal.as_ref(),
            },
            super::context::CONTEXT_LIMIT,
        )
    }

    pub fn to_json(&self) -> Value {
        let header = text::Header {
            id: &self.id,
            status: &self.status,
            close_proposed_at: &self.close_proposed_at,
            summary: &self.summary,
            exit_criteria: &self.exit_criteria,
            constraints: &self.constraints,
            success_definition: &self.success_definition,
        };
        json!({
            "id": self.id,
            "status": self.status,
            "opened": self.opened,
            "requester": self.requester,
            "category": self.category,
            "summary": self.summary,
            "exit_criteria": self.exit_criteria,
            "success_definition": self.success_definition,
            "checkpoint": text::current_checkpoint(&self.body),
            "constraints": self.constraints,
            "commits": self.commits,
            "hints": if self.hints.is_object() { self.hints.clone() } else { json!({}) },
            "thread": self.thread,
            "digest": text::digest(&header, &self.body, text::DIGEST_LIMIT),
            "close_proposed_at": self.close_proposed_at,
            "close_proposed_by": self.close_proposed_by,
            "close_proposal": text::close_proposal(&self.body, &self.close_proposed_at),
            "recent_notes": text::recent_notes(&self.body),
            "revision": self.revision,
            "owner_principal": self.owner_principal,
            "last_event_seq": self.last_event_seq,
            "ref_prefix": self.prefix(),
            "threads": self.threads,
            "blockers": self.blockers.iter().rev().map(|b| text_of(&b["text"])).collect::<Vec<_>>(),
            "context": self.context(),
            "goal_state": self.goal.as_ref().map(|g| g.state.clone()),
            "goal_status": self.goal.as_ref().map(|g| g.status(&self.status)),
            "record": self.record.to_json(),
        })
    }
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn text_of(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// The text an event contributes to ticket search: the summary and done-when, log
/// entries, handoffs and amendments. Placeholder checkpoints and traces add nothing.
pub(super) fn searchable(kind: &str, p: &Value) -> String {
    match kind {
        "opened" => format!(
            "{}\n{}",
            text_of(&p["summary"]),
            text_of(&p["exit_criteria"])
        ),
        "note" | "decision" | "finding" | "blocker" => logged_text(p),
        "unblocked" => text_of(&p["reason"]),
        "amended" => {
            let after = &p["after"];
            let mut parts = vec![text_of(&p["reason"])];
            for key in ["summary", "exit_criteria"] {
                if let Some(v) = after.get(key).and_then(Value::as_str) {
                    parts.push(v.to_string());
                }
            }
            parts.extend(strings(&after["constraints"]));
            parts.join("\n")
        }
        "checkpoint" if p.get("placeholder").and_then(Value::as_bool) != Some(true) => {
            let mut parts = vec![
                text_of(&p["completed"]),
                text_of(&p["current_state"]),
                text_of(&p["next_step"]),
            ];
            parts.extend(strings(&p["open_questions"]));
            parts.join("\n")
        }
        _ => super::record::searchable(kind, p),
    }
}

/// A log entry's text as rendered: the text, then any evidence. Without evidence this
/// is exactly the stored text, so docling-era notes render byte-identically.
fn logged_text(p: &Value) -> String {
    let said = text_of(&p["text"]);
    let proof: Vec<String> = strings(&p["evidence"])
        .iter()
        .map(|e| text::one_line(e))
        .filter(|e| !e.is_empty())
        .collect();
    if proof.is_empty() {
        said
    } else {
        format!("{said} (evidence: {})", proof.join("; "))
    }
}

fn remember_since(item: &mut Item, kind: &str, at: &str, said: &str) {
    item.since
        .push(json!({"kind": kind, "at": at, "text": said}));
    if item.since.len() > SINCE_KEPT {
        let extra = item.since.len() - SINCE_KEPT;
        item.since.drain(..extra);
    }
}

/// Fold one event into the projection. Pure and deterministic, so replaying the log
/// reproduces the projection exactly.
pub fn apply(item: Option<Item>, seq: i64, event: &Draft, item_id: &str) -> WorkResult<Item> {
    let p = &event.payload;
    let raw = p.get("raw").and_then(Value::as_str);
    let inline = p.get("inline").and_then(Value::as_bool).unwrap_or(false);
    let add = |body: &str, block: String| -> String {
        match raw {
            Some(r) if inline => text::append_inline(body, r),
            Some(r) if r.trim().is_empty() => body.to_string(),
            Some(r) => text::append(body, r),
            None => text::append(body, &block),
        }
    };
    let mut item = match (event.kind, item) {
        ("opened", None) => Item {
            id: item_id.to_string(),
            num: parse_ref(item_id)
                .ok_or_else(|| WorkError::Invalid(format!("bad item id {item_id}")))?
                .1,
            status: "open".into(),
            opened: event.at.clone(),
            requester: text_of(&p["requester"]),
            owner_principal: text_of(&p["owner_principal"]),
            category: text_of(&p["category"]),
            summary: text_of(&p["summary"]),
            exit_criteria: text_of(&p["exit_criteria"]),
            success_definition: text_of(&p["success_definition"]),
            constraints: strings(&p["constraints"]),
            commits: Vec::new(),
            hints: if p["hints"].is_object() {
                p["hints"].clone()
            } else {
                json!({})
            },
            thread: text_of(&p["thread"]),
            close_proposed_at: String::new(),
            close_proposed_by: String::new(),
            body: raw
                .map(|r| format!("{}\n", r.trim_end()))
                .unwrap_or_else(text::initial_body),
            revision: 0,
            last_event_seq: 0,
            threads: match text_of(&p["thread"]) {
                t if t.is_empty() => Vec::new(),
                t => vec![t],
            },
            blockers: Vec::new(),
            handoff: Value::Null,
            since: Vec::new(),
            trace: Value::Null,
            goal: None,
            record: Default::default(),
        },
        ("opened", Some(_)) => return Err(conflict(format!("{item_id} already exists"))),
        (_, None) => return Err(WorkError::NotFound(format!("no such item {item_id:?}"))),
        (kind, Some(mut item)) => {
            match kind {
                "note" | "decision" | "finding" | "blocker" => {
                    let said = logged_text(p);
                    // Notes keep docling's exact rendering; the other kinds are notes
                    // tagged with their kind, so the legacy digest still shows them.
                    let shown = if kind == "note" {
                        said.clone()
                    } else {
                        format!("[{kind}] {said}")
                    };
                    let block =
                        format!("{}\n- {} {}: {}", text::NOTE, event.at, event.actor, shown);
                    item.body = add(&item.body, block);
                    remember_since(&mut item, kind, &event.at, &said);
                    if kind == "blocker" {
                        item.blockers.push(json!({"at": event.at, "text": said}));
                        if item.status != "done" {
                            item.status = "blocked".into();
                        }
                    }
                }
                "unblocked" => {
                    let reason = text_of(&p["reason"]);
                    let block = format!(
                        "{}\n- {} {}: [unblocked] {}",
                        text::NOTE,
                        event.at,
                        event.actor,
                        reason
                    );
                    item.body = add(&item.body, block);
                    remember_since(&mut item, kind, &event.at, &reason);
                    item.blockers.clear();
                    if item.status == "blocked" {
                        item.status = "open".into();
                    }
                }
                "amended" => {
                    let after = &p["after"];
                    let mut changed = Vec::new();
                    if let Some(summary) = after.get("summary").and_then(Value::as_str) {
                        item.summary = summary.to_string();
                        changed.push("summary");
                    }
                    if let Some(exit) = after.get("exit_criteria").and_then(Value::as_str) {
                        item.exit_criteria = exit.to_string();
                        changed.push("done-when");
                    }
                    if after.get("constraints").is_some() {
                        item.constraints = strings(&after["constraints"]);
                        changed.push("constraints");
                    }
                    let reason = text_of(&p["reason"]);
                    let said = format!("changed {}: {reason}", changed.join(", "));
                    let block = format!(
                        "{}\n- {} {}: [amended] {}",
                        text::NOTE,
                        event.at,
                        event.actor,
                        said
                    );
                    item.body = add(&item.body, block);
                    remember_since(&mut item, kind, &event.at, &said);
                }
                "attached" => {
                    let thread = text_of(&p["thread"]);
                    item.threads.retain(|t| *t != thread);
                    item.threads.push(thread);
                }
                "checkpoint" | "auto_trace" => {
                    let heading = if kind == "checkpoint" {
                        text::CHECKPOINT
                    } else {
                        text::AUTO_TRACE
                    };
                    let block = format!(
                        "{heading}\n_{} {}_\n{}",
                        event.at,
                        event.actor,
                        text_of(&p["block"])
                    );
                    item.body = add(&item.body, block);
                    let placeholder = p.get("placeholder").and_then(Value::as_bool) == Some(true);
                    if kind == "checkpoint" && !placeholder {
                        item.handoff = json!({
                            "at": event.at,
                            "actor": event.actor,
                            "completed": text_of(&p["completed"]),
                            "current_state": text_of(&p["current_state"]),
                            "next_step": text_of(&p["next_step"]),
                            "open_questions": p.get("open_questions").cloned().unwrap_or(json!([])),
                        });
                        item.since.clear();
                        item.trace = Value::Null;
                    } else if kind == "auto_trace" {
                        let ran = text_of(&p["completed"]);
                        let ran = ran.trim().strip_prefix("(auto)").unwrap_or(&ran).trim();
                        item.trace = json!({"at": event.at, "text": ran});
                    }
                }
                "close_proposed" => {
                    let mut lines = vec![format!("- Outcome: {}", text_of(&p["outcome"]))];
                    let proof = strings(&p["evidence"]);
                    if !proof.is_empty() {
                        lines.push(format!("- Evidence: {}", proof.join("; ")));
                    }
                    let block = format!(
                        "{}\n_{} {}_\n{}",
                        text::CLOSE_PROPOSED,
                        event.at,
                        event.actor,
                        lines.join("\n")
                    );
                    item.body = add(&item.body, block);
                    item.close_proposed_at = event.at.clone();
                    item.close_proposed_by = event.actor.clone();
                }
                "closed" => {
                    for commit in strings(&p["commits"]) {
                        if !item.commits.contains(&commit) {
                            item.commits.push(commit);
                        }
                    }
                    let shas = if item.commits.is_empty() {
                        "no commit recorded".to_string()
                    } else {
                        item.commits.join(", ")
                    };
                    let reason = text::one_line(&text_of(&p["reason"]));
                    let why = if reason.is_empty() {
                        String::new()
                    } else {
                        format!(" — {reason}")
                    };
                    let block = format!(
                        "{}\n- {} {}: closed ({shas}){why}",
                        text::CLOSED,
                        event.at,
                        event.actor
                    );
                    item.body = add(&item.body, block);
                    item.status = "done".into();
                    item.close_proposed_at.clear();
                    item.close_proposed_by.clear();
                }
                "reopened" => {
                    let block = format!(
                        "{}\n- {} {}: {}",
                        text::REOPENED,
                        event.at,
                        event.actor,
                        text_of(&p["reason"])
                    );
                    item.body = add(&item.body, block);
                    item.status = "open".into();
                }
                "imported_legacy" => {
                    if raw.is_some() {
                        item.body = add(&item.body, String::new());
                    }
                    if let Some(state) = p.get("state").filter(|v| v.is_object()) {
                        if let Some(status) = state.get("status").and_then(Value::as_str) {
                            item.status = status.to_string();
                        }
                        if state.get("commits").is_some() {
                            item.commits = strings(&state["commits"]);
                        }
                        if let Some(at) = state.get("close_proposed_at").and_then(Value::as_str) {
                            item.close_proposed_at = at.to_string();
                        }
                        if let Some(by) = state.get("close_proposed_by").and_then(Value::as_str) {
                            item.close_proposed_by = by.to_string();
                        }
                    }
                }
                "goal_state" => {
                    item.goal = Some(
                        serde_json::from_value(p.clone())
                            .map_err(|_| WorkError::Invalid("invalid goal event".into()))?,
                    );
                }
                other if super::record::kind(other).is_some() => {
                    super::record::apply(&mut item.record, other, &event.at, &event.actor, p);
                }
                other => return Err(WorkError::Invalid(format!("unknown event kind {other}"))),
            }
            item
        }
    };
    item.revision += 1;
    item.last_event_seq = seq;
    Ok(item)
}

/// Ticket id prefixes: legacy `WI-` (imported and phase 2 tickets) and `TKT-` (new).
pub const PREFIXES: [&str; 2] = ["WI", "TKT"];
/// The prefix new tickets are numbered under.
pub const NEW_PREFIX: &str = "TKT";

/// `WI-NNNN` or `TKT-NNNN` (four to nine digits), prefix case-insensitive; returns the
/// canonical (upper-case) id and its number. A ref resolves only to its own prefix.
pub fn parse_ref(value: &str) -> Option<(String, i64)> {
    let (prefix, rest) = value.split_once('-')?;
    let prefix = PREFIXES.iter().find(|p| p.eq_ignore_ascii_case(prefix))?;
    if rest.len() < 4 || rest.len() > 9 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num: i64 = rest.parse().ok()?;
    Some((format!("{prefix}-{rest}"), num))
}

pub fn now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| crate::safe::i64_of(d.as_secs()))
        .unwrap_or(0);
    iso_from_unix(secs)
}

/// Seconds since the epoch for `YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)`; `None` for
/// anything else. The inverse of `iso_from_unix`, tolerant of the offsets and
/// fractional seconds imported vault timestamps may carry.
pub fn unix_from_iso(value: &str) -> Option<i64> {
    let value = value.trim();
    let b = value.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = value.get(range)?;
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut rest = value.get(19..)?;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = frac.get(digits..)?;
    }
    let offset = match rest {
        "Z" | "" => 0,
        _ => {
            let sign = match rest.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let tail = rest.get(1..)?;
            if tail.len() != 5 || tail.as_bytes()[2] != b':' {
                return None;
            }
            let oh: i64 = tail.get(0..2)?.parse().ok()?;
            let om: i64 = tail.get(3..5)?.parse().ok()?;
            sign * (oh * 3600 + om * 60)
        }
    };
    // Howard Hinnant's days-from-civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss - offset)
}

/// `datetime.isoformat(timespec="seconds")` in UTC: `2026-10-04T21:23:04+00:00`.
pub fn iso_from_unix(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

type Clock = Box<dyn Fn() -> String + Send>;

/// The ticket operations over one backend. `Sqlite` is the default, so `WorkStore` alone
/// names the store every caller has used so far.
pub struct WorkStore<B: Backend = Sqlite> {
    backend: B,
    clock: Clock,
    prefix: &'static str,
}

pub struct Outcome {
    pub status: u16,
    pub body: Value,
    pub events: Vec<&'static str>,
}

impl WorkStore<Sqlite> {
    pub fn open(path: &Path) -> WorkResult<Self> {
        Ok(Self::over(Sqlite::open(path)?))
    }

    /// Open an existing store for reading only: no schema changes, no derived-table
    /// rebuild, nothing written. Used by `ticket-export` against a read-only mount.
    pub fn open_read_only(path: &Path) -> WorkResult<Self> {
        Ok(Self::over(Sqlite::open_read_only(path)?))
    }

    pub fn raw(&self) -> &Connection {
        self.backend.raw()
    }
}

impl<B: Backend> WorkStore<B> {
    pub fn over(backend: B) -> Self {
        Self {
            backend,
            clock: Box::new(now_iso),
            prefix: NEW_PREFIX,
        }
    }

    /// Tests pin time so rendered bodies are reproducible.
    pub fn with_clock(mut self, clock: impl Fn() -> String + Send + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// The prefix new tickets get. Production uses `TKT`; the docling parity tests use
    /// `WI` so their expected text stays byte-identical.
    pub fn with_prefix(mut self, prefix: &'static str) -> Self {
        assert!(PREFIXES.contains(&prefix), "unknown ticket prefix");
        self.prefix = prefix;
        self
    }

    /// Run one write. The backend checks the idempotency key, runs the change in one
    /// transaction and records the key; the gauges are refreshed once it has committed.
    fn write(
        &mut self,
        actor: &Actor,
        key: Option<&str>,
        digest: &str,
        change: impl FnOnce(&StoreView<'_>, &dyn Tx) -> WorkResult<Outcome>,
    ) -> WorkResult<Outcome> {
        // Disjoint field borrows: the clock is read while the backend is in a transaction.
        let view = StoreView {
            clock: &self.clock,
            prefix: self.prefix,
        };
        let outcome = self.backend.write(
            actor,
            key,
            digest,
            Box::new(|tx: &dyn Tx| change(&view, tx)),
        )?;
        if !outcome.events.is_empty() {
            self.after_write(&outcome);
        }
        Ok(outcome)
    }

    /// Refresh the dashboard gauges after a committed event, and time a close. Never
    /// reads the injected clock, so it cannot shift test timestamps.
    fn after_write(&self, outcome: &Outcome) {
        if outcome.events.contains(&"closed") {
            let opened = unix_from_iso(outcome.body["opened"].as_str().unwrap_or_default());
            let closed = outcome.body["last_event_seq"]
                .as_i64()
                .and_then(|seq| self.backend.event_at(seq).ok().flatten())
                .and_then(|at| unix_from_iso(&at));
            if let (Some(opened), Some(closed)) = (opened, closed) {
                crate::metrics::observe_ticket_close(crate::safe::u64_of(closed - opened));
            }
        }
        super::stats::publish(self);
    }

    // ── operations ────────────────────────────────────────────────────────────

    pub fn goal_read(&self, actor: &Actor, reference: &str) -> WorkResult<Value> {
        let item = self.existing(&known_ref(reference)?)?;
        goal_owner(&item, actor)?;
        let now = unix_from_iso(&(self.clock)()).ok_or(WorkError::Unavailable)?;
        Ok(
            json!({"ticket": item.id, "ticket_status": item.status, "goal": item.goal,
            "candidates": item.goal.as_ref().map(|g| g.candidates(now)),
            "review_required": true, "automatic_execution": false}),
        )
    }

    pub fn goal_command(
        &mut self,
        actor: &Actor,
        reference: &str,
        command: super::goal::Command,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        let id = known_ref(reference)?;
        // Check ownership before replay, and again inside the transaction.
        goal_owner(&self.existing(&id)?, actor)?;
        if matches!(
            command,
            super::goal::Command::PrepareCall { .. } | super::goal::Command::RecordReceipt { .. }
        ) && actor.workload != "discord-bot"
        {
            return Err(WorkError::Forbidden(
                "execution receipts require the bot workload".into(),
            ));
        }
        self.write(actor, key, digest, |view, tx| {
            let item = tx.existing(&id)?;
            goal_owner(&item, actor)?;
            // A blocker the model logs marks the ticket blocked; the owner's next message in
            // the thread is the resumption, so goal bookkeeping continues on a blocked
            // ticket. Only a closed ticket refuses everything but cancellation.
            if !["open", "blocked"].contains(&item.status.as_str())
                && !matches!(command, super::goal::Command::Cancel { .. })
            {
                return Err(conflict("goal runs require an open or blocked ticket"));
            }
            let objective = format!("{:x}", Sha256::digest(json!({
                "summary": item.summary, "exit_criteria": item.exit_criteria,
                "constraints": item.constraints, "success_definition": item.success_definition,
            }).to_string().as_bytes()));
            if item
                .goal
                .as_ref()
                .is_some_and(|g| g.objective_sha256 != objective)
                && !matches!(command, super::goal::Command::Cancel { .. })
            {
                return Err(conflict(
                    "goal objective changed; cancel and obtain renewed consent",
                ));
            }
            let now = unix_from_iso(&(view.clock)()).ok_or(WorkError::Unavailable)?;
            let mut goal = super::goal::apply(item.goal, command, item.revision, now)?;
            goal.objective_sha256 = objective;
            let payload = serde_json::to_value(&goal).map_err(|_| WorkError::Unavailable)?;
            tx.append(&id, &view.draft(actor, "goal_state", payload.clone()))?;
            Ok(Outcome {
                status: 200,
                body: payload,
                events: vec!["goal_state"],
            })
        })
    }

    pub fn open_item(
        &mut self,
        actor: &Actor,
        request: &OpenRequest,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        request.validate()?;
        self.write(actor, key, digest, |view, tx| {
            if let Some(existing) = tx.thread_ticket(&request.thread)? {
                return Err(WorkError::Conflict {
                    detail: format!("{} is already open for this thread", existing.id),
                    existing: Some(existing.id),
                });
            }
            let next = tx.next_number()?;
            // Numbering is shared across prefixes: the next ticket follows the highest
            // number under either, so TKT-0013 follows WI-0012.
            let id = format!("{}-{next:04}", view.prefix);
            let mut hints = request.hints.clone();
            if let Some(severity) = request.severity {
                hints["severity"] = json!(severity.clamp(1, 5));
            }
            if !request.languages.is_empty() {
                hints["languages"] = json!(request.languages);
            }
            let event = view.draft(
                actor,
                "opened",
                json!({
                    "requester": actor.alias,
                    "owner_principal": actor.principal,
                    "category": request.category,
                    "summary": request.summary.trim(),
                    "exit_criteria": request.exit_criteria.trim(),
                    "success_definition": request.success_definition.trim(),
                    "constraints": request.constraints,
                    "hints": hints,
                    "thread": request.thread,
                }),
            );
            let item = tx.append(&id, &event)?;
            Ok(Outcome {
                status: 201,
                body: item.to_json(),
                events: vec!["opened"],
            })
        })
    }

    pub fn note(
        &mut self,
        actor: &Actor,
        reference: &str,
        note: &str,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        self.log(actor, reference, "note", note, &[], key, digest)
    }

    /// `POST /v1/tickets/{ref}/log`: a note, decision, finding or blocker. A blocker
    /// marks the ticket blocked and cannot be logged on a closed ticket.
    #[allow(clippy::too_many_arguments)]
    pub fn log(
        &mut self,
        actor: &Actor,
        reference: &str,
        kind: &str,
        said: &str,
        evidence: &[String],
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        let id = known_ref(reference)?;
        let kind: &'static str =
            LOG_KINDS
                .iter()
                .find(|k| **k == kind)
                .copied()
                .ok_or_else(|| {
                    WorkError::Invalid("kind: must be note, decision, finding or blocker".into())
                })?;
        let chars = text::chars_of(said);
        if chars == 0 || chars > text::NOTE_LIMIT {
            return Err(WorkError::Invalid(format!(
                "text: a {kind} is 1-{} characters",
                text::NOTE_LIMIT
            )));
        }
        bounded_list("evidence", evidence, 8, 500)?;
        let escaped = text::escape_note(said);
        if escaped.is_empty() {
            return Err(WorkError::Invalid(format!("text: a {kind} needs text")));
        }
        if text::chars_of(&escaped) > text::NOTE_LIMIT {
            return Err(WorkError::Invalid(format!(
                "text: a {kind} is limited to {} characters",
                text::NOTE_LIMIT
            )));
        }
        let proof: Vec<String> = evidence
            .iter()
            .map(|e| text::escape_note(&text::one_line(e)))
            .filter(|e| !e.is_empty())
            .collect();
        let mut payload = json!({"text": escaped});
        if !proof.is_empty() {
            payload["evidence"] = json!(proof);
        }
        self.write(actor, key, digest, |view, tx| {
            let item = tx.existing(&id)?;
            if kind == "blocker" && item.status == "done" {
                return Err(conflict(format!(
                    "{id} is closed; reopen it before blocking it"
                )));
            }
            let item = tx.append(&id, &view.draft(actor, kind, payload))?;
            Ok(Outcome {
                status: 200,
                body: item.to_json(),
                events: vec![kind],
            })
        })
    }

    /// `POST /v1/tickets/{ref}/record`: a turn, question, answer, file, approval,
    /// feedback or feedback_consumed event (see `record`). A question cannot be asked
    /// on a closed ticket; an answer comes from someone the question is addressed to,
    /// the ticket's owner or an admin.
    pub fn record(
        &mut self,
        actor: &Actor,
        reference: &str,
        kind: &str,
        body: &Value,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        let id = known_ref(reference)?;
        let kind = super::record::kind(kind).ok_or_else(|| {
            WorkError::Invalid(format!("kind: one of {}", super::record::KINDS.join(", ")))
        })?;
        self.write(actor, key, digest, |view, tx| {
            let item = tx.existing(&id)?;
            if kind == "question" && item.status == "done" {
                return Err(conflict(format!(
                    "{id} is closed; reopen it before asking a question"
                )));
            }
            let payload = super::record::prepare(kind, body, &item.record)?;
            if kind == "answer" {
                let asked = payload["question"].as_str().unwrap_or_default();
                let named = item
                    .record
                    .question(asked)
                    .is_some_and(|q| super::record::addressed(q, &actor.alias));
                if !named && owner_or_admin(&item, actor, "answer").is_err() {
                    return Err(WorkError::Forbidden(format!(
                        "{asked} is answered by someone it is addressed to, {id}'s owner or an admin"
                    )));
                }
            }
            let item = tx.append(&id, &view.draft(actor, kind, payload.clone()))?;
            Ok(Outcome {
                status: 200,
                body: json!({
                    "id": item.id,
                    "seq": item.last_event_seq,
                    "revision": item.revision,
                    "kind": kind,
                    "event": payload,
                    "record": item.record.to_json(),
                }),
                events: vec![kind],
            })
        })
    }

    /// `PATCH /v1/tickets/{ref}`: amend the summary, done-when or constraints, and/or
    /// set the status to open or blocked. Amendments are recorded with before and after
    /// values; a status change records `blocker` or `unblocked` with the reason.
    pub fn patch(
        &mut self,
        actor: &Actor,
        reference: &str,
        request: &PatchRequest,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        let id = known_ref(reference)?;
        request.validate()?;
        let reason = text::one_line(&request.reason);
        self.write(actor, key, digest, |view, tx| {
            let item = tx.existing(&id)?;
            if item.status == "done" {
                return Err(conflict(format!(
                    "{id} is closed; reopen it before changing it"
                )));
            }
            let mut before = serde_json::Map::new();
            let mut after = serde_json::Map::new();
            if let Some(amend) = &request.amend {
                if let Some(summary) = &amend.summary {
                    let summary = summary.trim().to_string();
                    if summary != item.summary {
                        before.insert("summary".into(), json!(item.summary));
                        after.insert("summary".into(), json!(summary));
                    }
                }
                if let Some(exit) = &amend.exit_criteria {
                    let exit = exit.trim().to_string();
                    if exit != item.exit_criteria {
                        before.insert("exit_criteria".into(), json!(item.exit_criteria));
                        after.insert("exit_criteria".into(), json!(exit));
                    }
                }
                if let Some(constraints) = &amend.constraints
                    && *constraints != item.constraints
                {
                    before.insert("constraints".into(), json!(item.constraints));
                    after.insert("constraints".into(), json!(constraints));
                }
            }
            let status_change = request
                .status
                .as_deref()
                .filter(|s| *s != item.status.as_str());
            if after.is_empty() && status_change.is_none() {
                return Err(conflict(format!(
                    "nothing to change: {id} already has that status and those values"
                )));
            }
            let mut events = Vec::new();
            let mut current = item;
            if !after.is_empty() {
                current = tx.append(
                    &id,
                    &view.draft(
                        actor,
                        "amended",
                        json!({"before": before, "after": after, "reason": reason}),
                    ),
                )?;
                events.push("amended");
            }
            match status_change {
                Some("blocked") => {
                    current = tx.append(
                        &id,
                        &view.draft(
                            actor,
                            "blocker",
                            json!({"text": text::escape_note(&reason)}),
                        ),
                    )?;
                    events.push("blocker");
                }
                Some("open") => {
                    current = tx.append(
                        &id,
                        &view.draft(actor, "unblocked", json!({"reason": reason})),
                    )?;
                    events.push("unblocked");
                }
                _ => {}
            }
            Ok(Outcome {
                status: 200,
                body: current.to_json(),
                events,
            })
        })
    }

    /// `POST /v1/tickets/{ref}/attach`: make a thread or bridge session resolve to this
    /// ticket. Refused when the thread already has a different open ticket; attaching a
    /// thread that already resolves here records nothing.
    pub fn attach(
        &mut self,
        actor: &Actor,
        reference: &str,
        thread: &str,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        let id = known_ref(reference)?;
        bounded("thread", thread, 1, 128)?;
        if thread.trim().is_empty() {
            return Err(WorkError::Invalid("thread: needs a thread id".into()));
        }
        self.write(actor, key, digest, |view, tx| {
            tx.existing(&id)?;
            match tx.thread_ticket(thread)? {
                Some(other) if other.id == id => {
                    return Ok(Outcome {
                        status: 200,
                        body: other.to_json(),
                        events: Vec::new(),
                    });
                }
                Some(other) => {
                    return Err(WorkError::Conflict {
                        detail: format!("this thread already has {} open", other.id),
                        existing: Some(other.id),
                    });
                }
                None => {}
            }
            let item = tx.append(
                &id,
                &view.draft(actor, "attached", json!({"thread": thread})),
            )?;
            Ok(Outcome {
                status: 200,
                body: item.to_json(),
                events: vec!["attached"],
            })
        })
    }

    pub fn checkpoint(
        &mut self,
        actor: &Actor,
        reference: &str,
        request: &CheckpointRequest,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        let id = known_ref(reference)?;
        request.validate()?;
        let block = text::render_handoff(
            &request.completed,
            &request.current_state,
            &request.next_step,
            &request.open_questions,
            &request.evidence,
        )
        .ok_or_else(|| {
            WorkError::Invalid("a checkpoint needs completed, current_state, and next_step".into())
        })?;
        let length = text::chars_of(&block);
        if length > text::CHECKPOINT_LIMIT {
            return Err(WorkError::Invalid(format!(
                "checkpoint is {length} characters; the limit is {}. Shorten the fields or drop evidence.",
                text::CHECKPOINT_LIMIT
            )));
        }
        let kind = if request.auto {
            "auto_trace"
        } else {
            "checkpoint"
        };
        self.write(actor, key, digest, |view, tx| {
            tx.existing(&id)?;
            let mut payload = json!({
                "completed": request.completed,
                "current_state": request.current_state,
                "next_step": request.next_step,
                "evidence": request.evidence,
                "block": block,
            });
            if !request.open_questions.is_empty() {
                payload["open_questions"] = json!(request.open_questions);
            }
            let item = tx.append(&id, &view.draft(actor, kind, payload))?;
            Ok(Outcome {
                status: 200,
                body: item.to_json(),
                events: vec![kind],
            })
        })
    }

    pub fn propose_close(
        &mut self,
        actor: &Actor,
        reference: &str,
        request: &ProposalRequest,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        let id = known_ref(reference)?;
        request.validate()?;
        let outcome = text::one_line(&request.outcome);
        if outcome.is_empty() {
            return Err(WorkError::Invalid(
                "outcome: a close proposal needs an outcome".into(),
            ));
        }
        let proof: Vec<String> = request
            .evidence
            .iter()
            .map(|v| text::one_line(v))
            .filter(|v| !v.is_empty())
            .collect();
        self.write(actor, key, digest, |view, tx| {
            let item = tx.existing(&id)?;
            if item.status == "done" {
                return Err(conflict(format!("{id} is already closed")));
            }
            let item = tx.append(
                &id,
                &view.draft(
                    actor,
                    "close_proposed",
                    json!({"outcome": outcome, "evidence": proof}),
                ),
            )?;
            Ok(Outcome {
                status: 200,
                body: item.to_json(),
                events: vec!["close_proposed"],
            })
        })
    }

    pub fn close(
        &mut self,
        actor: &Actor,
        reference: &str,
        request: &CloseRequest,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        let id = known_ref(reference)?;
        request.validate()?;
        self.write(actor, key, digest, |view, tx| {
            let item = tx.existing(&id)?;
            owner_or_admin(&item, actor, "close")?;
            if item.status == "done" {
                return Err(conflict(format!("{id} is already closed")));
            }
            let item = tx.append(
                &id,
                &view.draft(
                    actor,
                    "closed",
                    json!({"commits": request.commits, "reason": request.reason}),
                ),
            )?;
            Ok(Outcome {
                status: 200,
                body: item.to_json(),
                events: vec!["closed"],
            })
        })
    }

    pub fn reopen(
        &mut self,
        actor: &Actor,
        reference: &str,
        reason: &str,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Outcome> {
        let id = known_ref(reference)?;
        let length = text::chars_of(reason);
        if !(3..=500).contains(&length) {
            return Err(WorkError::Invalid("reason: 3-500 characters".into()));
        }
        let reason = text::one_line(reason);
        if reason.is_empty() {
            return Err(WorkError::Invalid(
                "reason: reopening needs a reason".into(),
            ));
        }
        self.write(actor, key, digest, |view, tx| {
            let item = tx.existing(&id)?;
            owner_or_admin(&item, actor, "reopen")?;
            if !["done", "blocked"].contains(&item.status.as_str()) {
                return Err(conflict(format!("{id} is already open")));
            }
            if !item.thread.is_empty()
                && let Some(other) = tx.thread_ticket(&item.thread)?
                && other.id != id
            {
                return Err(conflict(format!(
                    "its thread already has {} open; close that first",
                    other.id
                )));
            }
            let kind = if item.status == "blocked" {
                "unblocked"
            } else {
                "reopened"
            };
            let item = tx.append(&id, &view.draft(actor, kind, json!({"reason": reason})))?;
            Ok(Outcome {
                status: 200,
                body: item.to_json(),
                events: vec![kind],
            })
        })
    }

    // ── reads ─────────────────────────────────────────────────────────────────

    fn existing(&self, id: &str) -> WorkResult<Item> {
        self.backend
            .load(id)?
            .ok_or_else(|| WorkError::NotFound(format!("no such item {id:?}")))
    }

    pub fn get(&self, reference: &str) -> WorkResult<Value> {
        Ok(self.item(reference)?.to_json())
    }

    pub fn item(&self, reference: &str) -> WorkResult<Item> {
        self.existing(&known_ref(reference)?)
    }

    /// The ticket `reference` names, when `scope` covers it. One it does not cover answers
    /// exactly as a missing one does, so a reference tells a stranger nothing.
    pub fn item_for(&self, scope: &Scope, reference: &str) -> WorkResult<Item> {
        let id = known_ref(reference)?;
        self.backend
            .load(&id)?
            .filter(|item| scope.admits(item))
            .ok_or_else(|| WorkError::NotFound(format!("no such item {id:?}")))
    }

    pub fn for_thread(&self, thread: &str) -> WorkResult<Option<Value>> {
        self.for_thread_in(&Scope::All, thread)
    }

    /// The thread's ticket, when `scope` covers it.
    pub fn for_thread_in(&self, scope: &Scope, thread: &str) -> WorkResult<Option<Value>> {
        Ok(self
            .backend
            .thread_ticket(thread)?
            .filter(|item| scope.admits(item))
            .map(|i| i.to_json()))
    }

    /// The persisted wakeup is the outbox; delivery acknowledgement is separate from run acknowledgement.
    pub fn due_goal_wakeups(&self, now: i64) -> WorkResult<Vec<Value>> {
        self.backend.due_goal_wakeups(now)
    }

    pub fn goal_wakeup_delivered(&self, ticket: &str, wakeup: &str, now: i64) -> WorkResult<()> {
        self.backend.goal_wakeup_delivered(ticket, wakeup, now)
    }

    /// Newest first. `open` is anything not done; `proposed` is open with a proposal.
    pub fn list(
        &self,
        status: &str,
        limit: usize,
        offset: usize,
    ) -> WorkResult<(usize, Vec<Value>)> {
        self.list_in(&Scope::All, status, limit, offset)
    }

    pub fn list_in(
        &self,
        scope: &Scope,
        status: &str,
        limit: usize,
        offset: usize,
    ) -> WorkResult<(usize, Vec<Value>)> {
        self.backend.list(scope, status, limit, offset)
    }

    pub fn events(&self, reference: &str, after: i64, limit: usize) -> WorkResult<Value> {
        self.backend.events(reference, Paging::After(after), limit)
    }

    /// Newest first, strictly older than `before`; `next` is the cursor for the next
    /// (older) page.
    pub fn events_before(&self, reference: &str, before: i64, limit: usize) -> WorkResult<Value> {
        self.backend
            .events(reference, Paging::Before(before), limit)
    }

    /// Ranked full-text search over ticket summaries, done-when, log entries and
    /// handoffs. One hit per ticket (its best-ranked event), best first.
    pub fn search(&self, query: &str, status: &str, limit: usize) -> WorkResult<Value> {
        self.search_in(&Scope::All, query, status, limit)
    }

    pub fn search_in(
        &self,
        scope: &Scope,
        query: &str,
        status: &str,
        limit: usize,
    ) -> WorkResult<Value> {
        self.backend.search(scope, query, status, limit)
    }

    /// The newest event's sequence number and hash (`0` and the genesis hash when empty).
    pub fn head(&self) -> WorkResult<(i64, String)> {
        self.backend.head()
    }

    /// The stored hash of event `seq`, if that event exists.
    pub fn hash_at(&self, seq: i64) -> WorkResult<Option<String>> {
        self.backend.hash_at(seq)
    }

    /// Every ticket's events after `after`, oldest first, each with its ticket's ref,
    /// current summary and status: the indexer's feed. `next` is the cursor for the
    /// following page (null when this page reaches the head).
    pub fn feed(&self, after: i64, limit: usize) -> WorkResult<Value> {
        self.backend.feed(after, limit)
    }

    /// Counts for the dashboard: status totals, stale tickets (open or blocked with no
    /// event for `stale_after` seconds as of `now`), open tickets with no model-written
    /// handoff, and open tickets with a pending close proposal.
    pub fn stats(&self, now: i64, stale_after: i64) -> WorkResult<super::stats::Stats> {
        self.backend.stats(now, stale_after)
    }

    /// Recompute every hash in order. `first_bad_seq` names the first row whose content,
    /// link or hash does not match.
    pub fn verify_chain(&self) -> WorkResult<Value> {
        self.backend.verify_chain()
    }

    /// Regenerate `work_items` from the log.
    pub fn rebuild_projection(&mut self) -> WorkResult<()> {
        self.backend.rebuild_projection()
    }

    pub fn snapshot(&self) -> WorkResult<Vec<Item>> {
        self.backend.snapshot()
    }
}

/// The words of a search: runs of letters and digits, at most 16 of them, each cut to
/// 64 characters. Nothing else in the user's text reaches a backend's query syntax.
pub fn search_terms(query: &str) -> Vec<String> {
    query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.chars().take(64).collect::<String>())
        .take(16)
        .collect()
}

/// User text as FTS5 input: each term is quoted and terms are OR-ed, so no FTS syntax
/// (operators, column filters, prefixes, NEAR, quotes) can be expressed. `None` when
/// nothing searchable remains.
pub fn fts_query(query: &str) -> Option<String> {
    let terms = search_terms(query);
    if terms.is_empty() {
        return None;
    }
    Some(
        terms
            .iter()
            .map(|t| format!("\"{t}\""))
            .collect::<Vec<_>>()
            .join(" OR "),
    )
}

/// Refuse a search the store cannot run, before any backend sees it.
pub(super) fn search_request(query: &str, status: &str) -> WorkResult<(Vec<String>, bool)> {
    if text::chars_of(query) > 300 {
        return Err(WorkError::Invalid("q: at most 300 characters".into()));
    }
    let terms = search_terms(query);
    if terms.is_empty() {
        return Err(WorkError::Invalid(
            "q: give some words to search for".into(),
        ));
    }
    let open_only = match status {
        "open" => true,
        "all" => false,
        _ => return Err(WorkError::Invalid("status must be open or all".into())),
    };
    Ok((terms, open_only))
}

/// One search hit, as both backends serve it.
pub(super) fn search_hit(found: &Item, kind: &str, seq: i64, at: &str, snippet: &str) -> Value {
    json!({
        "ref": found.id,
        "summary": found.summary,
        "status": found.status,
        "kind": kind,
        "seq": seq,
        "at": at,
        "snippet": text::trim(snippet, 300),
    })
}

/// The clock, separated from the connection so a write closure can draft events
/// while the transaction holds the connection.
pub struct StoreView<'a> {
    clock: &'a Clock,
    prefix: &'static str,
}
impl StoreView<'_> {
    fn draft(&self, actor: &Actor, kind: &'static str, payload: Value) -> Draft {
        Draft {
            kind,
            at: (self.clock)(),
            actor: actor.alias.clone(),
            actor_principal: actor.principal.clone(),
            workload: actor.workload.clone(),
            task_id: actor.task_id.clone(),
            payload,
            imported: false,
        }
    }
}

/// Whose tickets a read returns, and whose a request may name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// An admin: every ticket.
    All,
    /// The tickets this person owns: by principal, or by address for a ticket opened
    /// before principals were recorded. An empty value owns nothing.
    Owner { principal: String, alias: String },
}

impl Scope {
    pub fn of(actor: &Actor) -> Self {
        if actor.admin {
            Self::All
        } else {
            Self::Owner {
                principal: actor.principal.clone(),
                alias: actor.alias.trim().to_lowercase(),
            }
        }
    }

    /// The rule the backends' `list` and `search` apply in SQL; `tests/tickets_scope.rs`
    /// holds the two to the same answer.
    pub fn admits(&self, item: &Item) -> bool {
        match self {
            Self::All => true,
            Self::Owner { principal, alias } => {
                if item.owner_principal.is_empty() {
                    !alias.is_empty() && item.requester.trim().to_lowercase() == *alias
                } else {
                    item.owner_principal == *principal
                }
            }
        }
    }
}

fn owner_or_admin(item: &Item, actor: &Actor, verb: &str) -> WorkResult<()> {
    if actor.admin
        || (!actor.alias.is_empty()
            && actor.alias.trim().to_lowercase() == item.requester.trim().to_lowercase())
    {
        return Ok(());
    }
    Err(WorkError::Forbidden(format!(
        "only {}'s owner ({}) or an admin may {verb} it",
        item.id, item.requester
    )))
}

fn goal_owner(item: &Item, actor: &Actor) -> WorkResult<()> {
    if !actor.principal.is_empty()
        && !item.owner_principal.is_empty()
        && (actor.admin || actor.principal == item.owner_principal)
    {
        Ok(())
    } else {
        Err(WorkError::Forbidden(
            "goal access requires its stable owner or an administrator".into(),
        ))
    }
}

pub(super) fn known_ref(reference: &str) -> WorkResult<String> {
    parse_ref(reference)
        .map(|(id, _)| id)
        .ok_or_else(|| WorkError::NotFound(format!("no such item {reference:?}")))
}

/// Event kinds are a closed set; stored strings map back to their static names.
pub fn leak_kind(kind: &str) -> &'static str {
    match kind {
        "opened" => "opened",
        "note" => "note",
        "checkpoint" => "checkpoint",
        "auto_trace" => "auto_trace",
        "close_proposed" => "close_proposed",
        "closed" => "closed",
        "reopened" => "reopened",
        "amended" => "amended",
        "imported_legacy" => "imported_legacy",
        "decision" => "decision",
        "finding" => "finding",
        "blocker" => "blocker",
        "unblocked" => "unblocked",
        "attached" => "attached",
        "goal_state" => "goal_state",
        other => super::record::kind(other).unwrap_or("unknown"),
    }
}

pub fn event_hash(seq: i64, item: &str, event: &Draft, prev: &str) -> String {
    let body = json!({
        "seq": seq,
        "item": item,
        "kind": event.kind,
        "at": event.at,
        "actor": event.actor,
        "actor_principal": event.actor_principal,
        "workload": event.workload,
        "task_id": event.task_id,
        "payload": event.payload,
        "imported": event.imported,
        "prev_hash": prev,
    });
    let mut hasher = Sha256::new();
    hasher.update(prev.as_bytes());
    hasher.update(crate::identity_inference::canonical(&body));
    format!("{:x}", hasher.finalize())
}

pub(super) fn encode_item(item: &Item) -> Value {
    json!({
        "id": item.id, "num": item.num, "status": item.status, "opened": item.opened,
        "requester": item.requester, "owner_principal": item.owner_principal,
        "category": item.category, "summary": item.summary, "exit_criteria": item.exit_criteria,
        "success_definition": item.success_definition, "constraints": item.constraints,
        "commits": item.commits, "hints": item.hints, "thread": item.thread,
        "close_proposed_at": item.close_proposed_at, "close_proposed_by": item.close_proposed_by,
        "body": item.body, "revision": item.revision, "last_event_seq": item.last_event_seq,
        "threads": item.threads, "blockers": item.blockers, "handoff": item.handoff,
        "since": item.since, "trace": item.trace, "goal": item.goal,
        "record": item.record,
    })
}

fn values(value: &Value) -> Vec<Value> {
    value.as_array().cloned().unwrap_or_default()
}

pub(super) fn decode_item(state: &str) -> WorkResult<Item> {
    let v: Value = serde_json::from_str(state).map_err(|_| WorkError::Unavailable)?;
    Ok(Item {
        id: text_of(&v["id"]),
        num: v["num"].as_i64().unwrap_or(0),
        status: text_of(&v["status"]),
        opened: text_of(&v["opened"]),
        requester: text_of(&v["requester"]),
        owner_principal: text_of(&v["owner_principal"]),
        category: text_of(&v["category"]),
        summary: text_of(&v["summary"]),
        exit_criteria: text_of(&v["exit_criteria"]),
        success_definition: text_of(&v["success_definition"]),
        constraints: strings(&v["constraints"]),
        commits: strings(&v["commits"]),
        hints: v["hints"].clone(),
        thread: text_of(&v["thread"]),
        close_proposed_at: text_of(&v["close_proposed_at"]),
        close_proposed_by: text_of(&v["close_proposed_by"]),
        body: text_of(&v["body"]),
        revision: v["revision"].as_i64().unwrap_or(0),
        last_event_seq: v["last_event_seq"].as_i64().unwrap_or(0),
        threads: strings(&v["threads"]),
        blockers: values(&v["blockers"]),
        handoff: if v["handoff"].is_object() {
            v["handoff"].clone()
        } else {
            Value::Null
        },
        since: values(&v["since"]),
        goal: v
            .get("goal")
            .filter(|g| !g.is_null())
            .map(|g| serde_json::from_value(g.clone()).map_err(|_| WorkError::Unavailable))
            .transpose()?,
        trace: if v["trace"].is_object() {
            v["trace"].clone()
        } else {
            Value::Null
        },
        // Rows written before the record existed have no such key.
        record: v
            .get("record")
            .filter(|r| r.is_object())
            .map(|r| serde_json::from_value(r.clone()).map_err(|_| WorkError::Unavailable))
            .transpose()?
            .unwrap_or_default(),
    })
}

// ── requests ──────────────────────────────────────────────────────────────────

fn bounded(field: &str, value: &str, min: usize, max: usize) -> WorkResult<()> {
    let n = text::chars_of(value);
    if n < min || n > max {
        return Err(WorkError::Invalid(format!(
            "{field}: must be {min}-{max} characters (got {n})"
        )));
    }
    Ok(())
}

fn bounded_list(
    field: &str,
    items: &[String],
    max_items: usize,
    max_chars: usize,
) -> WorkResult<()> {
    if items.len() > max_items {
        return Err(WorkError::Invalid(format!(
            "{field}: at most {max_items} items"
        )));
    }
    for (i, item) in items.iter().enumerate() {
        if text::chars_of(item) > max_chars {
            return Err(WorkError::Invalid(format!(
                "{field}[{i}]: at most {max_chars} characters"
            )));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct OpenRequest {
    pub summary: String,
    pub exit_criteria: String,
    #[serde(default)]
    pub success_definition: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub constraints: Vec<String>,
    #[serde(default)]
    pub severity: Option<i64>,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default = "empty_object")]
    pub hints: Value,
    pub thread: String,
}
fn default_category() -> String {
    "feature".into()
}
fn empty_object() -> Value {
    json!({})
}
impl OpenRequest {
    fn validate(&self) -> WorkResult<()> {
        bounded("summary", &self.summary, 3, 300)?;
        bounded("exit_criteria", &self.exit_criteria, 3, 1000)?;
        bounded("success_definition", &self.success_definition, 0, 1000)?;
        bounded("thread", &self.thread, 1, 128)?;
        if !CATEGORIES.contains(&self.category.as_str()) {
            return Err(WorkError::Invalid(format!(
                "category: must be one of bug, feature, operational-excellence (got {:?})",
                self.category
            )));
        }
        bounded_list("constraints", &self.constraints, 20, 300)?;
        bounded_list("languages", &self.languages, 10, 50)?;
        if self.severity.is_some_and(|s| !(1..=5).contains(&s)) {
            return Err(WorkError::Invalid("severity: must be 1-5".into()));
        }
        if !self.hints.is_object() || self.hints.to_string().len() > 4096 {
            return Err(WorkError::Invalid(
                "hints: must be an object under 4 KB".into(),
            ));
        }
        if self.summary.trim().is_empty() {
            return Err(WorkError::Invalid(
                "summary: an item needs a summary".into(),
            ));
        }
        if self.exit_criteria.trim().is_empty() {
            return Err(WorkError::Invalid(
                "exit_criteria: how will you know it is done?".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct CheckpointRequest {
    pub completed: String,
    pub current_state: String,
    pub next_step: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub auto: bool,
    #[serde(default)]
    pub open_questions: Vec<String>,
}
impl CheckpointRequest {
    fn validate(&self) -> WorkResult<()> {
        bounded("completed", &self.completed, 1, 500)?;
        bounded("current_state", &self.current_state, 1, 500)?;
        bounded("next_step", &self.next_step, 1, 500)?;
        bounded_list("evidence", &self.evidence, 8, 500)?;
        bounded_list("open_questions", &self.open_questions, 8, 300)
    }
}

#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Amend {
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub exit_criteria: Option<String>,
    #[serde(default)]
    pub constraints: Option<Vec<String>>,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct PatchRequest {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub amend: Option<Amend>,
    pub reason: String,
}
impl PatchRequest {
    fn validate(&self) -> WorkResult<()> {
        bounded("reason", &self.reason, 3, 500)?;
        if text::one_line(&self.reason).is_empty() {
            return Err(WorkError::Invalid("reason: needs a reason".into()));
        }
        if let Some(status) = &self.status
            && !["open", "blocked"].contains(&status.as_str())
        {
            return Err(WorkError::Invalid(
                "status: must be open or blocked (close with /close)".into(),
            ));
        }
        if let Some(amend) = &self.amend {
            if let Some(summary) = &amend.summary {
                bounded("amend.summary", summary, 3, 300)?;
                if summary.trim().is_empty() {
                    return Err(WorkError::Invalid("amend.summary: needs text".into()));
                }
            }
            if let Some(exit) = &amend.exit_criteria {
                bounded("amend.exit_criteria", exit, 3, 1000)?;
                if exit.trim().is_empty() {
                    return Err(WorkError::Invalid("amend.exit_criteria: needs text".into()));
                }
            }
            if let Some(constraints) = &amend.constraints {
                bounded_list("amend.constraints", constraints, 20, 300)?;
            }
        }
        if self.status.is_none()
            && self.amend.as_ref().is_none_or(|a| {
                a.summary.is_none() && a.exit_criteria.is_none() && a.constraints.is_none()
            })
        {
            return Err(WorkError::Invalid(
                "give a status, an amendment, or both".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct ProposalRequest {
    pub outcome: String,
    #[serde(default)]
    pub evidence: Vec<String>,
}
impl ProposalRequest {
    fn validate(&self) -> WorkResult<()> {
        bounded("outcome", &self.outcome, 3, 1000)?;
        bounded_list("evidence", &self.evidence, 8, 300)
    }
}

#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
pub struct CloseRequest {
    #[serde(default)]
    pub commits: Vec<String>,
    #[serde(default)]
    pub reason: String,
}
impl CloseRequest {
    fn validate(&self) -> WorkResult<()> {
        bounded_list("commits", &self.commits, 20, 80)?;
        bounded("reason", &self.reason, 0, 500)
    }
}
