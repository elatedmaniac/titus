//! The SQLite backend of the ticket store: the schema, the transactions and every query.
//!
//! `work_events` is the source of truth. SQLite triggers abort every UPDATE and DELETE
//! on it, and each row's `hash` is `sha256(prev_hash || canonical_json(event))` in one
//! global chain, so any edit made by bypassing the triggers is detectable by
//! `verify_chain`. `work_items` is a projection maintained in the same transaction as
//! each event and can be regenerated with `rebuild_projection`.
use super::backend::{
    Backend, ChainCheck, Change, Paging, StoredEvent, Tx, events_page, feed_page, owner_of,
};
use super::store::{
    Actor, Draft, GENESIS, Item, Outcome, Scope, WorkError, WorkResult, apply, conflict,
    decode_item, encode_item, event_hash, fts_query, known_ref, search_hit, search_request,
    searchable, text_of, unix_from_iso,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use std::path::Path;

/// Every column of `work_events`, in the order `stored` reads them.
macro_rules! event_columns {
    () => {
        "seq,item,kind,at,actor,actor_principal,workload,task_id,payload,imported,prev_hash,hash"
    };
}

fn stored(r: &Row<'_>) -> rusqlite::Result<StoredEvent> {
    Ok(StoredEvent {
        seq: r.get(0)?,
        item: r.get(1)?,
        kind: r.get(2)?,
        at: r.get(3)?,
        actor: r.get(4)?,
        actor_principal: r.get(5)?,
        workload: r.get(6)?,
        task_id: r.get(7)?,
        payload: r.get(8)?,
        imported: r.get(9)?,
        prev_hash: r.get(10)?,
        hash: r.get(11)?,
    })
}

/// Bump when anything built from the log must be built again: the derived tables
/// (`ticket_threads`, `ticket_fts`) changed shape, or `apply` now records something in a
/// ticket that it did not when older rows of `work_items` were written. On open, a store
/// whose stored version differs rebuilds every ticket and derived table from the log.
///
/// 2: tickets written before `threads`, `since`, `trace` and `handoff` existed were never
/// rebuilt, so they were served without what their own events say.
const DERIVED_VERSION: &str = "3";

pub struct Sqlite {
    db: Connection,
}

impl Sqlite {
    pub fn open(path: &Path) -> WorkResult<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|_| WorkError::Unavailable)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|_| WorkError::Unavailable)?;
            }
        }
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS work_events(
               seq INTEGER PRIMARY KEY,
               item TEXT NOT NULL,
               kind TEXT NOT NULL,
               at TEXT NOT NULL,
               actor TEXT NOT NULL,
               actor_principal TEXT NOT NULL,
               workload TEXT NOT NULL,
               task_id TEXT NOT NULL,
               payload TEXT NOT NULL,
               imported INTEGER NOT NULL,
               prev_hash TEXT NOT NULL,
               hash TEXT NOT NULL UNIQUE);
             CREATE INDEX IF NOT EXISTS work_events_item ON work_events(item, seq);
             CREATE TRIGGER IF NOT EXISTS work_events_no_update BEFORE UPDATE ON work_events
               BEGIN SELECT RAISE(ABORT, 'work_events is append-only'); END;
             CREATE TRIGGER IF NOT EXISTS work_events_no_delete BEFORE DELETE ON work_events
               BEGIN SELECT RAISE(ABORT, 'work_events is append-only'); END;
             CREATE TABLE IF NOT EXISTS work_items(
               id TEXT PRIMARY KEY,
               num INTEGER NOT NULL UNIQUE,
               status TEXT NOT NULL,
               thread TEXT NOT NULL,
               close_proposed_at TEXT NOT NULL,
               state TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS work_items_thread ON work_items(thread, status);
             CREATE TABLE IF NOT EXISTS work_idempotency(
               principal TEXT NOT NULL,
               key TEXT NOT NULL,
               digest TEXT NOT NULL,
               status INTEGER NOT NULL,
               result TEXT NOT NULL,
               PRIMARY KEY(principal, key));
             CREATE TABLE IF NOT EXISTS ticket_threads(
               thread TEXT NOT NULL,
               item TEXT NOT NULL,
               seq INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS ticket_threads_thread ON ticket_threads(thread, seq);
             CREATE VIRTUAL TABLE IF NOT EXISTS ticket_fts USING fts5(
               item UNINDEXED, seq UNINDEXED, kind UNINDEXED, at UNINDEXED, body,
               tokenize='unicode61 remove_diacritics 2');
             CREATE TABLE IF NOT EXISTS ticket_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS goal_deliveries(
            ticket TEXT NOT NULL, wakeup TEXT NOT NULL, delivered INTEGER NOT NULL,
            PRIMARY KEY(ticket,wakeup));",
        )?;
        let mut store = Self { db };
        store.ensure_derived()?;
        Ok(store)
    }

    /// Open an existing store for reading only: no schema changes, no derived-table
    /// rebuild, nothing written. Used by `ticket-export` against a read-only mount.
    pub fn open_read_only(path: &Path) -> WorkResult<Self> {
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        // Fail here, not later, when the file is not a work store.
        db.query_row("SELECT COUNT(*) FROM work_events", [], |r| {
            r.get::<_, i64>(0)
        })?;
        Ok(Self { db })
    }

    /// Rebuild every ticket and derived table from the log when they predate this build,
    /// in one transaction with the new version.
    fn ensure_derived(&mut self) -> WorkResult<()> {
        let version: Option<String> = self
            .db
            .query_row(
                "SELECT value FROM ticket_meta WHERE key='derived_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if version.as_deref() == Some(DERIVED_VERSION) {
            return Ok(());
        }
        let tx = self.begin()?;
        Self::rebuild(&tx)?;
        tx.execute(
            "INSERT INTO ticket_meta(key,value) VALUES ('derived_version',?)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [DERIVED_VERSION],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Replace every ticket with the log replayed through `apply`, then the derived tables.
    fn rebuild(tx: &Connection) -> WorkResult<()> {
        tx.execute("DELETE FROM work_items", [])?;
        let events = {
            let mut stmt = tx.prepare(concat!(
                "SELECT ",
                event_columns!(),
                " FROM work_events ORDER BY seq"
            ))?;
            stmt.query_map([], stored)?.collect::<Result<Vec<_>, _>>()?
        };
        for event in events {
            let current = Self::load(tx, &event.item)?;
            let item = apply(current, event.seq, &event.draft(), &event.item)?;
            Self::save(tx, &item)?;
        }
        Self::rederive(tx)?;
        Ok(())
    }

    /// Rebuild `ticket_threads` and `ticket_fts` from every event in order.
    fn rederive(tx: &Connection) -> WorkResult<()> {
        tx.execute("DELETE FROM ticket_threads", [])?;
        tx.execute("DELETE FROM ticket_fts", [])?;
        let rows = {
            let mut stmt =
                tx.prepare("SELECT seq,item,kind,at,payload FROM work_events ORDER BY seq")?;
            stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        for (seq, item, kind, at, payload) in rows {
            let payload: Value = serde_json::from_str(&payload).unwrap_or(Value::Null);
            Self::derive(tx, seq, &item, &kind, &at, &payload)?;
        }
        Ok(())
    }

    /// Maintain the derived tables for one event, inside the event's transaction.
    fn derive(
        tx: &Connection,
        seq: i64,
        item: &str,
        kind: &str,
        at: &str,
        payload: &Value,
    ) -> WorkResult<()> {
        if matches!(kind, "opened" | "attached") {
            let thread = text_of(&payload["thread"]);
            if !thread.is_empty() {
                tx.execute(
                    "INSERT INTO ticket_threads(thread,item,seq) VALUES (?,?,?)",
                    params![thread, item, seq],
                )?;
            }
        }
        let body = searchable(kind, payload);
        if !body.trim().is_empty() {
            tx.execute(
                "INSERT INTO ticket_fts(item,seq,kind,at,body) VALUES (?,?,?,?,?)",
                params![item, seq, kind, at, body],
            )?;
        }
        Ok(())
    }

    fn begin(&mut self) -> WorkResult<Transaction<'_>> {
        Ok(self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    // ── projection rows ───────────────────────────────────────────────────────

    fn load(tx: &Connection, id: &str) -> WorkResult<Option<Item>> {
        let state: Option<String> = tx
            .query_row("SELECT state FROM work_items WHERE id=?", [id], |r| {
                r.get(0)
            })
            .optional()?;
        state.map(|s| decode_item(&s)).transpose()
    }

    fn save(tx: &Connection, item: &Item) -> WorkResult<()> {
        tx.execute(
            "INSERT INTO work_items(id,num,status,thread,close_proposed_at,state) VALUES (?,?,?,?,?,?)
             ON CONFLICT(id) DO UPDATE SET status=excluded.status, thread=excluded.thread,
               close_proposed_at=excluded.close_proposed_at, state=excluded.state",
            params![
                item.id,
                item.num,
                item.status,
                item.thread,
                item.close_proposed_at,
                encode_item(item).to_string()
            ],
        )?;
        Ok(())
    }

    fn append(tx: &Connection, item_id: &str, event: &Draft) -> WorkResult<Item> {
        let (last_seq, prev): (i64, String) = tx
            .query_row(
                "SELECT seq, hash FROM work_events ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, GENESIS.to_string()));
        let seq = last_seq + 1;
        let current = Self::load(tx, item_id)?;
        let item = apply(current, seq, event, item_id)?;
        let hash = event_hash(seq, item_id, event, &prev);
        tx.execute(
            "INSERT INTO work_events(seq,item,kind,at,actor,actor_principal,workload,task_id,payload,imported,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                seq,
                item_id,
                event.kind,
                event.at,
                event.actor,
                event.actor_principal,
                event.workload,
                event.task_id,
                event.payload.to_string(),
                event.imported,
                prev,
                hash
            ],
        )?;
        Self::save(tx, &item)?;
        Self::derive(tx, seq, item_id, event.kind, &event.at, &event.payload)?;
        Ok(item)
    }

    // ── idempotency ───────────────────────────────────────────────────────────

    fn replay(
        tx: &Connection,
        actor: &Actor,
        key: Option<&str>,
        digest: &str,
    ) -> WorkResult<Option<Outcome>> {
        let Some(key) = key else { return Ok(None) };
        let row: Option<(String, u16, String)> = tx
            .query_row(
                "SELECT digest,status,result FROM work_idempotency WHERE principal=? AND key=?",
                params![actor.principal, key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((stored, status, result)) if stored == digest => Ok(Some(Outcome {
                status,
                body: serde_json::from_str(&result).map_err(|_| WorkError::Unavailable)?,
                events: Vec::new(),
            })),
            Some(_) => Err(conflict(
                "Idempotency-Key was already used for a different request",
            )),
        }
    }

    fn remember(
        tx: &Connection,
        actor: &Actor,
        key: Option<&str>,
        digest: &str,
        outcome: &Outcome,
    ) -> WorkResult<()> {
        if let Some(key) = key {
            tx.execute(
                "INSERT INTO work_idempotency(principal,key,digest,status,result) VALUES (?,?,?,?,?)",
                params![actor.principal, key, digest, outcome.status, outcome.body.to_string()],
            )?;
        }
        Ok(())
    }

    // ── reads ─────────────────────────────────────────────────────────────────

    fn existing(tx: &Connection, id: &str) -> WorkResult<Item> {
        Self::load(tx, id)?.ok_or_else(|| WorkError::NotFound(format!("no such item {id:?}")))
    }

    fn for_thread_tx(tx: &Connection, thread: &str) -> WorkResult<Option<Item>> {
        if thread.is_empty() {
            return Ok(None);
        }
        // A thread resolves through every ticket it owns or was attached to; the most
        // recent binding wins, and only open or blocked tickets count.
        let state: Option<String> = tx
            .query_row(
                "SELECT w.state FROM ticket_threads t JOIN work_items w ON w.id=t.item
                 WHERE t.thread=? AND w.status!='done' ORDER BY t.seq DESC LIMIT 1",
                [thread],
                |r| r.get(0),
            )
            .optional()?;
        state.map(|s| decode_item(&s)).transpose()
    }

    fn page(&self, reference: &str, paging: Paging, limit: usize) -> WorkResult<Value> {
        let id = known_ref(reference)?;
        Self::existing(&self.db, &id)?;
        let (sql, bound) = match paging {
            Paging::After(after) => (
                concat!(
                    "SELECT ",
                    event_columns!(),
                    " FROM work_events WHERE item=? AND seq>? ORDER BY seq LIMIT ?"
                ),
                after,
            ),
            Paging::Before(before) => (
                concat!(
                    "SELECT ",
                    event_columns!(),
                    " FROM work_events WHERE item=? AND seq<? ORDER BY seq DESC LIMIT ?"
                ),
                before,
            ),
        };
        let mut stmt = self.db.prepare(sql)?;
        let rows = stmt
            .query_map(params![id, bound, crate::safe::i64_of(limit + 1)], stored)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(events_page(rows, limit))
    }

    /// Up to `limit` events after `after`, oldest first, as stored.
    pub fn events_after(&self, after: i64, limit: usize) -> WorkResult<Vec<StoredEvent>> {
        let mut stmt = self.db.prepare(concat!(
            "SELECT ",
            event_columns!(),
            " FROM work_events WHERE seq>? ORDER BY seq LIMIT ?"
        ))?;
        let rows = stmt
            .query_map(params![after, crate::safe::i64_of(limit)], stored)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Up to `limit` idempotency rows `(principal, key, digest, status, result)` after
    /// row `after`, and the last row read (the next call's `after`).
    #[allow(clippy::type_complexity)] // one row of a five-column table, read in one place
    pub fn idempotency_after(
        &self,
        after: i64,
        limit: usize,
    ) -> WorkResult<(Vec<(String, String, String, i32, String)>, i64)> {
        let mut stmt = self.db.prepare(
            "SELECT rowid,principal,key,digest,status,result FROM work_idempotency
             WHERE rowid>? ORDER BY rowid LIMIT ?",
        )?;
        let mut last = after;
        let mut out = Vec::new();
        let mut rows = stmt.query(params![after, crate::safe::i64_of(limit)])?;
        while let Some(r) = rows.next()? {
            last = r.get(0)?;
            out.push((r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?));
        }
        Ok((out, last))
    }

    /// Every goal wakeup delivery `(ticket, wakeup, delivered)`.
    pub fn goal_deliveries(&self) -> WorkResult<Vec<(String, String, i64)>> {
        let mut stmt = self
            .db
            .prepare("SELECT ticket,wakeup,delivered FROM goal_deliveries")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn raw(&self) -> &Connection {
        &self.db
    }
}

/// One write's view of the store: the connection while its transaction is open.
struct SqliteTx<'a>(&'a Connection);

impl Tx for SqliteTx<'_> {
    fn load(&self, id: &str) -> WorkResult<Option<Item>> {
        Sqlite::load(self.0, id)
    }

    fn thread_ticket(&self, thread: &str) -> WorkResult<Option<Item>> {
        Sqlite::for_thread_tx(self.0, thread)
    }

    fn next_number(&self) -> WorkResult<i64> {
        Ok(self
            .0
            .query_row("SELECT COALESCE(MAX(num),0)+1 FROM work_items", [], |r| {
                r.get(0)
            })?)
    }

    fn append(&self, item: &str, event: &Draft) -> WorkResult<Item> {
        Sqlite::append(self.0, item, event)
    }
}

/// `Scope::admits` over `work_items w`: ?1 is the owner's principal and ?2 their address,
/// both null for every ticket.
const OWNED: &str = "(?1 IS NULL OR CASE WHEN COALESCE(json_extract(w.state,'$.owner_principal'),'')='' THEN ?2<>'' AND lower(trim(COALESCE(json_extract(w.state,'$.requester'),'')))=?2 ELSE json_extract(w.state,'$.owner_principal')=?1 END)";

impl Backend for Sqlite {
    fn write(
        &mut self,
        actor: &Actor,
        key: Option<&str>,
        digest: &str,
        change: Change<'_>,
    ) -> WorkResult<Outcome> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(previous) = Self::replay(&tx, actor, key, digest)? {
            return Ok(previous);
        }
        let outcome = change(&SqliteTx(&tx))?;
        Self::remember(&tx, actor, key, digest, &outcome)?;
        tx.commit()?;
        Ok(outcome)
    }

    fn load(&self, id: &str) -> WorkResult<Option<Item>> {
        Self::load(&self.db, id)
    }

    fn thread_ticket(&self, thread: &str) -> WorkResult<Option<Item>> {
        Self::for_thread_tx(&self.db, thread)
    }

    fn events(&self, reference: &str, paging: Paging, limit: usize) -> WorkResult<Value> {
        self.page(reference, paging, limit)
    }

    /// The persisted wakeup is the outbox; delivery acknowledgement is separate from run acknowledgement.
    fn due_goal_wakeups(&self, now: i64) -> WorkResult<Vec<Value>> {
        let mut stmt = self.db.prepare(
            "SELECT w.id,w.thread,j.value FROM work_items w,
            json_each(w.state,'$.goal.wakeups') j
            WHERE w.status='open' AND json_extract(w.state,'$.goal.state') != 'cancelled'
            AND json_extract(j.value,'$.acknowledged')=0
            AND json_extract(j.value,'$.not_before')<=?1
            AND NOT EXISTS(SELECT 1 FROM goal_deliveries d WHERE d.ticket=w.id
                AND d.wakeup=json_extract(j.value,'$.id'))
            ORDER BY json_extract(j.value,'$.not_before'),w.id LIMIT 32",
        )?;
        let rows = stmt.query_map([now], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (ticket, thread, raw) = row?;
            let wake: super::goal::Wakeup =
                serde_json::from_str(&raw).map_err(|_| WorkError::Unavailable)?;
            out.push(json!({"kind":"goal_wakeup","ticket":ticket,"wakeup_id":wake.id,"thread_id":thread}));
        }
        Ok(out)
    }

    fn goal_wakeup_delivered(&self, ticket: &str, wakeup: &str, now: i64) -> WorkResult<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO goal_deliveries VALUES(?,?,?)",
            params![ticket, wakeup, now],
        )?;
        Ok(())
    }

    /// Newest first. `open` is anything not done; `proposed` is open with a proposal.
    fn list(
        &self,
        scope: &Scope,
        status: &str,
        limit: usize,
        offset: usize,
    ) -> WorkResult<(usize, Vec<Value>)> {
        let (principal, alias) = owner_of(scope);
        let filter = match status {
            "open" => "status!='done'",
            "proposed" => "status!='done' AND close_proposed_at!=''",
            "all" => "1=1",
            _ => {
                return Err(WorkError::Invalid(
                    "status must be open, proposed or all".into(),
                ));
            }
        };
        let total: usize = self.db.query_row(
            &format!("SELECT COUNT(*) FROM work_items w WHERE {filter} AND {OWNED}"),
            params![principal, alias],
            |r| r.get(0),
        )?;
        let mut stmt = self.db.prepare(&format!(
            "SELECT state FROM work_items w WHERE {filter} AND {OWNED} ORDER BY num DESC LIMIT ?3 OFFSET ?4"
        ))?;
        let rows = stmt
            .query_map(
                params![
                    principal,
                    alias,
                    crate::safe::i64_of(limit),
                    crate::safe::i64_of(offset)
                ],
                |r| r.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let items = rows
            .iter()
            .map(|s| decode_item(s).map(|i| i.to_json()))
            .collect::<WorkResult<Vec<_>>>()?;
        Ok((total, items))
    }

    /// Ranked full-text search over ticket summaries, done-when, log entries and
    /// handoffs. One hit per ticket (its best-ranked event), best first.
    fn search(&self, scope: &Scope, query: &str, status: &str, limit: usize) -> WorkResult<Value> {
        let (_, open_only) = search_request(query, status)?;
        let (principal, alias) = owner_of(scope);
        let Some(fts) = fts_query(query) else {
            return Ok(json!({"hits": []}));
        };
        let filter = if open_only {
            "AND w.status!='done'"
        } else {
            ""
        };
        let mut stmt = self.db.prepare(&format!(
            "SELECT f.item, f.seq, f.kind, f.at,
                    snippet(ticket_fts, 4, '', '', '…', 40),
                    w.state
             FROM ticket_fts f JOIN work_items w ON w.id=f.item
             WHERE ticket_fts MATCH ?3 {filter} AND {OWNED}
             ORDER BY bm25(ticket_fts), f.seq DESC
             LIMIT ?4"
        ))?;
        let rows = stmt
            .query_map(
                params![principal, alias, fts, crate::safe::i64_of(limit * 8)],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let mut seen = std::collections::HashSet::new();
        let mut hits = Vec::new();
        for (item, seq, kind, at, snippet, state) in rows {
            if !seen.insert(item) {
                continue;
            }
            hits.push(search_hit(&decode_item(&state)?, &kind, seq, &at, &snippet));
            if hits.len() == limit {
                break;
            }
        }
        Ok(json!({"hits": hits}))
    }

    /// The newest event's sequence number and hash (`0` and the genesis hash when empty).
    fn head(&self) -> WorkResult<(i64, String)> {
        Ok(self
            .db
            .query_row(
                "SELECT seq, hash FROM work_events ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, GENESIS.to_string())))
    }

    /// The stored hash of event `seq`, if that event exists.
    fn hash_at(&self, seq: i64) -> WorkResult<Option<String>> {
        Ok(self
            .db
            .query_row("SELECT hash FROM work_events WHERE seq=?", [seq], |r| {
                r.get(0)
            })
            .optional()?)
    }

    fn event_at(&self, seq: i64) -> WorkResult<Option<String>> {
        Ok(self
            .db
            .query_row("SELECT at FROM work_events WHERE seq=?", [seq], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Every ticket's events after `after`, oldest first, each with its ticket's ref,
    /// current summary and status: the indexer's feed. `next` is the cursor for the
    /// following page (null when this page reaches the head).
    fn feed(&self, after: i64, limit: usize) -> WorkResult<Value> {
        let rows = self.events_after(after, limit + 1)?;
        let (head, _) = self.head()?;
        feed_page(rows, limit, head, |id| Self::existing(&self.db, id))
    }

    /// Counts for the dashboard: status totals, stale tickets (open or blocked with no
    /// event for `stale_after` seconds as of `now`), open tickets with no model-written
    /// handoff, and open tickets with a pending close proposal.
    fn stats(&self, now: i64, stale_after: i64) -> WorkResult<super::stats::Stats> {
        let mut stats = super::stats::Stats::default();
        let rows = {
            let mut stmt = self.db.prepare("SELECT state FROM work_items")?;
            stmt.query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        for state in rows {
            let item = decode_item(&state)?;
            let last = self
                .event_at(item.last_event_seq)?
                .and_then(|at| unix_from_iso(&at));
            stats.count(&item, last, now, stale_after);
        }
        Ok(stats)
    }

    /// Recompute every hash in order. `first_bad_seq` names the first row whose content,
    /// link or hash does not match.
    fn verify_chain(&self) -> WorkResult<Value> {
        let mut stmt = self.db.prepare(concat!(
            "SELECT ",
            event_columns!(),
            " FROM work_events ORDER BY seq"
        ))?;
        let mut rows = stmt.query([])?;
        let mut check = ChainCheck::default();
        while let Some(r) = rows.next()? {
            check.push(&stored(r)?);
        }
        Ok(check.finish())
    }

    /// Regenerate `work_items` from the log.
    fn rebuild_projection(&mut self) -> WorkResult<()> {
        let tx = self.begin()?;
        Self::rebuild(&tx)?;
        tx.commit()?;
        Ok(())
    }

    fn snapshot(&self) -> WorkResult<Vec<Item>> {
        let mut stmt = self
            .db
            .prepare("SELECT state FROM work_items ORDER BY num")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter().map(|s| decode_item(s)).collect()
    }
}
