//! Chain anchors: the ticket log's head hash, recorded hourly (and at shutdown) in the
//! catalog's `audit` table, a separate database. A rewrite of history that also
//! recomputes every hash passes `verify_chain`, but it cannot also match an anchor
//! written earlier into a different file, so verification compares the two.
use super::backend::Backend;
use super::store::{WorkError, WorkResult, WorkStore, iso_from_unix};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// The `audit.action` that marks an anchor row.
pub const ACTION: &str = "ticket.anchor";

/// One recorded head: the chain had `events` events and its newest hash was `head`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub head: String,
    pub events: i64,
    pub at: String,
}

/// The catalog registry, opened per call so the catalog keeps its own connection.
pub struct Anchors {
    path: PathBuf,
}

impl Anchors {
    /// `registry` is the catalog database (`<INGEST_DATA_DIR>/graphs/registry.sqlite3`).
    /// The `audit` table is created with the catalog's exact definition if absent.
    pub fn open(registry: &Path) -> WorkResult<Self> {
        let anchors = Self {
            path: registry.to_path_buf(),
        };
        anchors.connect()?.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit(sequence INTEGER PRIMARY KEY,at INTEGER NOT NULL,principal TEXT NOT NULL,actor TEXT NOT NULL,resource TEXT NOT NULL,action TEXT NOT NULL,outcome TEXT NOT NULL,policy_version TEXT NOT NULL);",
        )?;
        Ok(anchors)
    }

    fn connect(&self) -> WorkResult<Connection> {
        let db = Connection::open(&self.path)?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.execute_batch("PRAGMA synchronous=FULL;")?;
        Ok(db)
    }

    /// Record `anchor` as an audit row.
    pub fn record(&self, anchor: &Anchor, unix: i64) -> WorkResult<()> {
        let outcome = json!({"at": anchor.at, "events": anchor.events, "head": anchor.head});
        self.connect()?.execute(
            "INSERT INTO audit(at,principal,actor,resource,action,outcome,policy_version) VALUES(?,?,?,?,?,?,?)",
            params![
                unix,
                "control-plane",
                "control-plane",
                super::api::RESOURCE,
                ACTION,
                outcome.to_string(),
                ""
            ],
        )?;
        Ok(())
    }

    /// The newest anchor, or `None` when none was ever written.
    pub fn last(&self) -> WorkResult<Option<Anchor>> {
        let outcome: Option<String> = self
            .connect()?
            .query_row(
                "SELECT outcome FROM audit WHERE action=? ORDER BY sequence DESC LIMIT 1",
                [ACTION],
                |r| r.get(0),
            )
            .optional()?;
        let Some(outcome) = outcome else {
            return Ok(None);
        };
        parse(&outcome).map(Some)
    }
}

fn parse(outcome: &str) -> WorkResult<Anchor> {
    let value: Value = serde_json::from_str(outcome).map_err(|_| WorkError::Unavailable)?;
    Ok(Anchor {
        head: value["head"].as_str().unwrap_or_default().to_string(),
        events: value["events"].as_i64().unwrap_or(-1),
        at: value["at"].as_str().unwrap_or_default().to_string(),
    })
}

/// Every anchor in the catalog at `registry`, oldest first. Opens the file read-only and
/// creates nothing; a catalog with no audit table has no anchors.
pub fn recorded(registry: &Path) -> WorkResult<Vec<Anchor>> {
    let db = Connection::open_with_flags(registry, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_secs(10))?;
    let known: i64 = db.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='audit'",
        [],
        |r| r.get(0),
    )?;
    if known == 0 {
        return Ok(Vec::new());
    }
    let mut stmt = db.prepare("SELECT outcome FROM audit WHERE action=? ORDER BY sequence")?;
    let rows = stmt
        .query_map([ACTION], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    rows.iter().map(|outcome| parse(outcome)).collect()
}

/// Anchor the current head unless it is already the newest anchor (an idle hour adds
/// nothing). An empty log is not anchored. Returns the anchor written, if any.
pub fn anchor_now(
    store: &WorkStore<impl Backend>,
    anchors: &Anchors,
    unix: i64,
) -> WorkResult<Option<Anchor>> {
    let (events, head) = store.head()?;
    if events == 0 {
        return Ok(None);
    }
    if anchors
        .last()?
        .is_some_and(|last| last.events == events && last.head == head)
    {
        return Ok(None);
    }
    let anchor = Anchor {
        head,
        events,
        at: iso_from_unix(unix),
    };
    anchors.record(&anchor, unix)?;
    Ok(Some(anchor))
}

/// `verify_chain` plus the newest anchor: `last_anchor` reports it and whether the
/// chain still holds that head at that position. A mismatch fails verification and
/// drops the `control_plane_work_chain_verified` gauge to 0.
pub fn verify(store: &WorkStore<impl Backend>, anchors: Option<&Anchors>) -> WorkResult<Value> {
    let mut report = store.verify_chain()?;
    let last = match anchors {
        Some(anchors) => anchors.last()?,
        None => None,
    };
    match last {
        None => report["last_anchor"] = Value::Null,
        Some(anchor) => {
            let matches = anchor.events > 0
                && store.hash_at(anchor.events)?.as_deref() == Some(anchor.head.as_str());
            report["last_anchor"] = json!({
                "head": anchor.head, "events": anchor.events, "at": anchor.at, "matches": matches,
            });
            if !matches {
                report["ok"] = json!(false);
                crate::metrics::set_work_chain(false);
            }
        }
    }
    Ok(report)
}
