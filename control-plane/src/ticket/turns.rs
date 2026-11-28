//! The turn store: one row per agent turn holding what the model was given and what it
//! did, keyed by the turn id (`rid`). A ticket's `turn` event carries the row's digest.
//!
//! This is deliberately not part of the hash chain. A turn's inputs can hold a person's
//! words, so rows must be erasable (`erase_principal`) and prunable (`prune`); the chain
//! keeps only the digest, which proves what a surviving row said without keeping it.
use super::store::{WorkError, WorkResult};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

/// The largest stored turn, as canonical JSON bytes.
pub const MAX_BODY: usize = 2 * 1024 * 1024;

pub struct TurnStore {
    db: Connection,
}

impl TurnStore {
    pub fn open(path: &Path) -> WorkResult<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|_| WorkError::Unavailable)?;
        }
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA secure_delete=ON;
             CREATE TABLE IF NOT EXISTS turns(
               rid TEXT PRIMARY KEY,
               item TEXT NOT NULL,
               at TEXT NOT NULL,
               principal TEXT NOT NULL,
               digest TEXT NOT NULL,
               size INTEGER NOT NULL,
               body TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS turns_item ON turns(item, at);
             CREATE INDEX IF NOT EXISTS turns_principal ON turns(principal);",
        )?;
        Ok(Self { db })
    }

    /// Store one turn. Storing the same body again is a no-op; a different body under
    /// a stored rid is refused, so a digest on the chain always names one body.
    pub fn put(
        &mut self,
        item: &str,
        rid: &str,
        principal: &str,
        at: &str,
        body: &Value,
    ) -> WorkResult<Value> {
        if !super::record::rid_ok(rid) {
            return Err(WorkError::Invalid(
                "rid: 4-64 letters, digits or _ - . :".into(),
            ));
        }
        if !body.is_object() {
            return Err(WorkError::Invalid("body: a JSON object".into()));
        }
        let bytes = crate::identity_inference::canonical(body);
        if bytes.len() > MAX_BODY {
            return Err(WorkError::Invalid(format!(
                "body: at most {MAX_BODY} bytes (got {})",
                bytes.len()
            )));
        }
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let stored: Option<(String, String)> = self
            .db
            .query_row("SELECT digest, item FROM turns WHERE rid=?", [rid], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let created = match stored {
            Some((old, owner)) if old == digest && owner == item => false,
            Some(_) => {
                return Err(WorkError::Conflict {
                    detail: format!("turn {rid} is already stored with different content"),
                    existing: None,
                });
            }
            None => {
                let text = String::from_utf8(bytes.clone()).map_err(|_| WorkError::Unavailable)?;
                self.db.execute(
                    "INSERT INTO turns(rid,item,at,principal,digest,size,body) VALUES (?,?,?,?,?,?,?)",
                    params![rid, item, at, principal, digest, crate::safe::i64_of(bytes.len()), text],
                )?;
                true
            }
        };
        Ok(json!({"rid": rid, "digest": digest, "size": bytes.len(), "created": created}))
    }

    /// One turn of `item`, with the principal that produced it, or None.
    pub fn get(&self, item: &str, rid: &str) -> WorkResult<Option<(String, Value)>> {
        let row: Option<(String, String, String, i64, String)> = self
            .db
            .query_row(
                "SELECT at, principal, digest, size, body FROM turns WHERE rid=? AND item=?",
                params![rid, item],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((at, principal, digest, size, body)) = row else {
            return Ok(None);
        };
        let body: Value = serde_json::from_str(&body).map_err(|_| WorkError::Unavailable)?;
        Ok(Some((
            principal,
            json!({"rid": rid, "ticket": item, "at": at, "digest": digest, "size": size, "body": body}),
        )))
    }

    /// The stored turns of `item`, newest first, without their bodies.
    pub fn list(&self, item: &str, limit: usize) -> WorkResult<Value> {
        let mut stmt = self.db.prepare(
            "SELECT rid, at, digest, size FROM turns WHERE item=? ORDER BY at DESC, rid LIMIT ?",
        )?;
        let rows = stmt
            .query_map(
                params![item, crate::safe::i64_of(limit.clamp(1, 200))],
                |r| {
                    Ok(json!({
                        "rid": r.get::<_, String>(0)?,
                        "at": r.get::<_, String>(1)?,
                        "digest": r.get::<_, String>(2)?,
                        "size": r.get::<_, i64>(3)?,
                    }))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"turns": rows}))
    }

    /// Delete every turn a principal produced. Returns how many rows went.
    pub fn erase_principal(&mut self, principal: &str) -> WorkResult<usize> {
        Ok(self
            .db
            .execute("DELETE FROM turns WHERE principal=?", [principal])?)
    }

    /// Delete turns stored before `before` (an ISO timestamp, compared as text like
    /// every other timestamp in the store). Returns how many rows went.
    pub fn prune(&mut self, before: &str) -> WorkResult<usize> {
        Ok(self.db.execute("DELETE FROM turns WHERE at<?", [before])?)
    }

    pub fn count(&self) -> WorkResult<i64> {
        Ok(self
            .db
            .query_row("SELECT COUNT(*) FROM turns", [], |r| r.get(0))?)
    }
}

/// `control-plane ticket-turns <count | erase <principal> | prune <iso-timestamp>> [--db <path>]`.
/// Prints a JSON report. `erase` is the privacy step for one person's stored turns;
/// `prune` drops turns stored before a time.
pub fn command(args: &[String]) -> i32 {
    let mut words: Vec<&str> = Vec::new();
    let mut db: Option<std::path::PathBuf> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--db" => match it.next() {
                Some(path) => db = Some(std::path::PathBuf::from(path)),
                None => return usage(),
            },
            other if !other.starts_with('-') => words.push(other),
            _ => return usage(),
        }
    }
    let path = db.unwrap_or_else(|| {
        super::turns_path(&std::path::PathBuf::from(
            std::env::var("INGEST_DATA_DIR").unwrap_or_else(|_| "/data/docling".into()),
        ))
    });
    let Ok(mut store) = TurnStore::open(&path) else {
        eprintln!(
            "ticket-turns: cannot open the turn store at {}",
            path.display()
        );
        return 1;
    };
    let outcome = match words.as_slice() {
        ["count"] => store.count().map(|n| json!({"turns": n})),
        ["erase", principal] => store
            .erase_principal(principal)
            .map(|n| json!({"erased": n, "principal": principal})),
        ["prune", before] if super::store::unix_from_iso(before).is_some() => store
            .prune(before)
            .map(|n| json!({"pruned": n, "before": before})),
        _ => return usage(),
    };
    match outcome {
        Ok(report) => {
            println!("{report}");
            0
        }
        Err(_) => {
            eprintln!("ticket-turns: the turn store refused the change");
            1
        }
    }
}

fn usage() -> i32 {
    eprintln!(
        "usage: control-plane ticket-turns <count | erase <principal> | prune <iso-timestamp>> [--db <path>]"
    );
    2
}
