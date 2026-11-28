//! `control-plane ticket-pg-migrate` and `control-plane ticket-pg-import`: the SQLite
//! ticket store into PostgreSQL (docs/ticket-storage-roadmap.md).
//!
//! The import appends each event through the PostgreSQL backend, which applies it to its
//! ticket and computes its hash again. An event is kept only if that hash is the one it
//! carried in SQLite, so a finished import has the same chain, not a copy of one. It
//! starts after the target's head, so running it again copies only what is new.
//!
//! Turn bodies are not copied. They are erasable, and until the turn store itself moves,
//! an erase would reach SQLite and leave the copy here.
use super::anchor;
use super::backend::Backend;
use super::pg::{Pg, PgConfig, Refused, migrate};
use super::sqlite::Sqlite;
use super::store::{Item, WorkError, apply};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Events per transaction.
const BATCH: usize = 1000;
/// Idempotency rows per transaction; their stored results can be large.
const ROWS: usize = 200;
/// How many times to go round again when the source grew during the copy.
const ROUNDS: usize = 5;

fn fail(what: &'static str) -> impl Fn(WorkError) -> String {
    move |e| format!("{what}: {e:?}")
}

/// How far a copier has read in the source's idempotency table, which has no chain to
/// resume from. Starting again from the beginning is safe: a key already copied is kept.
#[derive(Default)]
pub struct Cursor {
    keys: i64,
}

/// What `copy_new` has added to the target so far.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Copied {
    pub events: usize,
    pub keys: u64,
    pub deliveries: u64,
}

fn store(what: &'static str) -> impl Fn(WorkError) -> Refused {
    move |e| Refused::Store(format!("{what}: {e:?}"))
}

/// Append to `target` every event `source` has after the target's head, then the
/// idempotency keys and goal deliveries it lacks. The one copying step of the importer
/// and of the shadow follower (`ticket/shadow.rs`). `Refused::Diverged` means the target
/// holds an event the source does not, or would compute a different chain.
pub fn copy_new(
    source: &Sqlite,
    target: &mut Pg,
    cursor: &mut Cursor,
    copied: &mut Copied,
) -> Result<(), Refused> {
    let (at, hash) = target.head().map_err(store("tickets-db head"))?;
    if at > 0 && source.hash_at(at).map_err(store("source"))?.as_deref() != Some(&hash) {
        return Err(Refused::Diverged(format!(
            "the target's head (event {at}) is not in the source"
        )));
    }
    let mut after = at;
    loop {
        let events = source
            .events_after(after, BATCH)
            .map_err(store("source events"))?;
        let Some(last) = events.last() else { break };
        after = last.seq;
        target.import_batch(&events)?;
        copied.events += events.len();
    }
    loop {
        let (rows, last) = source
            .idempotency_after(cursor.keys, ROWS)
            .map_err(store("source idempotency"))?;
        if rows.is_empty() {
            break;
        }
        copied.keys += target
            .import_idempotency(&rows)
            .map_err(store("idempotency"))?;
        cursor.keys = last;
    }
    let deliveries = source
        .goal_deliveries()
        .map_err(store("source deliveries"))?;
    copied.deliveries += target
        .import_goal_deliveries(&deliveries)
        .map_err(store("deliveries"))?;
    Ok(())
}

/// Copy everything the target does not have yet, then check the result. The report's
/// `ok` is true only when every check passed; `error` says what stopped it.
pub fn run(source: &Sqlite, target: &mut Pg, registry: Option<&Path>) -> Value {
    let mut report = json!({"ok": false, "events_copied": 0});
    match copy(source, target, registry, &mut report) {
        Ok(ok) => report["ok"] = json!(ok),
        Err(error) => report["error"] = json!(error),
    }
    // The run is recorded where it happened, whatever its outcome: the report on stdout
    // goes with the container that printed it.
    if let Err(error) = target.record("import", &report) {
        report["ok"] = json!(false);
        report["error"] = json!(format!("recording the run: {error:?}"));
    }
    report
}

fn copy(
    source: &Sqlite,
    target: &mut Pg,
    registry: Option<&Path>,
    report: &mut Value,
) -> Result<bool, String> {
    let checked = source.verify_chain().map_err(fail("source chain"))?;
    if checked["ok"] != true {
        return Err(format!(
            "the source chain does not verify (first bad event {})",
            checked["first_bad_seq"]
        ));
    }
    let mut copied = Copied::default();
    let mut cursor = Cursor::default();
    let mut caught_up = false;
    for _ in 0..ROUNDS {
        let round = copy_new(source, target, &mut cursor, &mut copied);
        report["events_copied"] = json!(copied.events);
        round.map_err(|e| e.to_string())?;
        if source.head().map_err(fail("source head"))? == target.head().map_err(fail("target"))? {
            caught_up = true;
            break;
        }
    }
    let (events, head) = target.head().map_err(fail("target head"))?;
    report["head"] = json!({"events": events, "hash": head});
    report["caught_up"] = json!(caught_up);
    report["idempotency_keys_copied"] = json!(copied.keys);
    report["goal_deliveries_copied"] = json!(copied.deliveries);

    let verified = target.verify_chain().map_err(fail("target chain"))?;
    report["chain_verified"] = json!(verified["ok"] == true);

    // The tickets here must be what the log says they are. SQLite's own rows are compared
    // with the same replay but do not decide the outcome: a row written by an older build
    // stays as that build left it until `rebuild_projection` runs, and the report names it.
    let replayed = replay(source)?;
    let same = target.snapshot().map_err(fail("target tickets"))? == replayed;
    report["tickets_identical"] = json!(same);
    let behind: Vec<String> = source
        .snapshot()
        .map_err(fail("source tickets"))?
        .into_iter()
        .zip(&replayed)
        .filter(|(stored, replayed)| stored != *replayed)
        .map(|(stored, _)| stored.id)
        .collect();
    report["source_rows_behind_log"] = json!(behind);

    // Every head the catalog recorded while SQLite was the store must be in this chain. One
    // recorded past the end of the log is not in it either: the source lost events.
    let mut anchors_ok = true;
    report["anchors"] = match registry {
        None => Value::Null,
        Some(path) => {
            let anchors = anchor::recorded(path).map_err(fail("anchors"))?;
            let mut missing = Vec::new();
            for a in &anchors {
                if target.hash_at(a.events).map_err(fail("target"))?.as_deref() != Some(&a.head) {
                    missing.push(a.events);
                }
            }
            anchors_ok = missing.is_empty();
            json!({"checked": anchors.len(), "not_matching": missing})
        }
    };
    Ok(caught_up && verified["ok"] == true && same && anchors_ok)
}

/// Every ticket as the source's log says it is, in ticket-number order: the log replayed
/// in memory with this build's `apply`.
fn replay(source: &Sqlite) -> Result<Vec<Item>, String> {
    let mut tickets: HashMap<String, Item> = HashMap::new();
    let mut after = 0;
    loop {
        let events = source
            .events_after(after, BATCH)
            .map_err(fail("source events"))?;
        let Some(last) = events.last() else { break };
        after = last.seq;
        for event in &events {
            let current = tickets.remove(&event.item);
            let ticket = apply(current, event.seq, &event.draft(), &event.item)
                .map_err(|e| format!("event {}: {e:?}", event.seq))?;
            tickets.insert(event.item.clone(), ticket);
        }
    }
    let mut tickets: Vec<Item> = tickets.into_values().collect();
    tickets.sort_by_key(|t| t.num);
    Ok(tickets)
}

/// `control-plane ticket-pg-migrate`: create or update the schema, as `tickets_owner`.
pub fn migrate_command(args: &[String]) -> i32 {
    if !args.is_empty() {
        eprintln!("usage: control-plane ticket-pg-migrate");
        return 2;
    }
    match PgConfig::owner().and_then(|config| migrate(&config).map(|()| config.schema)) {
        Ok(schema) => {
            println!("{}", json!({"migrated": schema}));
            0
        }
        Err(_) => {
            eprintln!("ticket-pg-migrate: the migration failed");
            1
        }
    }
}

/// `control-plane ticket-pg-import [--db <path>] [--registry <path>] [--no-anchors]`: copy
/// the SQLite store (opened read-only) into PostgreSQL as `tickets_app` and print a JSON
/// report. Exits non-zero unless every check passed. The anchor check is skipped only when
/// `--no-anchors` says so: a catalog that is not where it was expected is an error, not a
/// check that quietly did not run.
pub fn command(args: &[String]) -> i32 {
    let root =
        PathBuf::from(std::env::var("INGEST_DATA_DIR").unwrap_or_else(|_| "/data/docling".into()));
    let mut db = super::store_path(&root);
    let mut registry = root.join("graphs/registry.sqlite3");
    let mut anchors = true;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let target = match arg.as_str() {
            "--db" => &mut db,
            "--registry" => &mut registry,
            "--no-anchors" => {
                anchors = false;
                continue;
            }
            _ => return usage(),
        };
        match it.next() {
            Some(path) => *target = PathBuf::from(path),
            None => return usage(),
        }
    }
    if anchors && !registry.is_file() {
        eprintln!(
            "ticket-pg-import: no catalog at {} to check anchors against (--no-anchors skips the check)",
            registry.display()
        );
        return 1;
    }
    let Ok(source) = Sqlite::open_read_only(&db) else {
        eprintln!(
            "ticket-pg-import: cannot open the ticket store at {}",
            db.display()
        );
        return 1;
    };
    let Ok(mut target) = PgConfig::app().and_then(|config| Pg::open(&config)) else {
        eprintln!("ticket-pg-import: cannot open tickets-db");
        return 1;
    };
    let report = run(&source, &mut target, anchors.then_some(&*registry));
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
    );
    i32::from(report["ok"] != true)
}

fn usage() -> i32 {
    eprintln!(
        "usage: control-plane ticket-pg-import [--db <path>] [--registry <path>] [--no-anchors]"
    );
    2
}
