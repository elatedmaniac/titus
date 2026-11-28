//! Work items: an append-only, hash-chained event log with a projection, served at
//! `/v1/tickets` (docs/work-items-api.md). Replaces docling's markdown ticket vault.
pub mod anchor;
pub mod api;
pub mod backend;
pub mod context;
pub mod export;
pub mod goal;
pub mod pg;
pub mod pg_import;
pub mod record;
pub mod shadow;
pub mod sqlite;
pub mod stats;
pub mod store;
pub mod text;
pub mod turns;

/// `control-plane ticket-export <dir> [--db <path>]`.
pub fn export_command(args: &[String]) -> i32 {
    export::command(args)
}

/// `control-plane ticket-turns <count | erase <principal> | prune <iso>> [--db <path>]`.
pub fn turns_command(args: &[String]) -> i32 {
    turns::command(args)
}

/// `control-plane ticket-pg-migrate`.
pub fn pg_migrate_command(args: &[String]) -> i32 {
    pg_import::migrate_command(args)
}

/// `control-plane ticket-pg-import [--db <path>] [--registry <path>] [--no-anchors]`.
pub fn pg_import_command(args: &[String]) -> i32 {
    pg_import::command(args)
}

use std::path::{Path, PathBuf};

/// `<INGEST_DATA_DIR>/work/work.sqlite3`, beside the catalog's `graphs/` directory.
pub fn store_path(root: &Path) -> PathBuf {
    root.join("work").join("work.sqlite3")
}

/// `<INGEST_DATA_DIR>/work/turns.sqlite3`, beside the event log but outside its chain.
pub fn turns_path(root: &Path) -> PathBuf {
    root.join("work").join("turns.sqlite3")
}
