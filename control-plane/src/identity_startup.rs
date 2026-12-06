//! Identity database bootstrap: the schema every handler relies on, the one-time
//! roster seed, and the compatibility migrations the retired Python service ran
//! at every start. Idempotent on an initialized database.
use crate::{Error, Result};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::{
    collections::BTreeMap,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

/// Every table the identity service owns, in the order the Python store created them.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS nonce (
    token_sha256 TEXT PRIMARY KEY,
    discord_id   TEXT NOT NULL,
    discord_tag  TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    consumed_at  INTEGER
);
CREATE TABLE IF NOT EXISTS binding (
    discord_id   TEXT PRIMARY KEY,
    google_email TEXT NOT NULL UNIQUE,
    linked_at    INTEGER NOT NULL,
    reattest_by  INTEGER NOT NULL,
    given_name   TEXT,
    full_name    TEXT,
    picture      TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    at           INTEGER NOT NULL,
    discord_id   TEXT,
    google_email TEXT,
    action       TEXT NOT NULL,
    detail       TEXT
);
CREATE INDEX IF NOT EXISTS idx_nonce_discord ON nonce(discord_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_nonce_expiry  ON nonce(expires_at);
CREATE INDEX IF NOT EXISTS idx_audit_at      ON audit(at DESC);
CREATE TABLE IF NOT EXISTS identity_migration (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), activated_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS stable_principal (
    id TEXT PRIMARY KEY, storage_alias TEXT NOT NULL UNIQUE,
    discord_id TEXT UNIQUE, issuer TEXT, external_subject TEXT,
    UNIQUE(issuer, external_subject)
);
CREATE TABLE IF NOT EXISTS task_authorization (
    task_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL, client_id TEXT NOT NULL,
    discord_id TEXT NOT NULL, issued_ns INTEGER NOT NULL, deadline INTEGER NOT NULL,
    manifest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS job_revocation (subject TEXT PRIMARY KEY, cutoff_ns INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS privacy_blocks (digest TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS privacy_requests (
    id TEXT PRIMARY KEY, email TEXT NOT NULL, discord_id TEXT NOT NULL,
    state TEXT NOT NULL, created INTEGER NOT NULL, plan TEXT NOT NULL DEFAULT '{}',
    sha TEXT NOT NULL DEFAULT '', approved_by TEXT NOT NULL DEFAULT '',
    expires INTEGER NOT NULL DEFAULT 0, result TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS credential_revocation (
    subject TEXT PRIMARY KEY,
    cutoff_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS deauth_outbox (
    discord_id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    cutoff_ns INTEGER NOT NULL,
    cloudflare TEXT NOT NULL DEFAULT 'pending'
);
CREATE TABLE IF NOT EXISTS access_cleanup (
 discord_id TEXT PRIMARY KEY, email TEXT NOT NULL, actor TEXT NOT NULL,
 phase TEXT NOT NULL, user_id TEXT, mfa_ids TEXT, steps TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, retry_at INTEGER NOT NULL DEFAULT 0,
 error TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS broker_google_flow (
    state_hash TEXT PRIMARY KEY, principal TEXT NOT NULL REFERENCES stable_principal(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL, payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS broker_google_session (
    principal TEXT PRIMARY KEY REFERENCES stable_principal(id) ON DELETE CASCADE,
    google_subject TEXT NOT NULL UNIQUE, connected_ns INTEGER NOT NULL,
    generation TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS principal_credential (
    principal TEXT NOT NULL REFERENCES stable_principal(id) ON DELETE CASCADE,
    name TEXT NOT NULL, payload TEXT NOT NULL,
    created_ns INTEGER NOT NULL, verified_ns INTEGER,
    status TEXT NOT NULL DEFAULT 'stored',
    hosts TEXT,
    PRIMARY KEY (principal, name)
);
CREATE TABLE IF NOT EXISTS access_sync (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    fingerprint TEXT NOT NULL, synced_at INTEGER NOT NULL,
    retry_at INTEGER NOT NULL, error TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS account_ban (
    discord_id TEXT PRIMARY KEY, active INTEGER NOT NULL,
    was_admin INTEGER NOT NULL, changed_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ban_key (
    discord_id TEXT NOT NULL, kind TEXT NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(discord_id,kind,digest)
);
CREATE INDEX IF NOT EXISTS ban_key_lookup ON ban_key(kind,digest);
CREATE TABLE IF NOT EXISTS moderation_event (
    id INTEGER PRIMARY KEY, discord_id TEXT NOT NULL, action TEXT NOT NULL,
    actor TEXT NOT NULL, reason TEXT NOT NULL, at_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS invitation (
    discord_id     TEXT PRIMARY KEY,
    tier           TEXT NOT NULL CHECK(tier IN ('reader','operator')),
    invited_by     TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    consumed_at    INTEGER,
    consumed_email TEXT,
    revoked_at     INTEGER,
    notify_discord_id TEXT,
    notified_at    INTEGER
);
CREATE TABLE IF NOT EXISTS invitation_record (
    invitation_id TEXT PRIMARY KEY,
    discord_id TEXT NOT NULL,
    tier TEXT NOT NULL,
    invited_by TEXT NOT NULL,
    guild_id TEXT,
    channel_id TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    consumed_email TEXT,
    revoked_at INTEGER,
    superseded_at INTEGER,
    delivery_status TEXT,
    delivery_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_invitation_record_discord
    ON invitation_record(discord_id, created_at DESC);
CREATE TABLE IF NOT EXISTS auth_state (
    key TEXT PRIMARY KEY, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_principals (
    email TEXT PRIMARY KEY,
    tier TEXT NOT NULL CHECK(tier IN ('reader','operator','admin')),
    since INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_changes (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL REFERENCES auth_principals(email) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    old_tier TEXT,
    new_tier TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_changes_at ON auth_changes(at DESC,id DESC);
CREATE TABLE IF NOT EXISTS allowed_channel (
    channel_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    exec INTEGER NOT NULL DEFAULT 0 CHECK(exec IN (0,1)),
    registered_by TEXT NOT NULL,
    since INTEGER NOT NULL
);
";

/// Columns added after a table first shipped; `CREATE TABLE IF NOT EXISTS` never adds them.
const LATER_COLUMNS: &[(&str, &str, &str)] = &[
    // stored | verified | invalid (refused by the provider on use); docs/byok.md.
    (
        "principal_credential",
        "status",
        "TEXT NOT NULL DEFAULT 'stored'",
    ),
    // The hosts a YAML source's key may be sent to, a JSON list; NULL for a listed provider.
    ("principal_credential", "hosts", "TEXT"),
    ("invitation", "notify_discord_id", "TEXT"),
    ("invitation", "notified_at", "INTEGER"),
    ("invitation", "invitation_id", "TEXT"),
    ("invitation", "guild_id", "TEXT"),
    ("invitation", "channel_id", "TEXT"),
    ("invitation", "delivery_status", "TEXT"),
    ("invitation", "delivery_at", "INTEGER"),
    // The Google address the admin invited; a first link completes on sign-in only for it.
    ("invitation", "email", "TEXT"),
    ("invitation_record", "email", "TEXT"),
    // The onboarding page link: its secret's hash and the Discord name the page shows.
    ("invitation", "page_token_sha256", "TEXT"),
    ("invitation", "page_tag", "TEXT"),
    ("binding", "given_name", "TEXT"),
    ("binding", "full_name", "TEXT"),
    ("binding", "picture", "TEXT"),
    ("nonce", "attempt_id", "TEXT"),
    ("audit", "attempt_id", "TEXT"),
];

pub(crate) const TIERS: [&str; 3] = ["reader", "operator", "admin"];

/// `<email> [tier]` per line; the shared roster grammar every service parses.
pub(crate) fn parse_principals(text: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for raw in text.lines() {
        let fields: Vec<_> = raw
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if fields.is_empty() {
            continue;
        }
        if fields.len() > 2 {
            return Err(Error::Invalid);
        }
        let email = fields[0].to_lowercase();
        let tier = match fields.get(1).map(|v| v.to_lowercase()).as_deref() {
            None => "reader".to_owned(),
            Some("contributor") => "operator".to_owned(),
            Some(t) if TIERS.contains(&t) => t.to_owned(),
            Some(_) => return Err(Error::Invalid),
        };
        if !email.contains('@') {
            return Err(Error::Invalid);
        }
        if out.get(&email).is_some_and(|old| *old != tier) {
            return Err(Error::Invalid);
        }
        out.insert(email, tier);
    }
    if out.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(out)
}

fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = db.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(names.iter().any(|n| n == column))
}

/// Open (creating when absent) the identity database with the Python store's pragmas.
pub(crate) fn open(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| Error::Unavailable)?;
    }
    if path.exists()
        && !std::fs::symlink_metadata(path)
            .map_err(|_| Error::Unavailable)?
            .is_file()
    {
        return Err(Error::Unavailable);
    }
    if !path.exists() {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| Error::Unavailable)?;
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_secs(15))?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
    Ok(db)
}

/// Create or upgrade every table. Safe to repeat.
pub(crate) fn migrate(db: &mut Connection) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    tx.execute_batch(crate::approvals::SCHEMA)?;
    for (table, column, kind) in LATER_COLUMNS {
        if !has_column(&tx, table, column)? {
            tx.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"),
                [],
            )?;
        }
    }
    tx.execute(
        "UPDATE invitation SET tier='operator' WHERE tier='contributor'",
        [],
    )?;
    tx.execute(
        "UPDATE invitation SET invitation_id=lower(hex(randomblob(16))) WHERE invitation_id IS NULL",
        [],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO invitation_record (invitation_id,discord_id,tier,invited_by,guild_id,channel_id,created_at,expires_at,consumed_at,consumed_email,revoked_at,delivery_status,delivery_at) SELECT invitation_id,discord_id,tier,invited_by,guild_id,channel_id,created_at,expires_at,consumed_at,consumed_email,revoked_at,delivery_status,delivery_at FROM invitation",
        [],
    )?;
    tx.execute(
        "UPDATE nonce SET attempt_id=lower(hex(randomblob(8))) WHERE attempt_id IS NULL",
        [],
    )?;
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_audit_discord ON audit(discord_id, at DESC);
         CREATE INDEX IF NOT EXISTS idx_audit_attempt ON audit(attempt_id);",
    )?;
    let now_ms = crate::identity_signing::now_ns()? / 1_000_000;
    tx.execute(
        "INSERT INTO auth_changes(email,at,actor,old_tier,new_tier) SELECT email,?,'migration:three-tiers','contributor','operator' FROM auth_principals WHERE tier='contributor'",
        [now_ms],
    )?;
    tx.execute(
        "UPDATE auth_principals SET tier='operator' WHERE tier='contributor'",
        [],
    )?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn initialized(db: &Connection) -> Result<bool> {
    crate::identity_writes::present(db, "SELECT 1 FROM auth_state WHERE key='initialized'", [])
}

/// Seed the roster once from the bootstrap text; returns how many were admitted (0 when
/// already initialized). Existing identity activity is never overwritten by a stale seed.
pub(crate) fn seed(db: &mut Connection, principals: &str) -> Result<usize> {
    let roster = parse_principals(principals)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if initialized(&tx)? {
        return Ok(0);
    }
    for table in ["binding", "audit"] {
        if crate::identity_writes::present(&tx, &format!("SELECT 1 FROM {table} LIMIT 1"), [])? {
            return Err(Error::Conflict);
        }
    }
    let now_ms = crate::identity_signing::now_ns()? / 1_000_000;
    for (email, tier) in &roster {
        tx.execute(
            "INSERT INTO auth_principals VALUES (?,?,?)",
            params![email, tier, now_ms],
        )?;
    }
    tx.execute("INSERT INTO auth_state VALUES ('initialized','seed')", [])?;
    tx.execute(
        "INSERT INTO audit(at,discord_id,google_email,action,detail,attempt_id) VALUES (?,NULL,NULL,'seed',?,'')",
        params![
            jsonwebtoken::get_current_timestamp(),
            format!("{} principal(s) from PRINCIPALS", roster.len())
        ],
    )?;
    tx.commit()?;
    Ok(roster.len())
}

/// Comma-separated Discord snowflakes; the grammar `DISCORD_ALLOWED_CHANNELS` always had.
pub(crate) fn parse_channel_ids(text: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for raw in text.split(',') {
        let id = raw.trim();
        if id.is_empty() {
            continue;
        }
        crate::identity_api::discord(id)?;
        if !out.iter().any(|v| v == id) {
            out.push(id.to_string());
        }
    }
    Ok(out)
}

/// Seed the channel registry once from the bootstrap lists; returns how many were
/// registered (0 when already initialized). Later changes go through the admin API.
pub(crate) fn seed_channels(db: &mut Connection, allowed: &str, exec: &str) -> Result<usize> {
    let allowed = parse_channel_ids(allowed)?;
    let exec = parse_channel_ids(exec)?;
    if exec.iter().any(|id| !allowed.contains(id)) {
        return Err(Error::Invalid);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if crate::identity_writes::present(
        &tx,
        "SELECT 1 FROM auth_state WHERE key='channels_initialized'",
        [],
    )? {
        return Ok(0);
    }
    let now_ms = crate::identity_signing::now_ns()? / 1_000_000;
    for id in &allowed {
        tx.execute(
            "INSERT INTO allowed_channel(channel_id,label,exec,registered_by,since) VALUES (?,?,?,?,?)",
            params![id, "", exec.contains(id) as i64, "seed", now_ms],
        )?;
    }
    tx.execute(
        "INSERT INTO auth_state VALUES ('channels_initialized','seed')",
        [],
    )?;
    tx.execute(
        "INSERT INTO audit(at,discord_id,google_email,action,detail,attempt_id) VALUES (?,NULL,NULL,'seed-channels',?,'')",
        params![
            jsonwebtoken::get_current_timestamp(),
            format!(
                "{} channel(s) from ALLOWED_CHANNELS, {} exec",
                allowed.len(),
                exec.len()
            )
        ],
    )?;
    tx.commit()?;
    Ok(allowed.len())
}

/// Everything the service needs before it accepts requests: (principals seeded,
/// channels seeded).
pub(crate) fn prepare(
    root: &Path,
    principals: &str,
    allowed_channels: &str,
    exec_channels: &str,
) -> Result<(usize, usize)> {
    let mut db = open(&root.join("bindings.sqlite"))?;
    migrate(&mut db)?;
    let people = seed(&mut db, principals)?;
    let channels = seed_channels(&mut db, allowed_channels, exec_channels)?;
    Ok((people, channels))
}

pub(crate) fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var("LINK_DATA_DIR").unwrap_or_else(|_| "/data/link".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("identity-startup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    #[test]
    fn fresh_database_is_seeded_once_and_migration_is_idempotent() {
        let dir = scratch();
        assert_eq!(
            prepare(
                &dir,
                "owner@example.com admin\nreader@example.com\n",
                "123456789012345678, 223456789012345678",
                "223456789012345678"
            )
            .unwrap(),
            (2, 2)
        );
        assert_eq!(
            prepare(&dir, "someone@example.org admin", "323456789012345678", "").unwrap(),
            (0, 0)
        );
        let db = open(&dir.join("bindings.sqlite")).unwrap();
        let tiers: Vec<(String, String)> = db
            .prepare("SELECT email,tier FROM auth_principals ORDER BY email")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            tiers,
            vec![
                ("owner@example.com".to_owned(), "admin".to_owned()),
                ("reader@example.com".to_owned(), "reader".to_owned())
            ]
        );
        assert!(has_column(&db, "invitation", "delivery_at").unwrap());
        assert!(has_column(&db, "audit", "attempt_id").unwrap());
        let seeded: String = db
            .query_row("SELECT detail FROM audit WHERE action='seed'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(seeded, "2 principal(s) from PRINCIPALS");
        let channels: Vec<(String, i64)> = db
            .prepare("SELECT channel_id,exec FROM allowed_channel ORDER BY channel_id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            channels,
            vec![
                ("123456789012345678".to_owned(), 0),
                ("223456789012345678".to_owned(), 1)
            ]
        );
        assert!(prepare(&dir.join("missing").join("deeper"), "x@example.com", "", "").is_ok());
        // An exec channel that is not allowed, or a non-snowflake, refuses the seed.
        assert!(
            seed_channels(
                &mut open(&dir.join("x.sqlite")).unwrap(),
                "123456789012345678",
                "999999999999999999"
            )
            .is_err()
        );
        assert!(parse_channel_ids("123456789012345678,abc").is_err());
        assert_eq!(
            parse_channel_ids(" 123456789012345678 ,123456789012345678,")
                .unwrap()
                .len(),
            1
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn legacy_tables_gain_later_columns_and_contributors_become_operators() {
        let dir = scratch();
        let path = dir.join("bindings.sqlite");
        let mut db = open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE invitation (discord_id TEXT PRIMARY KEY, tier TEXT NOT NULL, invited_by TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER, consumed_email TEXT, revoked_at INTEGER);
             INSERT INTO invitation VALUES ('123456789012345','contributor','owner@x',1,2,NULL,NULL,NULL);
             CREATE TABLE auth_principals (email TEXT PRIMARY KEY, tier TEXT NOT NULL, since INTEGER NOT NULL);
             INSERT INTO auth_principals VALUES ('c@x.io','contributor',1);
             CREATE TABLE auth_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO auth_state VALUES ('initialized','seed');",
        )
        .unwrap();
        migrate(&mut db).unwrap();
        migrate(&mut db).unwrap();
        let (tier, record): (String, i64) = db
            .query_row(
                "SELECT (SELECT tier FROM invitation),(SELECT count(*) FROM invitation_record)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((tier.as_str(), record), ("operator", 1));
        let operator: String = db
            .query_row("SELECT tier FROM auth_principals", [], |r| r.get(0))
            .unwrap();
        assert_eq!(operator, "operator");
        assert_eq!(seed(&mut db, "x@y.z admin").unwrap(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn roster_grammar_matches_the_shared_parser() {
        let roster = parse_principals("A@X.io Admin\n# note\nb@x.io contributor\nc@x.io").unwrap();
        assert_eq!(roster["a@x.io"], "admin");
        assert_eq!(roster["b@x.io"], "operator");
        assert_eq!(roster["c@x.io"], "reader");
        assert!(parse_principals("a@x.io admin\na@x.io reader").is_err());
        assert!(parse_principals("nobody").is_err());
        assert!(parse_principals("a@x.io owner").is_err());
        assert!(parse_principals("# only comments").is_err());
    }
    #[test]
    fn seeding_refuses_to_overwrite_identity_history() {
        let dir = scratch();
        let mut db = open(&dir.join("bindings.sqlite")).unwrap();
        migrate(&mut db).unwrap();
        db.execute(
            "INSERT INTO binding(discord_id,google_email,linked_at,reattest_by) VALUES ('1','a@b.c',1,2)",
            [],
        )
        .unwrap();
        assert!(matches!(seed(&mut db, "a@b.c admin"), Err(Error::Conflict)));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
