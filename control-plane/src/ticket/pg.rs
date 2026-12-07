//! The PostgreSQL backend of the ticket store (`tickets-db`). The tables are in
//! `pg_schema.sql`; docs/ticket-storage-roadmap.md says why the store is moving here.
//!
//! The chain means what it means in SQLite. The writer holds an advisory lock for the
//! length of its transaction, reads the head, and computes each hash in Rust with
//! `event_hash`; a trigger refuses any row that is not the next link. Payloads and ticket
//! state are stored as the exact text the control plane produced, with a generated JSONB
//! copy for queries, because JSONB reorders keys and reformats numbers.
//!
//! The client is the blocking one. It must be used from a thread that is not running
//! async tasks (`spawn_blocking`, a test, a command's own thread).
//!
//! Every connection is TLS 1.3 with the server's certificate checked against the project CA
//! and against the host name dialled (`tls`); there is no plaintext path. The server side is
//! postgres/tls-start.sh, and docs/encryption.md describes both.
use super::backend::{
    Backend, ChainCheck, Change, Paging, StoredEvent, Tx, events_page, feed_page, owner_of,
};
use super::stats::Stats;
use super::store::{
    Actor, Draft, GENESIS, Item, Outcome, Scope, WorkError, WorkResult, apply, conflict,
    decode_item, encode_item, event_hash, known_ref, search_hit, search_request, searchable,
    text_of, unix_from_iso,
};
use postgres::{Client, GenericClient, Row, Transaction, config::SslMode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_postgres_rustls::MakeRustlsConnect;

/// Bump when a projection table changes shape or meaning; `open` rebuilds every
/// projection from the log when the stored version differs.
const DERIVED_VERSION: &str = "2";
const DATABASE: &str = "tickets";
const SCHEMA: &str = include_str!("pg_schema.sql");
/// Rows read per round trip when the whole log is walked.
const WALK: i64 = 2000;

/// Search weights (`ticket_search.weight`): the summary and done-when, handoffs, the log.
const WEIGHT_A: i8 = 65;
const WEIGHT_B: i8 = 66;
const WEIGHT_C: i8 = 67;

macro_rules! event_columns {
    () => {
        "seq,item,kind,at,actor,actor_principal,workload,task_id,payload_text,imported,prev_hash,hash"
    };
}

thread_local! {
    /// What this thread is doing in the store, for the log line of a failure. The client is
    /// blocking, so an operation runs start to finish on the thread that began it.
    static DOING: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Names the operation until dropped, then puts back the one it was nested in.
struct Doing(String);

/// Name what follows, inside whatever is already named (`write principal=p > append TKT-0001 note`).
/// Control characters are dropped and the name is cut short: part of it can come from a request.
fn doing(what: &str) -> Doing {
    let what: String = what.chars().filter(|c| !c.is_control()).take(160).collect();
    Doing(DOING.with(|d| {
        let outer = d.borrow().clone();
        let inner = if outer.is_empty() {
            what
        } else {
            format!("{outer} > {what}")
        };
        d.replace(inner)
    }))
}

impl Drop for Doing {
    fn drop(&mut self) {
        DOING.with(|d| d.replace(std::mem::take(&mut self.0)));
    }
}

/// The log line for a failure. For one the server reported: its code and message, and the
/// constraint, table and routine it named (identifiers; never the detail, which can quote
/// a row). For one that never got that far: every cause, down to the socket error, since
/// the driver's own text says only "error connecting to server".
fn failure_line(error: &postgres::Error, doing: &str) -> String {
    use std::error::Error as _;
    let mut line = format!(
        "tickets-db: {}: ",
        if doing.is_empty() { "?" } else { doing }
    );
    if let Some(db) = error.as_db_error() {
        line.push_str(&format!("{} {}", db.code().code(), db.message()));
        for (name, value) in [
            ("constraint", db.constraint()),
            ("table", db.table()),
            ("routine", db.routine()),
        ] {
            if let Some(value) = value {
                line.push_str(&format!(" {name}={value}"));
            }
        }
    } else {
        line.push_str(&error.to_string());
        let mut cause = error.source();
        while let Some(inner) = cause {
            line.push_str(&format!(": {inner}"));
            cause = inner.source();
        }
    }
    line
}

impl From<postgres::Error> for WorkError {
    /// The failure goes to the log with the operation it stopped; the caller learns only
    /// that storage failed.
    fn from(error: postgres::Error) -> Self {
        eprintln!("{}", DOING.with(|d| failure_line(&error, &d.borrow())));
        WorkError::Unavailable
    }
}

/// Why a batch of copied events was not kept.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The stores disagree: an event does not follow this store's head, cannot be stored
    /// here, or hashes to something else here. Trying again cannot help.
    Diverged(String),
    /// A store could not be reached or failed. The same batch can be tried again.
    Store(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Diverged(why) => write!(f, "the stores diverged: {why}"),
            Self::Store(why) => write!(f, "{why}"),
        }
    }
}

/// Where the store is and who connects.
pub struct PgConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub schema: String,
    /// The CA certificate (PEM) the server's certificate must chain to.
    pub ca: PathBuf,
}

impl PgConfig {
    fn from_env(user: &str, password: Result<String, std::env::VarError>) -> WorkResult<Self> {
        let password = password.unwrap_or_default();
        if password.is_empty() {
            eprintln!("tickets-db: no password is set for {user}");
            return Err(WorkError::Unavailable);
        }
        Ok(Self {
            host: std::env::var("TICKETS_DB_HOST").unwrap_or_else(|_| "tickets-db".into()),
            port: std::env::var("TICKETS_DB_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(5432),
            user: user.into(),
            password,
            schema: std::env::var("TICKETS_DB_SCHEMA").unwrap_or_else(|_| "tickets".into()),
            ca: std::env::var("TICKETS_DB_CA")
                .unwrap_or_else(|_| "/certs/ca.crt".into())
                .into(),
        })
    }

    /// The control plane's own role: appends events, rewrites projections.
    pub fn app() -> WorkResult<Self> {
        Self::from_env("tickets_app", std::env::var("TICKETS_APP_PASSWORD"))
    }

    /// The schema owner, used only to migrate.
    pub fn owner() -> WorkResult<Self> {
        Self::from_env("tickets_owner", std::env::var("TICKETS_DB_PASSWORD"))
    }
}

fn schema_ok(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && name.len() <= 48
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The TLS half of a connection: TLS 1.3 only, trusting exactly the certificates in `ca`.
/// rustls checks the chain and that the certificate names the host dialled, which is what
/// libpq calls `verify-full`. A CA file that cannot be used is logged and is a store that
/// cannot be reached, never a reason to connect without it.
fn tls(ca: &Path) -> WorkResult<MakeRustlsConnect> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let unusable = |why: String| {
        eprintln!("tickets-db: the CA certificate {}: {why}", ca.display());
        WorkError::Unavailable
    };
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca).map_err(|e| unusable(e.to_string()))? {
        roots
            .add(cert.map_err(|e| unusable(e.to_string()))?)
            .map_err(|e| unusable(e.to_string()))?;
    }
    if roots.is_empty() {
        return Err(unusable("holds no certificate".into()));
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| unusable(e.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(MakeRustlsConnect::new(config))
}

/// A connection as `config` describes, with its schema on the search path.
pub fn connect(config: &PgConfig) -> WorkResult<Client> {
    if !schema_ok(&config.schema) {
        return Err(WorkError::Invalid(
            "schema: lowercase letters, digits and _".into(),
        ));
    }
    let _doing = doing(&format!(
        "connect {}@{}:{} schema={}",
        config.user, config.host, config.port, config.schema
    ));
    let tls = tls(&config.ca)?;
    let mut db = postgres::Config::new()
        .host(&config.host)
        .port(config.port)
        .dbname(DATABASE)
        .user(&config.user)
        .password(&config.password)
        .application_name("control-plane-tickets")
        .connect_timeout(std::time::Duration::from_secs(10))
        // Require: the driver's default would fall back to plaintext when a server declines TLS.
        .ssl_mode(SslMode::Require)
        .connect(tls)?;
    db.query_one(
        "SELECT set_config('search_path', $1, false)",
        &[&config.schema],
    )?;
    Ok(db)
}

/// Create or update the schema. Runs as the owner; safe to run again.
pub fn migrate(config: &PgConfig) -> WorkResult<()> {
    let mut db = connect(config)?;
    let _doing = doing("migrate");
    // `format('%I')` quotes the name as an identifier in the server; nothing is spliced here.
    let create: String = db
        .query_one(
            "SELECT format('CREATE SCHEMA IF NOT EXISTS %I', $1::text)",
            &[&config.schema],
        )?
        .try_get(0)?;
    let grant: String = db
        .query_one(
            "SELECT format('GRANT USAGE ON SCHEMA %1$I TO tickets_app, tickets_backup;
                            GRANT SELECT ON ALL TABLES IN SCHEMA %1$I TO tickets_backup',
                           $1::text)",
            &[&config.schema],
        )?
        .try_get(0)?;
    let mut tx = db.transaction()?;
    tx.batch_execute(&create)?;
    tx.batch_execute(SCHEMA)?;
    tx.batch_execute(&grant)?;
    record(
        &mut tx,
        "migrate",
        &json!({
            "schema": config.schema,
            "schema_sha256": format!("{:x}", Sha256::digest(SCHEMA.as_bytes())),
            "build": env!("CARGO_PKG_VERSION"),
        }),
    )?;
    tx.commit()?;
    Ok(())
}

pub struct Pg {
    // The reads of `Backend` take `&self`; the client needs `&mut` for every query.
    db: RefCell<Client>,
}

impl Pg {
    /// Connect as the application role to a schema `migrate` has already created.
    pub fn open(config: &PgConfig) -> WorkResult<Self> {
        let mut db = connect(config)?;
        let _doing = doing("open");
        let migrated: bool = db
            .query_one("SELECT to_regclass('work_events') IS NOT NULL", &[])?
            .try_get(0)?;
        if !migrated {
            eprintln!(
                "tickets-db: schema {} has no tables; run ticket-pg-migrate",
                config.schema
            );
            return Err(WorkError::Unavailable);
        }
        let version: Option<String> = db
            .query_opt(
                "SELECT value FROM ticket_meta WHERE key='derived_version'",
                &[],
            )?
            .map(|r| r.try_get(0))
            .transpose()?;
        let mut store = Self {
            db: RefCell::new(db),
        };
        if version.as_deref() != Some(DERIVED_VERSION) {
            store.rebuild_projection()?;
        }
        Ok(store)
    }

    /// Append events copied from another store, in one transaction. Each must be the next
    /// link, and the hash computed here must equal the hash it carries; otherwise nothing
    /// in the batch is kept and the error names the event.
    /// Record a run of a maintenance command (see `record`).
    pub fn record(&mut self, action: &str, detail: &Value) -> WorkResult<()> {
        let _doing = doing(&format!("record {action}"));
        record(self.db.get_mut(), action, detail)
    }

    pub fn import_batch(&mut self, events: &[StoredEvent]) -> Result<(), Refused> {
        let _doing = doing(&format!(
            "import_batch from={}",
            events.first().map_or(0, |e| e.seq)
        ));
        let fail = |e: WorkError| Refused::Store(format!("tickets-db: {e:?}"));
        let mut tx = self
            .db
            .get_mut()
            .transaction()
            .map_err(|e| fail(e.into()))?;
        lock(&mut tx).map_err(fail)?;
        let mut head = head_of(&mut tx).map_err(fail)?;
        for event in events {
            if event.seq != head.0 + 1 || event.prev_hash != head.1 {
                return Err(Refused::Diverged(format!(
                    "event {}: does not follow this store's head {}",
                    event.seq, head.0
                )));
            }
            append(&mut tx, &mut head, &event.item, &event.draft()).map_err(|e| match e {
                WorkError::Unavailable => Refused::Store(format!("event {}: {e:?}", event.seq)),
                // Refused for what it is (a NUL, a timestamp that does not parse).
                refused => Refused::Diverged(format!("event {}: {refused:?}", event.seq)),
            })?;
            if head.1 != event.hash {
                return Err(Refused::Diverged(format!(
                    "event {}: the hash computed here is not the hash it carries",
                    event.seq
                )));
            }
        }
        tx.commit().map_err(|e| fail(e.into()))
    }

    /// Copy idempotency rows `(principal, key, digest, status, result)`; a key already
    /// here is left as it is. Returns how many were new.
    pub fn import_idempotency(
        &mut self,
        rows: &[(String, String, String, i32, String)],
    ) -> WorkResult<u64> {
        let mut tx = self.db.get_mut().transaction()?;
        let insert = tx.prepare(
            "INSERT INTO work_idempotency(principal,key,digest,status,result)
             VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
        )?;
        let mut added = 0;
        for (principal, key, digest, status, result) in rows {
            added += tx.execute(&insert, &[principal, key, digest, status, result])?;
        }
        tx.commit()?;
        Ok(added)
    }

    /// Copy goal wakeup deliveries `(ticket, wakeup, delivered)`. Returns how many were new.
    pub fn import_goal_deliveries(&mut self, rows: &[(String, String, i64)]) -> WorkResult<u64> {
        let mut tx = self.db.get_mut().transaction()?;
        let insert = tx.prepare(
            "INSERT INTO goal_deliveries(ticket,wakeup,delivered)
             VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
        )?;
        let mut added = 0;
        for (ticket, wakeup, delivered) in rows {
            added += tx.execute(&insert, &[ticket, wakeup, delivered])?;
        }
        tx.commit()?;
        Ok(added)
    }
}

// ── rows ──────────────────────────────────────────────────────────────────────

/// Add a row to `ticket_operations`: something run against the store that the event log
/// does not show. The server stamps the time and the role.
fn record(db: &mut impl GenericClient, action: &str, detail: &Value) -> WorkResult<()> {
    db.execute(
        "INSERT INTO ticket_operations(action, detail) VALUES ($1, $2)",
        &[&action, &detail.to_string()],
    )?;
    Ok(())
}

fn stored(row: &Row) -> WorkResult<StoredEvent> {
    Ok(StoredEvent {
        seq: row.try_get(0)?,
        item: row.try_get(1)?,
        kind: row.try_get(2)?,
        at: row.try_get(3)?,
        actor: row.try_get(4)?,
        actor_principal: row.try_get(5)?,
        workload: row.try_get(6)?,
        task_id: row.try_get(7)?,
        payload: row.try_get(8)?,
        imported: row.try_get(9)?,
        prev_hash: row.try_get(10)?,
        hash: row.try_get(11)?,
    })
}

fn state_of(row: Option<Row>) -> WorkResult<Option<Item>> {
    row.map(|r| decode_item(&r.try_get::<_, String>(0)?))
        .transpose()
}

/// One writer at a time, for the length of the transaction: the head read, the ticket
/// number and the one-open-ticket-per-thread check all depend on it.
fn lock(db: &mut impl GenericClient) -> WorkResult<()> {
    db.query_one(
        "SELECT pg_advisory_xact_lock(hashtext('work_events'), hashtext(current_schema()::text))",
        &[],
    )?;
    Ok(())
}

fn head_of(db: &mut impl GenericClient) -> WorkResult<(i64, String)> {
    Ok(
        match db.query_opt(
            "SELECT seq, hash FROM work_events ORDER BY seq DESC LIMIT 1",
            &[],
        )? {
            Some(row) => (row.try_get(0)?, row.try_get(1)?),
            None => (0, GENESIS.to_string()),
        },
    )
}

fn load(db: &mut impl GenericClient, id: &str) -> WorkResult<Option<Item>> {
    state_of(db.query_opt("SELECT state_text FROM work_items WHERE id=$1", &[&id])?)
}

fn thread_ticket(db: &mut impl GenericClient, thread: &str) -> WorkResult<Option<Item>> {
    if thread.is_empty() {
        return Ok(None);
    }
    // A thread resolves through every ticket it owns or was attached to; the most
    // recent binding wins, and only open or blocked tickets count.
    state_of(db.query_opt(
        "SELECT w.state_text FROM ticket_threads t JOIN work_items w ON w.id=t.item
         WHERE t.thread=$1 AND w.status<>'done' ORDER BY t.seq DESC LIMIT 1",
        &[&thread],
    )?)
}

/// PostgreSQL text and JSONB cannot hold U+0000. Refused here as the caller's mistake,
/// before the server refuses it as a storage failure.
fn has_nul(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains('\0'),
        Value::Array(items) => items.iter().any(has_nul),
        Value::Object(map) => map.iter().any(|(k, v)| k.contains('\0') || has_nul(v)),
        _ => false,
    }
}

fn save(db: &mut impl GenericClient, item: &Item, event_at: i64) -> WorkResult<()> {
    db.execute(
        "INSERT INTO work_items(id,num,status,category,owner_principal,thread,opened_at,
           close_proposed_at,last_event_seq,last_event_at,summary,state_text)
         VALUES ($1,$2,$3,$4,$5,$6,to_timestamp($7::bigint),to_timestamp($8::bigint),$9,
           to_timestamp($10::bigint),$11,$12)
         ON CONFLICT(id) DO UPDATE SET status=excluded.status, category=excluded.category,
           owner_principal=excluded.owner_principal, thread=excluded.thread,
           opened_at=excluded.opened_at, close_proposed_at=excluded.close_proposed_at,
           last_event_seq=excluded.last_event_seq, last_event_at=excluded.last_event_at,
           summary=excluded.summary, state_text=excluded.state_text",
        &[
            &item.id,
            &item.num,
            &item.status,
            &item.category,
            &item.owner_principal,
            &item.thread,
            &unix_from_iso(&item.opened),
            &unix_from_iso(&item.close_proposed_at),
            &item.last_event_seq,
            &event_at,
            &item.summary,
            &encode_item(item).to_string(),
        ],
    )?;
    Ok(())
}

/// Append one event at the head: apply it to its ticket, chain it, and update every
/// projection. `head` moves to the new event.
fn append(
    db: &mut impl GenericClient,
    head: &mut (i64, String),
    item_id: &str,
    event: &Draft,
) -> WorkResult<Item> {
    let fields = [
        item_id,
        &event.at,
        &event.actor,
        &event.actor_principal,
        &event.workload,
        &event.task_id,
    ];
    if fields.iter().any(|f| f.contains('\0')) || has_nul(&event.payload) {
        return Err(WorkError::Invalid(
            "text may not contain the NUL character".into(),
        ));
    }
    let at = unix_from_iso(&event.at)
        .ok_or_else(|| WorkError::Invalid(format!("at: {:?} is not a timestamp", event.at)))?;
    let seq = head.0 + 1;
    let item = apply(load(db, item_id)?, seq, event, item_id)?;
    let hash = event_hash(seq, item_id, event, &head.1);
    db.execute(
        "INSERT INTO work_events(seq,item,kind,at,at_ts,actor,actor_principal,workload,task_id,
           payload_text,imported,prev_hash,hash)
         VALUES ($1,$2,$3,$4,to_timestamp($5::bigint),$6,$7,$8,$9,$10,$11,$12,$13)",
        &[
            &seq,
            &item_id,
            &event.kind,
            &event.at,
            &at,
            &event.actor,
            &event.actor_principal,
            &event.workload,
            &event.task_id,
            &event.payload.to_string(),
            &event.imported,
            &head.1,
            &hash,
        ],
    )?;
    save(db, &item, at)?;
    derive(db, seq, item_id, event, at)?;
    *head = (seq, hash);
    Ok(item)
}

/// Maintain `ticket_threads`, `ticket_search` and `feedback` for one event.
fn derive(
    db: &mut impl GenericClient,
    seq: i64,
    item: &str,
    event: &Draft,
    at: i64,
) -> WorkResult<()> {
    let p = &event.payload;
    if matches!(event.kind, "opened" | "attached") {
        let thread = text_of(&p["thread"]);
        if !thread.is_empty() {
            db.execute(
                "INSERT INTO ticket_threads(thread,item,seq) VALUES ($1,$2,$3)",
                &[&thread, &item, &seq],
            )?;
        }
    }
    let body = searchable(event.kind, p);
    if !body.trim().is_empty() {
        let weight = match event.kind {
            "opened" | "amended" => WEIGHT_A,
            "checkpoint" => WEIGHT_B,
            _ => WEIGHT_C,
        };
        db.execute(
            "INSERT INTO ticket_search(item,seq,kind,at,body,weight) VALUES ($1,$2,$3,$4,$5,$6)",
            &[&item, &seq, &event.kind, &event.at, &body, &weight],
        )?;
    }
    match event.kind {
        "feedback" => {
            let target = &p["target"];
            let word = |v: &Value| v.as_str().map(str::to_string);
            db.execute(
                "INSERT INTO feedback(item,fid,seq,at,author_principal,category,target_rid,
                   target_claim,target_milestone,target_seq,body)
                 VALUES ($1,$2,$3,to_timestamp($4::bigint),$5,$6,$7,$8,$9,$10,$11)
                 ON CONFLICT(item,fid) DO NOTHING",
                &[
                    &item,
                    &text_of(&p["id"]),
                    &seq,
                    &at,
                    &event.actor_principal,
                    &text_of(&p["category"]),
                    &word(&target["rid"]),
                    &target["claim"].as_i64().and_then(|n| i32::try_from(n).ok()),
                    &word(&target["milestone"]),
                    &target["seq"].as_i64(),
                    &text_of(&p["text"]),
                ],
            )?;
        }
        "feedback_consumed" => {
            let ids: Vec<String> = p["ids"]
                .as_array()
                .map(|ids| ids.iter().map(text_of).collect())
                .unwrap_or_default();
            db.execute(
                "UPDATE feedback SET consumed_seq=$1, consumed_at=to_timestamp($2::bigint),
                   consumed_rid=$3
                 WHERE item=$4 AND fid=ANY($5) AND consumed_seq IS NULL",
                &[&seq, &at, &p["rid"].as_str(), &item, &ids],
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn replay(
    db: &mut impl GenericClient,
    actor: &Actor,
    key: Option<&str>,
    digest: &str,
) -> WorkResult<Option<Outcome>> {
    let Some(key) = key else { return Ok(None) };
    let Some(row) = db.query_opt(
        "SELECT digest,status,result FROM work_idempotency WHERE principal=$1 AND key=$2",
        &[&actor.principal, &key],
    )?
    else {
        return Ok(None);
    };
    if row.try_get::<_, String>(0)? != digest {
        return Err(conflict(
            "Idempotency-Key was already used for a different request",
        ));
    }
    Ok(Some(Outcome {
        status: u16::try_from(row.try_get::<_, i32>(1)?).map_err(|_| WorkError::Unavailable)?,
        body: serde_json::from_str(&row.try_get::<_, String>(2)?)
            .map_err(|_| WorkError::Unavailable)?,
        events: Vec::new(),
    }))
}

/// One write's view of the store: its transaction, and the head as that write moves it.
struct PgTx<'a, 'b>(RefCell<(&'a mut Transaction<'b>, (i64, String))>);

impl Tx for PgTx<'_, '_> {
    fn load(&self, id: &str) -> WorkResult<Option<Item>> {
        load(&mut *self.0.borrow_mut().0, id)
    }

    fn thread_ticket(&self, thread: &str) -> WorkResult<Option<Item>> {
        thread_ticket(&mut *self.0.borrow_mut().0, thread)
    }

    fn next_number(&self) -> WorkResult<i64> {
        Ok(self
            .0
            .borrow_mut()
            .0
            .query_one("SELECT COALESCE(MAX(num),0)+1 FROM work_items", &[])?
            .try_get(0)?)
    }

    fn append(&self, item: &str, event: &Draft) -> WorkResult<Item> {
        let _doing = doing(&format!("append {item} {}", event.kind));
        let mut guard = self.0.borrow_mut();
        let (tx, head) = &mut *guard;
        append(&mut **tx, head, item, event)
    }
}

/// `Scope::admits` over `work_items w`: $1 is the owner's principal and $2 their address,
/// both null for every ticket.
const OWNED: &str = "($1::text IS NULL OR CASE WHEN w.owner_principal='' THEN $2::text<>'' AND lower(btrim(COALESCE(w.state->>'requester','')))=$2::text ELSE w.owner_principal=$1::text END)";

impl Backend for Pg {
    fn write(
        &mut self,
        actor: &Actor,
        key: Option<&str>,
        digest: &str,
        change: Change<'_>,
    ) -> WorkResult<Outcome> {
        let _doing = doing(&format!("write principal={}", actor.principal));
        let mut tx = self.db.get_mut().transaction()?;
        lock(&mut tx)?;
        if let Some(previous) = replay(&mut tx, actor, key, digest)? {
            return Ok(previous);
        }
        let head = head_of(&mut tx)?;
        let view = PgTx(RefCell::new((&mut tx, head)));
        let outcome = change(&view)?;
        drop(view);
        if let Some(key) = key {
            tx.execute(
                "INSERT INTO work_idempotency(principal,key,digest,status,result)
                 VALUES ($1,$2,$3,$4,$5)",
                &[
                    &actor.principal,
                    &key,
                    &digest,
                    &i32::from(outcome.status),
                    &outcome.body.to_string(),
                ],
            )?;
        }
        tx.commit()?;
        Ok(outcome)
    }

    fn load(&self, id: &str) -> WorkResult<Option<Item>> {
        let _doing = doing(&format!("load {id}"));
        load(&mut *self.db.borrow_mut(), id)
    }

    fn thread_ticket(&self, thread: &str) -> WorkResult<Option<Item>> {
        let _doing = doing("thread_ticket");
        thread_ticket(&mut *self.db.borrow_mut(), thread)
    }

    /// Newest first. `open` is anything not done; `proposed` is open with a proposal.
    fn list(
        &self,
        scope: &Scope,
        status: &str,
        limit: usize,
        offset: usize,
    ) -> WorkResult<(usize, Vec<Value>)> {
        let _doing = doing("list");
        let (principal, alias) = owner_of(scope);
        let filter = match status {
            "open" => "status<>'done'",
            "proposed" => "status<>'done' AND state->>'close_proposed_at'<>''",
            "all" => "TRUE",
            _ => {
                return Err(WorkError::Invalid(
                    "status must be open, proposed or all".into(),
                ));
            }
        };
        let mut db = self.db.borrow_mut();
        let total: i64 = db
            .query_one(
                &format!("SELECT COUNT(*) FROM work_items w WHERE {filter} AND {OWNED}"),
                &[&principal, &alias],
            )?
            .try_get(0)?;
        let rows = db.query(
            &format!(
                "SELECT state_text FROM work_items w WHERE {filter} AND {OWNED}
                 ORDER BY num DESC LIMIT $3 OFFSET $4"
            ),
            &[
                &principal,
                &alias,
                &crate::safe::i64_of(limit),
                &crate::safe::i64_of(offset),
            ],
        )?;
        let items = rows
            .iter()
            .map(|r| Ok(decode_item(&r.try_get::<_, String>(0)?)?.to_json()))
            .collect::<WorkResult<Vec<_>>>()?;
        Ok((usize::try_from(total).unwrap_or(0), items))
    }

    fn events(&self, reference: &str, paging: Paging, limit: usize) -> WorkResult<Value> {
        let _doing = doing(&format!("events {reference}"));
        let id = known_ref(reference)?;
        let mut db = self.db.borrow_mut();
        if load(&mut *db, &id)?.is_none() {
            return Err(WorkError::NotFound(format!("no such item {id:?}")));
        }
        let (sql, bound) = match paging {
            Paging::After(after) => (
                concat!(
                    "SELECT ",
                    event_columns!(),
                    " FROM work_events WHERE item=$1 AND seq>$2 ORDER BY seq LIMIT $3"
                ),
                after,
            ),
            Paging::Before(before) => (
                concat!(
                    "SELECT ",
                    event_columns!(),
                    " FROM work_events WHERE item=$1 AND seq<$2 ORDER BY seq DESC LIMIT $3"
                ),
                before,
            ),
        };
        let rows = db
            .query(sql, &[&id, &bound, &crate::safe::i64_of(limit + 1)])?
            .iter()
            .map(stored)
            .collect::<WorkResult<Vec<_>>>()?;
        Ok(events_page(rows, limit))
    }

    /// Ranked full-text search, one hit per ticket: a ticket's score is its best-matching
    /// event, raised a little for each further event that matches, and the hit shown is
    /// that best event.
    fn search(&self, scope: &Scope, query: &str, status: &str, limit: usize) -> WorkResult<Value> {
        let _doing = doing("search");
        let (principal, alias) = owner_of(scope);
        let (terms, open_only) = search_request(query, status)?;
        // Terms are letters and digits only, so quoting each is all the tsquery syntax needs.
        let any_term = terms
            .iter()
            .map(|t| format!("'{t}'"))
            .collect::<Vec<_>>()
            .join(" | ");
        let rows = self.db.borrow_mut().query(
            &format!(
                "WITH q AS (SELECT to_tsquery('english', $3) AS query),
             m AS (SELECT s.item, s.seq, s.kind, s.at, s.body,
                          ts_rank_cd(s.tsv, q.query) AS score
                   FROM ticket_search s, q WHERE s.tsv @@ q.query),
             best AS (SELECT DISTINCT ON (item) item, seq, kind, at, body
                      FROM m ORDER BY item, score DESC, seq DESC),
             ranked AS (SELECT item, max(score) + 0.1 * ln(1 + count(*)) AS score
                        FROM m GROUP BY item)
             SELECT b.item, b.seq, b.kind, b.at,
                    ts_headline('english', b.body, q.query,
                                'MaxWords=40, MinWords=15, StartSel=\"\", StopSel=\"\"'),
                    w.state_text
             FROM best b JOIN ranked r USING (item) JOIN work_items w ON w.id=b.item, q
             WHERE (NOT $4 OR w.status<>'done') AND {OWNED}
             ORDER BY r.score DESC, b.seq DESC LIMIT $5"
            ),
            &[
                &principal,
                &alias,
                &any_term,
                &open_only,
                &crate::safe::i64_of(limit),
            ],
        )?;
        let hits = rows
            .iter()
            .map(|r| {
                Ok(search_hit(
                    &decode_item(&r.try_get::<_, String>(5)?)?,
                    &r.try_get::<_, String>(2)?,
                    r.try_get(1)?,
                    &r.try_get::<_, String>(3)?,
                    &r.try_get::<_, String>(4)?,
                ))
            })
            .collect::<WorkResult<Vec<_>>>()?;
        Ok(json!({"hits": hits}))
    }

    fn feed(&self, after: i64, limit: usize) -> WorkResult<Value> {
        let _doing = doing(&format!("feed after={after}"));
        let mut db = self.db.borrow_mut();
        let rows = db
            .query(
                concat!(
                    "SELECT ",
                    event_columns!(),
                    " FROM work_events WHERE seq>$1 ORDER BY seq LIMIT $2"
                ),
                &[&after, &crate::safe::i64_of(limit + 1)],
            )?
            .iter()
            .map(stored)
            .collect::<WorkResult<Vec<_>>>()?;
        let (head, _) = head_of(&mut *db)?;
        feed_page(rows, limit, head, |id| {
            load(&mut *db, id)?.ok_or_else(|| WorkError::NotFound(format!("no such item {id:?}")))
        })
    }

    fn stats(&self, now: i64, stale_after: i64) -> WorkResult<Stats> {
        let _doing = doing("stats");
        let mut stats = Stats::default();
        let rows = self.db.borrow_mut().query(
            "SELECT w.state_text, e.at FROM work_items w
             LEFT JOIN work_events e ON e.seq=w.last_event_seq",
            &[],
        )?;
        for row in rows {
            let item = decode_item(&row.try_get::<_, String>(0)?)?;
            let last = row
                .try_get::<_, Option<String>>(1)?
                .and_then(|at| unix_from_iso(&at));
            stats.count(&item, last, now, stale_after);
        }
        Ok(stats)
    }

    fn snapshot(&self) -> WorkResult<Vec<Item>> {
        let _doing = doing("snapshot");
        self.db
            .borrow_mut()
            .query("SELECT state_text FROM work_items ORDER BY num", &[])?
            .iter()
            .map(|r| decode_item(&r.try_get::<_, String>(0)?))
            .collect()
    }

    fn head(&self) -> WorkResult<(i64, String)> {
        let _doing = doing("head");
        head_of(&mut *self.db.borrow_mut())
    }

    fn hash_at(&self, seq: i64) -> WorkResult<Option<String>> {
        let _doing = doing(&format!("hash_at {seq}"));
        Ok(self
            .db
            .borrow_mut()
            .query_opt("SELECT hash FROM work_events WHERE seq=$1", &[&seq])?
            .map(|r| r.try_get(0))
            .transpose()?)
    }

    fn event_at(&self, seq: i64) -> WorkResult<Option<String>> {
        let _doing = doing(&format!("event_at {seq}"));
        Ok(self
            .db
            .borrow_mut()
            .query_opt("SELECT at FROM work_events WHERE seq=$1", &[&seq])?
            .map(|r| r.try_get(0))
            .transpose()?)
    }

    fn verify_chain(&self) -> WorkResult<Value> {
        let _doing = doing("verify_chain");
        let mut db = self.db.borrow_mut();
        let mut check = ChainCheck::default();
        let mut after = 0;
        loop {
            let rows = db.query(
                concat!(
                    "SELECT ",
                    event_columns!(),
                    " FROM work_events WHERE seq>$1 ORDER BY seq LIMIT $2"
                ),
                &[&after, &WALK],
            )?;
            for row in &rows {
                let event = stored(row)?;
                after = event.seq;
                check.push(&event);
            }
            if crate::safe::i64_of(rows.len()) < WALK {
                return Ok(check.finish());
            }
        }
    }

    /// Regenerate every projection (`work_items`, `ticket_threads`, `ticket_search`,
    /// `feedback`) from the log, in one transaction.
    fn rebuild_projection(&mut self) -> WorkResult<()> {
        let _doing = doing("rebuild_projection");
        let mut tx = self.db.get_mut().transaction()?;
        lock(&mut tx)?;
        tx.batch_execute(
            "DELETE FROM work_items; DELETE FROM ticket_threads;
             DELETE FROM ticket_search; DELETE FROM feedback;",
        )?;
        let mut items: HashMap<String, (Item, i64)> = HashMap::new();
        let mut after = 0;
        loop {
            let rows = tx.query(
                concat!(
                    "SELECT ",
                    event_columns!(),
                    " FROM work_events WHERE seq>$1 ORDER BY seq LIMIT $2"
                ),
                &[&after, &WALK],
            )?;
            for row in &rows {
                let event = stored(row)?;
                after = event.seq;
                let draft = event.draft();
                let at = unix_from_iso(&event.at).ok_or(WorkError::Unavailable)?;
                let current = items.remove(&event.item).map(|(item, _)| item);
                let item = apply(current, event.seq, &draft, &event.item)?;
                derive(&mut tx, event.seq, &event.item, &draft, at)?;
                items.insert(event.item, (item, at));
            }
            if crate::safe::i64_of(rows.len()) < WALK {
                break;
            }
        }
        for (item, at) in items.values() {
            save(&mut tx, item, *at)?;
        }
        tx.execute(
            "INSERT INTO ticket_meta(key,value) VALUES ('derived_version',$1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            &[&DERIVED_VERSION],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The persisted wakeup is the outbox; delivery acknowledgement is separate from run acknowledgement.
    fn due_goal_wakeups(&self, now: i64) -> WorkResult<Vec<Value>> {
        let _doing = doing("due_goal_wakeups");
        let rows = self.db.borrow_mut().query(
            "SELECT w.id, w.thread, j.value::text
             FROM work_items w,
               jsonb_array_elements(CASE
                 WHEN jsonb_typeof(w.state->'goal'->'wakeups')='array'
                 THEN w.state->'goal'->'wakeups' ELSE '[]'::jsonb END) AS j(value)
             WHERE w.status='open' AND w.state->'goal'->>'state'<>'cancelled'
               AND j.value->>'acknowledged'='false'
               AND (j.value->>'not_before')::bigint<=$1
               AND NOT EXISTS(SELECT 1 FROM goal_deliveries d
                              WHERE d.ticket=w.id AND d.wakeup=j.value->>'id')
             ORDER BY (j.value->>'not_before')::bigint, w.id LIMIT 32",
            &[&now],
        )?;
        let mut out = vec![];
        for row in rows {
            let wake: super::goal::Wakeup = serde_json::from_str(&row.try_get::<_, String>(2)?)
                .map_err(|_| WorkError::Unavailable)?;
            out.push(json!({
                "kind": "goal_wakeup",
                "ticket": row.try_get::<_, String>(0)?,
                "wakeup_id": wake.id,
                "thread_id": row.try_get::<_, String>(1)?,
            }));
        }
        Ok(out)
    }

    fn goal_wakeup_delivered(&self, ticket: &str, wakeup: &str, now: i64) -> WorkResult<()> {
        let _doing = doing(&format!("goal_wakeup_delivered {ticket}"));
        self.db.borrow_mut().execute(
            "INSERT INTO goal_deliveries(ticket,wakeup,delivered) VALUES ($1,$2,$3)
             ON CONFLICT DO NOTHING",
            &[&ticket, &wakeup, &now],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_operation_is_named_inside_the_one_that_began_it() {
        let now = || DOING.with(|d| d.borrow().clone());
        let outer = doing("write principal=p");
        {
            let _inner = doing("append TKT-0001\nforged line note");
            assert_eq!(now(), "write principal=p > append TKT-0001forged line note");
        }
        assert_eq!(now(), "write principal=p");
        drop(outer);
        assert_eq!(now(), "");
    }

    #[test]
    fn a_failed_connection_is_logged_with_its_cause() {
        // Nothing listens on port 1 of the loopback interface.
        let error = postgres::Config::new()
            .host("127.0.0.1")
            .port(1)
            .user("nobody")
            .connect_timeout(std::time::Duration::from_secs(5))
            .connect(postgres::NoTls)
            .err()
            .unwrap();
        let line = failure_line(&error, "connect nobody@127.0.0.1:1 schema=tickets");
        assert!(
            line.starts_with(
                "tickets-db: connect nobody@127.0.0.1:1 schema=tickets: error connecting to server: "
            ),
            "{line}"
        );
        assert!(line.to_lowercase().contains("refused"), "{line}");
        assert!(failure_line(&error, "").starts_with("tickets-db: ?: "));
    }

    #[test]
    fn schema_names_are_plain_identifiers() {
        assert!(schema_ok("tickets"));
        assert!(schema_ok("c_0f3a"));
        for bad in ["", "Tickets", "1st", "a-b", "a b", "a;drop", "a\"b"] {
            assert!(!schema_ok(bad), "{bad:?}");
        }
        assert!(!schema_ok(&"a".repeat(49)));
    }

    #[test]
    fn nul_is_found_anywhere_in_a_payload() {
        assert!(!has_nul(&json!({"a": ["b", {"c": 1}]})));
        assert!(has_nul(&json!({"a": ["b", {"c": "x\0y"}]})));
        assert!(has_nul(&json!({"k\0": 1})));
    }
}
