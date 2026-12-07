//! Durable control-plane kernel. Authentication and execution are explicit boundaries.
use cedar_policy::{Authorizer, Context, Decision, Entities, PolicySet, Request};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Debug, PartialEq)]
pub enum Error {
    Denied,
    Missing,
    Conflict,
    Invalid,
    Unavailable,
    Busy,
    /// The operation was cancelled before this checkpoint; no further effects may begin.
    Cancelled,
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}

/// Construct only at a verified authentication boundary, never from API JSON.
#[derive(Clone)]
pub struct Principal {
    pub id: Uuid,
    pub actor: String,
    pub tier: String,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Graph,
    Collection,
    Session,
    Model,
    Database,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Reader,
    Writer,
}
impl Role {
    fn text(self) -> &'static str {
        match self {
            Self::Reader => "reader",
            Self::Writer => "writer",
        }
    }
    /// Global tiers bound resource roles: a reader-tier principal can never hold `writer`.
    pub fn within_tier(self, tier: &str) -> bool {
        match self {
            Self::Reader => ["reader", "operator", "admin"].contains(&tier),
            Self::Writer => ["operator", "admin"].contains(&tier),
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Point {
    pub id: String,
    pub vector: Vec<f32>,
    #[serde(default)]
    pub payload: Value,
}
pub const UPSERT_BATCH: usize = 128;
/// Durable operation arguments (and the matching transport body) are bounded.
pub const ARGUMENT_LIMIT: usize = 1024 * 1024;
pub const DELETE_BATCH: usize = 1024;
/// Operator-controlled concurrency budget: a bounded integer from the environment, or the default.
pub fn bounded_env(name: &str, default: usize, range: std::ops::RangeInclusive<usize>) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| range.contains(v))
        .unwrap_or(default)
}
fn canonical_uuid(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value)
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Provision {
    pub kind: Kind,
    pub name: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(
    tag = "operation",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Command {
    Inspect,
    GraphSchema,
    GraphQuery {
        cypher: String,
        parameters: Value,
    },
    GraphMutate {
        cypher: String,
        parameters: Value,
    },
    Recover,
    Delete {
        revision: i64,
    },
    SessionExecute {
        code: String,
    },
    SessionTerminate,
    CollectionInspect,
    CollectionQuery {
        vector: Vec<f32>,
        limit: u32,
    },
    CollectionUpsert {
        points: Vec<Point>,
    },
    CollectionDeletePoints {
        ids: Vec<String>,
    },
    DatabaseSchema,
    DatabaseQuery {
        sql: String,
        parameters: Value,
    },
    DatabaseMutate {
        sql: String,
        parameters: Value,
    },
    DatabaseSchemaPlan {
        plan: Value,
    },
    DatabaseBackup,
    DatabaseRestore {
        backup_id: String,
    },
    /// Execute an approved import plan against this resource (see `imports`).
    ImportExecute {
        plan: String,
    },
}
impl Command {
    pub fn operation(&self) -> &'static str {
        match self {
            Self::Inspect => "resources.inspect",
            Self::GraphSchema => "graph.schema",
            Self::GraphQuery { .. } => "graph.query",
            Self::GraphMutate { .. } => "graph.mutate",
            Self::Recover => "resources.recover",
            Self::Delete { .. } => "resources.delete",
            Self::SessionExecute { .. } => "session.execute",
            Self::SessionTerminate => "session.terminate",
            Self::CollectionInspect => "collection.inspect",
            Self::CollectionQuery { .. } => "collection.query",
            Self::CollectionUpsert { .. } => "collection.upsert",
            Self::CollectionDeletePoints { .. } => "collection.delete_points",
            Self::DatabaseSchema => "database.schema",
            Self::DatabaseQuery { .. } => "database.query",
            Self::DatabaseMutate { .. } => "database.mutate",
            Self::DatabaseSchemaPlan { .. } => "database.plan",
            Self::DatabaseBackup => "database.backup",
            Self::DatabaseRestore { .. } => "database.restore",
            Self::ImportExecute { .. } => "import.execute",
        }
    }
    fn check_state(&self, resource: &Resource) -> Result<()> {
        // Infrastructure-owned collections are inspected and queried, never mutated here.
        if resource.protected
            && matches!(
                self,
                Command::Delete { .. }
                    | Command::CollectionUpsert { .. }
                    | Command::CollectionDeletePoints { .. }
            )
        {
            return Err(Error::Denied);
        }
        let usable = match self {
            Command::Recover => [
                "ready",
                "failed",
                "recovery_required",
                "reconciliation_required",
                "missing_storage",
            ]
            .contains(&resource.state.as_str()),
            Command::Delete { .. } => {
                !["deleted", "cancelled", "pending"].contains(&resource.state.as_str())
            }
            _ => resource.state == "ready",
        };
        if !usable {
            return Err(Error::Conflict);
        }
        if let Command::Delete { revision } = self
            && *revision != resource.revision
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn access(&self, kind: Kind) -> Result<&'static str> {
        Ok(match self {
            Self::Inspect => "inspect",
            Self::GraphSchema if kind == Kind::Graph => "read",
            Self::GraphQuery { cypher, parameters }
                if kind == Kind::Graph
                    && !cypher.is_empty()
                    && cypher.len() <= 32000
                    && parameters.is_object() =>
            {
                "read"
            }
            Self::GraphMutate { cypher, parameters }
                if kind == Kind::Graph
                    && !cypher.is_empty()
                    && cypher.len() <= 32000
                    && parameters.is_object() =>
            {
                "write"
            }
            Self::Recover if matches!(kind, Kind::Graph | Kind::Collection | Kind::Database) => {
                "operate"
            }
            Self::Delete { revision } if kind != Kind::Model && *revision > 0 => "operate",
            Self::SessionExecute { code }
                if kind == Kind::Session && !code.is_empty() && code.len() <= 100000 =>
            {
                "write"
            }
            Self::SessionTerminate if kind == Kind::Session => "operate",
            Self::CollectionInspect if kind == Kind::Collection => "read",
            Self::CollectionQuery { vector, limit }
                if kind == Kind::Collection
                    && !vector.is_empty()
                    && vector.len() <= 4096
                    && vector.iter().all(|v| v.is_finite())
                    && (1..=100).contains(limit) =>
            {
                "read"
            }
            Self::CollectionUpsert { points }
                if kind == Kind::Collection
                    && !points.is_empty()
                    && points.len() <= UPSERT_BATCH
                    && points.iter().all(|p| {
                        canonical_uuid(&p.id)
                            && !p.vector.is_empty()
                            && p.vector.len() <= 4096
                            && p.vector.iter().all(|v| v.is_finite())
                            && (p.payload.is_object() || p.payload.is_null())
                    }) =>
            {
                "write"
            }
            Self::CollectionDeletePoints { ids }
                if kind == Kind::Collection
                    && !ids.is_empty()
                    && ids.len() <= DELETE_BATCH
                    && ids.iter().all(|id| canonical_uuid(id)) =>
            {
                "write"
            }
            Self::DatabaseSchema if kind == Kind::Database => "read",
            Self::DatabaseQuery { sql, parameters }
                if kind == Kind::Database
                    && !sql.is_empty()
                    && sql.len() <= 32000
                    && parameters.as_array().is_some_and(|p| p.len() <= 64) =>
            {
                "read"
            }
            Self::DatabaseMutate { sql, parameters }
                if kind == Kind::Database
                    && !sql.is_empty()
                    && sql.len() <= 32000
                    && parameters.as_array().is_some_and(|p| p.len() <= 64) =>
            {
                "write"
            }
            Self::DatabaseSchemaPlan { plan } if kind == Kind::Database && plan.is_object() => {
                "operate"
            }
            Self::DatabaseBackup if kind == Kind::Database => "operate",
            Self::DatabaseRestore { backup_id }
                if kind == Kind::Database && Uuid::parse_str(backup_id).is_ok() =>
            {
                "operate"
            }
            Self::ImportExecute { plan }
                if matches!(kind, Kind::Graph | Kind::Collection | Kind::Database)
                    && canonical_uuid(plan) =>
            {
                "write"
            }
            _ => return Err(Error::Invalid),
        })
    }
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Resource {
    pub id: String,
    pub kind: Kind,
    pub name: String,
    pub owner: String,
    pub state: String,
    pub revision: i64,
    /// Infrastructure-owned (adopted) resources: inspect/read only, never purged by owners.
    #[serde(default)]
    pub protected: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub deleted_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub deleted_by: Option<String>,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Operation {
    pub id: String,
    pub resource_id: String,
    pub principal_id: String,
    pub actor: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub result: Option<Value>,
    pub state: String,
    pub revision: i64,
}

pub mod api;
pub mod catalog_migration;
pub mod collection_provisioner;
pub mod describe;
pub mod dispatch;
pub mod execution;
pub mod graph_provisioner;
pub mod graph_runtime;
mod identity_database;
pub mod identity_reads;
pub mod notify;
pub mod resource_auth;
pub(crate) mod safe;
pub mod task_auth;
pub(crate) mod upload_scan;

pub struct Store {
    db: Connection,
    policy: PolicySet,
    limits: Limits,
}
#[derive(Clone, Copy)]
pub struct Limits {
    pub total_per_kind: u32,
    pub per_owner_per_kind: u32,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            total_per_kind: 4,
            per_owner_per_kind: 2,
        }
    }
}
pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| safe::i64_of(v.as_secs()))
        .unwrap_or(0)
}
pub(crate) fn encoded<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|_| Error::Invalid)
}
impl Store {
    fn atomic<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let _timer = crate::metrics::measure(crate::metrics::Stage::Transaction);
        self.db.execute_batch("BEGIN IMMEDIATE")?;
        match f(self) {
            Ok(value) => match self.db.execute_batch("COMMIT") {
                Ok(()) => Ok(value),
                Err(error) => {
                    let _ = self.db.execute_batch("ROLLBACK");
                    Err(error.into())
                }
            },
            Err(error) => {
                self.db.execute_batch("ROLLBACK")?;
                Err(error)
            }
        }
    }

    pub fn open(path: &Path) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let parent = path.parent().ok_or(Error::Invalid)?;
        let metadata = std::fs::symlink_metadata(parent).map_err(|_| Error::Unavailable)?;
        if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
            return Err(Error::Unavailable);
        }

        // Never open/close an existing SQLite file outside SQLite: closing that
        // descriptor can release process-wide POSIX locks held by another connection.
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err(Error::Unavailable),
        }
        use std::os::unix::fs::PermissionsExt;
        if std::fs::symlink_metadata(path)
            .map_err(|_| Error::Unavailable)?
            .file_type()
            .is_symlink()
            || std::fs::metadata(path)
                .map_err(|_| Error::Unavailable)?
                .permissions()
                .mode()
                & 0o077
                != 0
        {
            return Err(Error::Unavailable);
        }
        let metadata = std::fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(Error::Unavailable);
        }
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if ![0, 1, 2].contains(&version) {
            return Err(Error::Unavailable);
        }
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
CREATE TABLE IF NOT EXISTS resources(id TEXT PRIMARY KEY,kind TEXT NOT NULL,name TEXT NOT NULL,owner TEXT NOT NULL,state TEXT NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS permissions(resource TEXT NOT NULL REFERENCES resources(id),principal TEXT NOT NULL,role TEXT NOT NULL,PRIMARY KEY(resource,principal));
CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,resource TEXT NOT NULL REFERENCES resources(id),principal TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,arguments TEXT NOT NULL,state TEXT NOT NULL,revision INTEGER NOT NULL,idempotency TEXT NOT NULL,digest TEXT NOT NULL,UNIQUE(principal,actor,idempotency));
CREATE TABLE IF NOT EXISTS operation_authority(operation TEXT PRIMARY KEY REFERENCES operations(id),task_id TEXT NOT NULL,resource TEXT NOT NULL,action TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operation_results(operation TEXT PRIMARY KEY REFERENCES operations(id),result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operation_notifications(operation TEXT PRIMARY KEY,body TEXT NOT NULL,delivered INTEGER NOT NULL DEFAULT 0);
CREATE TRIGGER IF NOT EXISTS operation_notification_terminal AFTER UPDATE OF state ON operations
WHEN NEW.state IN ('succeeded','failed','cancelled','reconciliation_required') AND NEW.state != OLD.state
BEGIN INSERT OR IGNORE INTO operation_notifications(operation,body) VALUES(NEW.id,
    json_object('operation_id',NEW.id,'resource_id',NEW.resource,'kind','','action',NEW.action,
        'principal_id',NEW.principal,'outcome',CASE WHEN NEW.state='reconciliation_required' THEN 'unknown' ELSE NEW.state END,'error',NULL)); END;
CREATE TABLE IF NOT EXISTS audit(sequence INTEGER PRIMARY KEY,at INTEGER NOT NULL,principal TEXT NOT NULL,actor TEXT NOT NULL,resource TEXT NOT NULL,action TEXT NOT NULL,outcome TEXT NOT NULL,policy_version TEXT NOT NULL);")?;
        if version < 2 {
            // Schema v2: tombstones, protection flag, queue timing, and a versioned backend
            // binding table for collections (previously created ad hoc by the adapter).
            db.execute_batch("BEGIN IMMEDIATE;
ALTER TABLE resources ADD COLUMN protected INTEGER NOT NULL DEFAULT 0 CHECK(protected IN (0,1));
ALTER TABLE resources ADD COLUMN deleted_at INTEGER;
ALTER TABLE resources ADD COLUMN deleted_by TEXT;
ALTER TABLE operations ADD COLUMN created INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS collection_backends(id TEXT PRIMARY KEY REFERENCES resources(id), binding_uuid TEXT NOT NULL, dimension INTEGER NOT NULL);
PRAGMA user_version=2;
COMMIT;")?;
        }
        let has_name: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('collection_backends') WHERE name='name')",
            [],
            |r| r.get(0),
        )?;
        if !has_name {
            db.execute_batch("BEGIN IMMEDIATE;
ALTER TABLE collection_backends ADD COLUMN name TEXT;
ALTER TABLE collection_backends ADD COLUMN protected INTEGER NOT NULL DEFAULT 0 CHECK(protected IN (0,1));
COMMIT;")?;
        }
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='catalog_migrations')",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            db.execute(
                "INSERT OR IGNORE INTO catalog_migrations VALUES(2,unixepoch())",
                [],
            )?;
        }
        Self::imports_schema(&db)?;
        let policy = PolicySet::from_str(include_str!("../policies/resources.cedar"))
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            db,
            policy,
            limits: Limits::default(),
        })
    }
    pub fn with_limits(mut self, limits: Limits) -> Result<Self> {
        if limits.total_per_kind == 0
            || limits.total_per_kind > 1024
            || limits.per_owner_per_kind == 0
            || limits.per_owner_per_kind > limits.total_per_kind
        {
            return Err(Error::Invalid);
        }
        self.limits = limits;
        Ok(self)
    }
    pub fn recover_interrupted(&mut self) -> Result<usize> {
        // Startup only, before accepting requests or starting executors.
        self.atomic(|store| {
            store.db.execute("UPDATE resources SET state='reconciliation_required',revision=revision+1 WHERE state NOT IN ('deleted','cancelled') AND id IN (SELECT resource FROM operations WHERE action IN ('provision','write','operate') AND state IN ('running','cancel_requested'))",[])?;
            Ok(store.db.execute("UPDATE operations SET state='reconciliation_required',revision=revision+1 WHERE state IN ('running','cancel_requested')",[])?)
        })
    }

    fn resource(&self, id: Uuid) -> Result<Resource> {
        self.db
            .query_row(
                "SELECT id,kind,name,owner,state,revision,protected,deleted_at,deleted_by FROM resources WHERE id=?",
                [id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, bool>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                    ))
                },
            )
            .optional()?
            .map(
                |(id, kind, name, owner, state, revision, protected, deleted_at, deleted_by)| {
                    Ok(Resource {
                        id,
                        kind: serde_json::from_str(&kind).map_err(|_| Error::Unavailable)?,
                        name,
                        owner,
                        state,
                        revision,
                        protected,
                        deleted_at,
                        deleted_by,
                    })
                },
            )
            .unwrap_or(Err(Error::Missing))
    }
    fn audit(&self, p: &Principal, id: &str, action: &str, outcome: &str) -> Result<()> {
        self.db.execute(
            "INSERT INTO audit(at,principal,actor,resource,action,outcome,policy_version) VALUES(?,?,?,?,?,?,?)",
            params![now(), p.id.to_string(), p.actor, id, action, outcome,format!("{:x}",Sha256::digest(include_str!("../policies/resources.cedar")))],
        )?;
        Ok(())
    }
    fn allowed(&self, p: &Principal, r: &Resource, action: &str) -> Result<bool> {
        let _timer = crate::metrics::measure(crate::metrics::Stage::Cedar);
        let role = self
            .db
            .query_row(
                "SELECT role FROM permissions WHERE resource=? AND principal=?",
                params![r.id, p.id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .unwrap_or_default();
        let entities=Entities::from_json_value(json!([
            {"uid":{"type":"Principal","id":"caller"},"attrs":{"id":p.id.to_string(),"tier":p.tier,"role":role},"parents":[]},
            {"uid":{"type":"Resource","id":"target"},"attrs":{"owner":r.owner},"parents":[]}
        ]),None).map_err(|_|Error::Unavailable)?;
        let request = Request::new(
            "Principal::\"caller\""
                .parse()
                .map_err(|_| Error::Unavailable)?,
            format!("Action::\"{action}\"")
                .parse()
                .map_err(|_| Error::Unavailable)?,
            "Resource::\"target\""
                .parse()
                .map_err(|_| Error::Unavailable)?,
            Context::empty(),
            None,
        )
        .map_err(|_| Error::Unavailable)?;
        Ok(Authorizer::new()
            .is_authorized(&request, &self.policy, &entities)
            .decision()
            == Decision::Allow)
    }
    pub fn get(&self, p: &Principal, id: Uuid) -> Result<Resource> {
        let r = self.resource(id)?;
        if !self.allowed(p, &r, "inspect")? {
            return Err(Error::Missing);
        }
        Ok(r)
    }
    pub fn list(&self, p: &Principal, after: Option<Uuid>, limit: usize) -> Result<Vec<Resource>> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut rows=self.db.prepare("SELECT DISTINCT r.id FROM resources r LEFT JOIN permissions p ON p.resource=r.id AND p.principal=? WHERE (r.owner=? OR p.principal IS NOT NULL) AND r.state NOT IN ('deleted','cancelled') AND r.id>? ORDER BY r.id LIMIT ?")?;
        let ids = rows
            .query_map(
                params![
                    p.id.to_string(),
                    p.id.to_string(),
                    after.map(|v| v.to_string()).unwrap_or_default(),
                    safe::i64_of(limit)
                ],
                |r| r.get::<_, String>(0),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ids.into_iter()
            .filter_map(|id| {
                match Uuid::parse_str(&id)
                    .map_err(|_| Error::Unavailable)
                    .and_then(|id| self.get(p, id))
                {
                    Ok(r) => Some(Ok(r)),
                    Err(Error::Missing) => None,
                    Err(e) => Some(Err(e)),
                }
            })
            .collect()
    }
    fn existing(&self, p: &Principal, key: Uuid, digest: &str) -> Result<Option<Operation>> {
        let row = self
            .db
            .query_row(
                "SELECT id,digest FROM operations WHERE principal=? AND actor=? AND idempotency=?",
                params![p.id.to_string(), p.actor, key.to_string()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((id, d)) if d == digest => Ok(Some(
                self.operation(p, Uuid::parse_str(&id).map_err(|_| Error::Unavailable)?)?,
            )),
            Some(_) => Err(Error::Conflict),
        }
    }
    pub fn provision(
        &mut self,
        p: &Principal,
        key: Uuid,
        spec: Provision,
    ) -> Result<(Resource, Operation)> {
        self.atomic(|store| store.provision_transaction(p, key, spec))
    }
    fn provision_transaction(
        &mut self,
        p: &Principal,
        key: Uuid,
        spec: Provision,
    ) -> Result<(Resource, Operation)> {
        let proposed = Resource {
            id: String::new(),
            kind: spec.kind,
            name: spec.name.clone(),
            owner: p.id.to_string(),
            state: "pending".into(),
            revision: 1,
            protected: false,
            deleted_at: None,
            deleted_by: None,
        };
        if p.actor.is_empty() || !self.allowed(p, &proposed, "provision")? {
            return Err(Error::Denied);
        }
        if spec.name.is_empty()
            || spec.name.len() > 80
            || !spec
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" _.-".contains(&b))
        {
            return Err(Error::Invalid);
        }
        let arguments = encoded(&spec)?;
        let digest = format!("{:x}", Sha256::digest(arguments.as_bytes()));
        if let Some(op) = self.existing(p, key, &digest)? {
            return Ok((
                self.get(
                    p,
                    Uuid::parse_str(&op.resource_id).map_err(|_| Error::Unavailable)?,
                )?,
                op,
            ));
        }
        let catalog_present: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='graph_backends')",
            [],
            |row| row.get(0),
        )?;
        if spec.kind == Kind::Graph
            && catalog_present
            && self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM graphs WHERE owner=? AND request_id=?)",
                params![p.id.to_string(), key.to_string()],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(Error::Conflict);
        }
        let (total, owned): (u32, u32) = self.db.query_row(
            "SELECT count(*),coalesce(sum(owner=?),0) FROM resources WHERE kind=? AND state NOT IN ('deleted','cancelled')",
            params![p.id.to_string(), encoded(&spec.kind)?], |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if total >= self.limits.total_per_kind || owned >= self.limits.per_owner_per_kind {
            crate::metrics::count(crate::metrics::Count::QuotaRefusals);
            return Err(Error::Conflict);
        }
        let id = Uuid::new_v4().to_string();
        let op = Uuid::new_v4().to_string();
        let tx = &self.db;
        tx.execute(
            "INSERT INTO resources(id,kind,name,owner,state,revision) VALUES (?,?,?,?,'pending',1)",
            params![id, encoded(&spec.kind)?, spec.name, p.id.to_string()],
        )?;
        tx.execute(
            "INSERT INTO operations(id,resource,principal,actor,action,arguments,state,revision,idempotency,digest,created) VALUES (?,?,?,?,'provision',?,'requested',1,?,?,?)",
            params![
                op,
                id,
                p.id.to_string(),
                p.actor,
                arguments,
                key.to_string(),
                digest,
                now()
            ],
        )?;
        self.audit(p, &id, "provision", "requested")?;
        Ok((
            self.get(p, Uuid::parse_str(&id).map_err(|_| Error::Unavailable)?)?,
            self.operation(p, Uuid::parse_str(&op).map_err(|_| Error::Unavailable)?)?,
        ))
    }
    pub fn submit(
        &mut self,
        p: &Principal,
        id: Uuid,
        key: Uuid,
        command: Command,
    ) -> Result<Operation> {
        self.atomic(|store| store.submit_transaction(p, id, key, command))
    }
    fn submit_transaction(
        &mut self,
        p: &Principal,
        id: Uuid,
        key: Uuid,
        command: Command,
    ) -> Result<Operation> {
        let resource = self.get(p, id)?;
        let action = command.access(resource.kind)?;
        if !self.allowed(p, &resource, action)? {
            self.audit(p, &resource.id, action, "denied")?;
            return Err(Error::Denied);
        }
        let arguments = encoded(&command)?;
        if arguments.len() > ARGUMENT_LIMIT {
            return Err(Error::Invalid);
        }
        let digest = format!(
            "{:x}",
            Sha256::digest(format!("{id}:{arguments}").as_bytes())
        );
        if let Some(op) = self.existing(p, key, &digest)? {
            return Ok(op);
        }
        command.check_state(&resource)?;
        if matches!(command, Command::Delete { .. }) {
            // Deletion cancels queued work and asks running work on the resource to stop;
            // dispatch drains it before any backend purge begins.
            self.db.execute(
                "UPDATE operations SET state='cancelled',revision=revision+1 WHERE resource=? AND state='requested'",
                [id.to_string()],
            )?;
            self.db.execute(
                "UPDATE operations SET state='cancel_requested',revision=revision+1 WHERE resource=? AND state='running'",
                [id.to_string()],
            )?;
        }
        let op = Uuid::new_v4();
        self.db.execute(
            "INSERT INTO operations(id,resource,principal,actor,action,arguments,state,revision,idempotency,digest,created) VALUES (?,?,?,?,?,?,'requested',1,?,?,?)",
            params![
                op.to_string(),
                id.to_string(),
                p.id.to_string(),
                p.actor,
                action,
                arguments,
                key.to_string(),
                digest,
                now()
            ],
        )?;
        self.audit(p, &resource.id, action, "requested")?;
        self.operation(p, op)
    }
    /// Operations on a resource still running or asked to stop, other than `except`.
    pub fn in_flight(&self, resource: Uuid, except: Uuid) -> Result<u64> {
        Ok(self.db.query_row(
            "SELECT count(*) FROM operations WHERE resource=? AND id<>? AND state IN ('running','cancel_requested')",
            params![resource.to_string(), except.to_string()],
            |r| r.get(0),
        )?)
    }
    fn raw_operation(&self, id: Uuid) -> Result<Operation> {
        let mut operation = self.db.query_row("SELECT id,resource,principal,actor,action,state,revision FROM operations WHERE id=?",[id.to_string()],|r|Ok(Operation{id:r.get(0)?,resource_id:r.get(1)?,principal_id:r.get(2)?,actor:r.get(3)?,action:r.get(4)?,result:None,state:r.get(5)?,revision:r.get(6)?})).optional()?.ok_or(Error::Missing)?;
        let result: Option<String> = self
            .db
            .query_row(
                "SELECT result FROM operation_results WHERE operation=?",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        operation.result = result
            .map(|v| serde_json::from_str(&v).map_err(|_| Error::Unavailable))
            .transpose()?;
        Ok(operation)
    }
    /// The resource's operations the principal may see, newest first: their own, or all
    /// of them with manage permission. Result bodies are included as `operation` does.
    pub fn operations(&self, p: &Principal, resource: Uuid) -> Result<Vec<Operation>> {
        let ids: Vec<String> = self
            .db
            .prepare("SELECT id FROM operations WHERE resource=? ORDER BY created DESC, rowid DESC LIMIT 25")?
            .query_map([resource.to_string()], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut out = Vec::new();
        for id in ids {
            let id = Uuid::parse_str(&id).map_err(|_| Error::Unavailable)?;
            match self.operation(p, id) {
                Ok(op) => out.push(op),
                Err(Error::Missing | Error::Denied) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(out)
    }
    pub fn operation(&self, p: &Principal, id: Uuid) -> Result<Operation> {
        let op = self.raw_operation(id)?;
        let resource = self.get(
            p,
            Uuid::parse_str(&op.resource_id).map_err(|_| Error::Unavailable)?,
        )?;
        if (op.principal_id != p.id.to_string() || op.actor != p.actor)
            && !self.allowed(p, &resource, "manage")?
        {
            return Err(Error::Missing);
        }
        Ok(op)
    }
    pub fn cancel(&mut self, p: &Principal, id: Uuid) -> Result<Operation> {
        self.atomic(|store| store.cancel_transaction(p, id))
    }
    fn cancel_transaction(&mut self, p: &Principal, id: Uuid) -> Result<Operation> {
        let op = self.operation(p, id)?;
        let r = self.resource(Uuid::parse_str(&op.resource_id).map_err(|_| Error::Unavailable)?)?;
        if op.principal_id != p.id.to_string() && !self.allowed(p, &r, "operate")? {
            return Err(Error::Denied);
        }
        let state = match op.state.as_str() {
            "requested" => "cancelled",
            "running" => "cancel_requested",
            "cancel_requested" | "cancelled" => return Ok(op),
            _ => return Err(Error::Conflict),
        };
        if self.db.execute(
            "UPDATE operations SET state=?,revision=revision+1 WHERE id=? AND revision=?",
            params![state, id.to_string(), op.revision],
        )? != 1
        {
            return Err(Error::Conflict);
        }
        if op.action == "provision" && state == "cancelled" {
            self.db.execute(
                "UPDATE resources SET state='cancelled',revision=revision+1 WHERE id=?",
                [&r.id],
            )?;
        }
        self.audit(p, &r.id, "cancel", state)?;
        self.operation(p, id)
    }
    pub fn permissions(&self, p: &Principal, id: Uuid) -> Result<Vec<Value>> {
        let r = self.get(p, id)?;
        if !self.allowed(p, &r, "manage")? {
            return Err(Error::Denied);
        }
        let mut stmt = self.db.prepare(
            "SELECT principal,role FROM permissions WHERE resource=? ORDER BY principal",
        )?;
        Ok(stmt
            .query_map([id.to_string()], |r| {
                Ok(json!({"principal_id":r.get::<_,String>(0)?,"role":r.get::<_,String>(1)?}))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }
    pub fn permission(
        &mut self,
        p: &Principal,
        id: Uuid,
        target: Uuid,
        role: Option<Role>,
        revision: i64,
    ) -> Result<Resource> {
        self.atomic(|store| store.permission_transaction(p, id, target, role, revision, None))
    }
    /// Grant with the target's verified global tier: the tier is an upper bound on roles, so a
    /// reader-tier principal is refused `writer` at grant time, not merely at evaluation time.
    pub fn grant(
        &mut self,
        p: &Principal,
        id: Uuid,
        target: Uuid,
        role: Role,
        revision: i64,
        target_tier: &str,
    ) -> Result<Resource> {
        self.atomic(|store| {
            store.permission_transaction(p, id, target, Some(role), revision, Some(target_tier))
        })
    }
    fn permission_transaction(
        &mut self,
        p: &Principal,
        id: Uuid,
        target: Uuid,
        role: Option<Role>,
        revision: i64,
        target_tier: Option<&str>,
    ) -> Result<Resource> {
        let r = self.get(p, id)?;
        if !self.allowed(p, &r, "manage")? || target.to_string() == r.owner {
            return Err(Error::Denied);
        }
        if let Some(role) = role
            && let Some(tier) = target_tier
            && !role.within_tier(tier)
        {
            self.audit(p, &r.id, "permissions", "tier_bound")?;
            return Err(Error::Denied);
        }
        let tx = &self.db;
        if tx.execute(
            "UPDATE resources SET revision=revision+1 WHERE id=? AND revision=?",
            params![id.to_string(), revision],
        )? != 1
        {
            return Err(Error::Conflict);
        }
        if let Some(role) = role {
            tx.execute("INSERT INTO permissions VALUES (?,?,?) ON CONFLICT(resource,principal) DO UPDATE SET role=excluded.role",params![id.to_string(),target.to_string(),role.text()])?;
        } else {
            tx.execute(
                "DELETE FROM permissions WHERE resource=? AND principal=?",
                params![id.to_string(), target.to_string()],
            )?;
        }
        self.audit(p, &r.id, "permissions", "updated")?;
        self.get(p, id)
    }
    /// The executor must supply freshly verified identity on every dispatch attempt.
    pub fn claim(&mut self, p: &Principal, id: Uuid) -> Result<Operation> {
        self.atomic(|store| store.claim_transaction(p, id))
    }
    fn claim_transaction(&mut self, p: &Principal, id: Uuid) -> Result<Operation> {
        let op = self.operation(p, id)?;
        let r = self.get(
            p,
            Uuid::parse_str(&op.resource_id).map_err(|_| Error::Unavailable)?,
        )?;
        if op.principal_id != p.id.to_string()
            || op.actor != p.actor
            || !self.allowed(
                p,
                &r,
                if op.action == "provision" {
                    "manage"
                } else {
                    &op.action
                },
            )?
        {
            return Err(Error::Denied);
        }
        let arguments: String = self.db.query_row(
            "SELECT arguments FROM operations WHERE id=?",
            [id.to_string()],
            |row| row.get(0),
        )?;
        if op.action != "provision" {
            let command: Command =
                serde_json::from_str(&arguments).map_err(|_| Error::Unavailable)?;
            command.check_state(&r)?;
        }
        if self.db.execute("UPDATE operations SET state='running',revision=revision+1 WHERE id=? AND revision=? AND state='requested'",params![id.to_string(),op.revision])?!=1{return Err(Error::Conflict);}
        let created: i64 = self.db.query_row(
            "SELECT created FROM operations WHERE id=?",
            [id.to_string()],
            |row| row.get(0),
        )?;
        if created > 0 {
            crate::metrics::observe_seconds(
                crate::metrics::Stage::QueueTime,
                safe::u64_of(now() - created),
            );
        }
        self.audit(p, &r.id, "dispatch", "running")?;
        self.operation(p, id)
    }
}

#[derive(Clone, Copy)]
pub enum Outcome {
    Succeeded,
    Failed,
    Cancelled,
    Unknown,
}
impl Store {
    /// Confirmed deletion leaves an audit tombstone: the resource row stays (state `deleted`,
    /// `deleted_at`/`deleted_by`), while grants, backend bindings and queued work are removed.
    fn tombstone(&mut self, resource: &str, by: &str) -> Result<()> {
        self.db.execute(
            "UPDATE resources SET state='deleted',revision=revision+1,deleted_at=coalesce(deleted_at,?),deleted_by=coalesce(deleted_by,?) WHERE id=? AND (state!='deleted' OR deleted_at IS NULL)",
            params![now(), by, resource],
        )?;
        self.db
            .execute("DELETE FROM permissions WHERE resource=?", [resource])?;
        for table in ["graph_backends", "collection_backends"] {
            let present: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
                [table],
                |row| row.get(0),
            )?;
            if present {
                self.db
                    .execute(&format!("DELETE FROM {table} WHERE id=?"), [resource])?;
            }
        }
        self.db.execute(
            "UPDATE operations SET state='cancelled',revision=revision+1 WHERE resource=? AND state='requested'",
            [resource],
        )?;
        Ok(())
    }
    /// Count resources whose backend state is not known to match the catalog.
    pub fn orphaned(&self) -> Result<u64> {
        Ok(self.db.query_row(
            "SELECT count(*) FROM resources WHERE state IN ('reconciliation_required','missing_storage','recovery_required','delete_failed')",
            [],
            |row| row.get(0),
        )?)
    }
}
impl Store {
    /// Trusted executor only: revision is the dispatch fence, never supplied by an API caller.
    pub fn finish(&mut self, id: Uuid, revision: i64, outcome: Outcome) -> Result<()> {
        self.finish_with_result(id, revision, outcome, None)
    }
    pub fn finish_with_result(
        &mut self,
        id: Uuid,
        revision: i64,
        outcome: Outcome,
        result: Option<Value>,
    ) -> Result<()> {
        let result = result.map(|v| encoded(&v)).transpose()?;
        if result.as_ref().is_some_and(|v| v.len() > 1024 * 1024) {
            return Err(Error::Invalid);
        }
        self.atomic(|store| {
            let op = store.raw_operation(id)?;
            if !(op.state == "running" && op.revision == revision
                || op.state == "cancel_requested" && op.revision == revision + 1)
            {
                return Err(Error::Conflict);
            }
            let state = match outcome {
                Outcome::Succeeded => "succeeded",
                Outcome::Failed => "failed",
                Outcome::Cancelled => "cancelled",
                Outcome::Unknown => "reconciliation_required",
            };
            store.db.execute(
                "UPDATE operations SET state=?,revision=revision+1 WHERE id=? AND revision=?",
                params![state, id.to_string(), op.revision],
            )?;
            if op.action == "provision" {
                let state = match outcome {
                    Outcome::Succeeded => "ready",
                    Outcome::Failed => "failed",
                    Outcome::Cancelled => "cancelled",
                    Outcome::Unknown => "reconciliation_required",
                };
                store.db.execute(
                    "UPDATE resources SET state=?,revision=revision+1 WHERE id=? AND (state IN ('pending','starting','ready') OR (state='failed' AND ?!='ready'))",
                    params![state, op.resource_id, state],
                )?;
            }
            let deleting = op.action == "operate"
                && store
                    .db
                    .query_row(
                        "SELECT arguments FROM operations WHERE id=?",
                        [id.to_string()],
                        |row| row.get::<_, String>(0),
                    )
                    .ok()
                    .and_then(|arguments| serde_json::from_str::<Command>(&arguments).ok())
                    .is_some_and(|command| matches!(command, Command::Delete { .. }));
            if matches!(outcome, Outcome::Unknown) {
                crate::metrics::count(crate::metrics::Count::ReconciliationFailures);
            }
            if deleting {
                match outcome {
                    Outcome::Succeeded => store.tombstone(&op.resource_id, &op.principal_id)?,
                    // Backend cleanup failed part-way: keep the failure visible and retryable.
                    Outcome::Unknown => {
                        store.db.execute("UPDATE resources SET state='delete_failed',revision=revision+1 WHERE id=? AND state NOT IN ('deleted','cancelled')", [&op.resource_id])?;
                    }
                    Outcome::Failed | Outcome::Cancelled => (),
                }
            } else if matches!(outcome, Outcome::Unknown)
                && ["write", "operate"].contains(&op.action.as_str())
            {
                store.db.execute("UPDATE resources SET state='reconciliation_required',revision=revision+1 WHERE id=? AND state NOT IN ('deleted','cancelled')", [&op.resource_id])?;
            }
            let notify_result = result.as_ref().and_then(|s| serde_json::from_str::<Value>(s).ok());
            let notification = crate::notify::payload(&op.id, &op.resource_id, "", &op.action,
                &op.principal_id, outcome, notify_result.as_ref());
            store.db.execute("INSERT INTO operation_notifications(operation,body) VALUES(?,?) ON CONFLICT(operation) DO UPDATE SET body=excluded.body WHERE delivered=0",
                params![id.to_string(), encoded(&notification)?])?;
            if let Some(result) = result {
                store.db.execute(
                    "INSERT INTO operation_results(operation,result) VALUES(?,?)",
                    params![id.to_string(), result],
                )?;
            }
            let p = Principal {
                id: Uuid::parse_str(&op.principal_id).map_err(|_| Error::Unavailable)?,
                actor: op.actor,
                tier: String::new(),
            };
            store.audit(&p, &op.resource_id, "complete", state)
        })
    }
}

pub mod identity;
pub mod identity_cli;
pub(crate) mod identity_ops;
pub(crate) mod identity_startup;

pub mod resource_collections;

pub mod postgres_provisioner;

pub mod imports;

pub mod reads;

pub mod metrics;

mod browser_identity;
mod identity_invite_page;
mod identity_projection;
mod identity_unlink;
pub mod identity_writes;

pub mod selftest;
mod session_auth;
mod session_files;
pub mod session_supervisor;

pub mod identity_api;
pub(crate) mod identity_signing;
pub(crate) mod identity_tasks;
mod identity_workload;
pub mod ticket;
pub mod tls;
pub mod workload;

pub(crate) mod identity_inference;

pub(crate) mod identity_cleanup;

pub(crate) mod identity_privacy;

pub(crate) mod identity_google;

pub(crate) mod identity_credentials;

pub(crate) mod credential_egress;

pub(crate) mod identity_access_sync;

pub(crate) mod identity_dashboard;

pub(crate) mod tool_catalog;

pub(crate) mod approvals;

#[cfg(feature = "fuzzing")]
pub mod fuzzing;

#[cfg(test)]
pub(crate) mod test_strategies;
