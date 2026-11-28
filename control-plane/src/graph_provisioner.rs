//! Native lifecycle handlers over the existing provisioner graphs table.
use crate::{
    graph_runtime::{Result, Runtime},
    task_auth::{Identity, TaskAuth},
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::HeaderMap,
    routing::{get, post},
};
use broker_authn::runtime::Failure;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::sync::Semaphore;
use uuid::Uuid;
fn unavailable(_: impl std::fmt::Debug) -> Failure {
    Failure(503, "graph_registry_unavailable")
}
fn auth_error(e: crate::Error) -> Failure {
    match e {
        crate::Error::Unavailable => Failure(503, "graph_authorization_refused"),
        crate::Error::Cancelled => Failure(409, "graph_operation_cancelled"),
        _ => Failure(403, "graph_authorization_refused"),
    }
}
/// After a backend effect may have begun, any interruption (including cancellation) is
/// ambiguous and must land in reconciliation rather than be reported as a clean cancel.
fn ambiguous(_: Failure) -> Failure {
    Failure(503, "graph_effects_ambiguous")
}
struct Row {
    id: String,
    owner: String,
    name: String,
    state: String,
    volume: bool,
    runtime: bool,
    created: i64,
}
impl Row {
    fn public(&self) -> Value {
        json!({"id":self.id,"name":self.name,"state":self.state,"created":self.created})
    }
}
pub struct Graphs {
    db: Mutex<Connection>,
    root: PathBuf,
    runtime: Runtime,
    auth: TaskAuth,
    gate: Semaphore,
    store_limit: i64,
    owner_limit: i64,
}
fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        owner: r.get(1)?,
        name: r.get(2)?,
        state: r.get(3)?,
        volume: r.get(4)?,
        runtime: r.get(5)?,
        created: r.get(6)?,
    })
}
const COLUMNS: &str = "id,owner,name,state,volume_known,runtime_known,created";
impl Graphs {
    pub fn open() -> Result<Arc<Self>> {
        let root = PathBuf::from(env("INGEST_DATA_DIR", "/data/docling")).join("graphs");
        let db = Connection::open_with_flags(
            root.join("registry.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(unavailable)?;
        db.busy_timeout(std::time::Duration::from_secs(3))
            .map_err(unavailable)?;
        db.prepare(&format!("SELECT {COLUMNS} FROM graphs LIMIT 0"))
            .map_err(unavailable)?;
        let auth = TaskAuth::new(
            &env("INGEST_AGENT_TOKEN_PUBLIC_KEY", ""),
            PathBuf::from("/roster/principals"),
            PathBuf::from(env("AUTH_REVOCATIONS_FILE", "/roster/revocations.json")),
        )
        .map_err(auth_error)?;
        let runtime = Runtime::new(env("INGEST_GRAPH_NETWORK", ""))?;
        let store_limit = env("INGEST_GRAPH_STORE_LIMIT", "4")
            .parse()
            .map_err(unavailable)?;
        let owner_limit = env("INGEST_GRAPH_OWNER_LIMIT", "2")
            .parse()
            .map_err(unavailable)?;
        if !valid_quotas(store_limit, owner_limit) {
            return Err(Failure(503, "invalid_graph_quota"));
        }
        Ok(Arc::new(Self {
            db: Mutex::new(db),
            root,
            runtime,
            auth,
            gate: Semaphore::new(1),
            store_limit,
            owner_limit,
        }))
    }
    fn authorize(
        &self,
        h: &HeaderMap,
        action: &str,
        id: Option<&str>,
        owner: Option<&str>,
    ) -> Result<Identity> {
        self.auth
            .authorize(h, action, id, owner)
            .map_err(auth_error)
    }
    fn row(&self, id: &str) -> Result<Row> {
        self.db
            .lock()
            .map_err(unavailable)?
            .query_row(
                &format!("SELECT {COLUMNS} FROM graphs WHERE id=?"),
                [id],
                read_row,
            )
            .optional()
            .map_err(unavailable)?
            .ok_or(Failure(404, "graph_not_found"))
    }
    fn owned(&self, h: &HeaderMap, id: &str, action: &str, query: bool) -> Result<Row> {
        let caller = self.authorize(h, action, query.then_some(id), None)?;
        let row = self.row(id)?;
        if row.owner != caller.principal {
            return Err(Failure(404, "graph_not_found"));
        }
        Ok(row)
    }
    fn state(&self, id: &str, state: &str) -> Result<()> {
        self.db
            .lock()
            .map_err(unavailable)?
            .execute("UPDATE graphs SET state=? WHERE id=?", params![state, id])
            .map_err(unavailable)?;
        Ok(())
    }
    fn credential(&self, id: &str, create: bool) -> Result<String> {
        let path = self.root.join(format!("{id}.secret"));
        if create {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
            {
                Ok(mut file) => {
                    let mut bytes = [0u8; 40];
                    std::fs::File::open("/dev/urandom")
                        .and_then(|mut f| f.read_exact(&mut bytes))
                        .map_err(unavailable)?;
                    file.write_all(encode_secret(&bytes).as_bytes())
                        .map_err(unavailable)?;
                    file.sync_all().map_err(unavailable)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(unavailable(e)),
            }
        }
        let mut password = String::new();
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(unavailable)?
            .take(129)
            .read_to_string(&mut password)
            .map_err(unavailable)?;
        if !(40..=128).contains(&password.len())
            || !password
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(Failure(503, "graph_credential_requires_recovery"));
        }
        Ok(password)
    }
    async fn reconcile(
        &self,
        row: Row,
        recovery: bool,
        check: impl Fn() -> Result<()>,
    ) -> Result<Value> {
        check()?;
        if self.runtime.volume(&row.id, !row.volume).await?.is_none() {
            self.state(&row.id, "missing_storage")?;
            return Err(Failure(410, "graph_storage_missing"));
        }
        let password = self.credential(&row.id, !row.volume)?;
        self.db
            .lock()
            .map_err(unavailable)?
            .execute("UPDATE graphs SET volume_known=1 WHERE id=?", [&row.id])
            .map_err(unavailable)?;
        check()?;
        let state = match self
            .runtime
            .ensure(&row.id, &password, recovery || !row.runtime)
            .await
        {
            Ok(state) => state,
            Err(error) => {
                self.state(
                    &row.id,
                    if error.0 == 410 {
                        "recovery_required"
                    } else {
                        "failed"
                    },
                )?;
                return Err(error);
            }
        };
        self.db
            .lock()
            .map_err(unavailable)?
            .execute(
                "UPDATE graphs SET runtime_known=1,state=? WHERE id=?",
                params![state, row.id],
            )
            .map_err(unavailable)?;
        check()?;
        Ok(self.row(&row.id)?.public())
    }
    fn reserve(&self, owner: &str, body: &Create) -> Result<Row> {
        let mut db = self.db.lock().map_err(unavailable)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let row = tx
            .query_row(
                &format!("SELECT {COLUMNS} FROM graphs WHERE owner=? AND request_id=?"),
                params![owner, body.request_id],
                read_row,
            )
            .optional()
            .map_err(unavailable)?;
        if let Some(row) = row {
            if row.name != body.name {
                return Err(Failure(409, "graph_retry_conflict"));
            }
            tx.commit().map_err(unavailable)?;
            return Ok(row);
        }
        let catalog: bool = tx
            .query_row(
                "SELECT type='view' FROM sqlite_master WHERE name='graphs'",
                [],
                |r| r.get(0),
            )
            .map_err(unavailable)?;
        if catalog && tx.query_row("SELECT EXISTS(SELECT 1 FROM operations WHERE principal=? AND actor='discord-bot' AND idempotency=?)", params![owner, body.request_id], |r| r.get::<_, bool>(0)).map_err(unavailable)? {
            return Err(Failure(409, "catalog_operation_exists"));
        }
        let total_sql = if catalog {
            "SELECT count(*) FROM resources WHERE kind='\"graph\"' AND state NOT IN ('deleted','cancelled')"
        } else {
            "SELECT count(*) FROM graphs"
        };
        let owner_sql = if catalog {
            "SELECT count(*) FROM resources WHERE kind='\"graph\"' AND owner=? AND state NOT IN ('deleted','cancelled')"
        } else {
            "SELECT count(*) FROM graphs WHERE owner=?"
        };
        let total: i64 = tx
            .query_row(total_sql, [], |r| r.get(0))
            .map_err(unavailable)?;
        let owned: i64 = tx
            .query_row(owner_sql, [owner], |r| r.get(0))
            .map_err(unavailable)?;
        if total >= self.store_limit || owned >= self.owner_limit {
            return Err(Failure(409, "graph_quota_reached"));
        }
        let id = Uuid::new_v4().to_string();
        tx.execute("INSERT INTO graphs(id,owner,name,request_id,state,created) VALUES (?,?,?,?,'pending',?)",params![id,owner,body.name,body.request_id,jsonwebtoken::get_current_timestamp()]).map_err(unavailable)?;
        let row = tx
            .query_row(
                &format!("SELECT {COLUMNS} FROM graphs WHERE id=?"),
                [id],
                read_row,
            )
            .map_err(unavailable)?;
        tx.commit().map_err(unavailable)?;
        Ok(row)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    request_id: String,
}
fn canonical(id: &str) -> Result<&str> {
    if Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id) {
        Ok(id)
    } else {
        Err(Failure(422, "invalid_graph_id"))
    }
}
async fn create(
    State(s): State<Arc<Graphs>>,
    h: HeaderMap,
    Json(body): Json<Create>,
) -> Result<Json<Value>> {
    let principal = s.authorize(&h, "graph.create", None, None)?.principal;
    canonical(&body.request_id)?;
    if body.name.is_empty()
        || body.name.len() > 80
        || !body.name.as_bytes()[0].is_ascii_alphanumeric()
        || !body
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" _.-".contains(&b))
    {
        return Err(Failure(422, "invalid_graph_name"));
    }
    let _gate = s
        .gate
        .try_acquire()
        .map_err(|_| Failure(429, "graph_busy"))?;
    s.authorize(&h, "graph.create", None, Some(&principal))?;
    let row = s.reserve(&principal, &body)?;
    Ok(Json(
        s.reconcile(row, false, || {
            s.authorize(&h, "graph.create", None, Some(&principal))
                .map(|_| ())
        })
        .await?,
    ))
}
async fn list(State(s): State<Arc<Graphs>>, h: HeaderMap) -> Result<Json<Value>> {
    let owner = s.authorize(&h, "graph.list", None, None)?.principal;
    let output = {
        let db = s.db.lock().map_err(unavailable)?;
        let mut stmt = db
            .prepare(&format!(
                "SELECT {COLUMNS} FROM graphs WHERE owner=? ORDER BY created,id"
            ))
            .map_err(unavailable)?;
        stmt.query_map([owner], |r| Ok(read_row(r)?.public()))
            .map_err(unavailable)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(unavailable)?
    };
    s.authorize(&h, "graph.list", None, None)?;
    Ok(Json(json!({"graphs":output})))
}
async fn status(
    State(s): State<Arc<Graphs>>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    canonical(&id)?;
    let _gate = s
        .gate
        .try_acquire()
        .map_err(|_| Failure(429, "graph_busy"))?;
    let row = s.owned(&h, &id, "graph.status", false)?;
    if [
        "reconciliation_required",
        "missing_storage",
        "recovery_required",
        "failed",
    ]
    .contains(&row.state.as_str())
    {
        return Ok(Json(row.public()));
    }
    let state = if s.runtime.volume(&id, false).await?.is_none() {
        if row.volume {
            "missing_storage"
        } else {
            "pending"
        }
    } else {
        match s.runtime.inspect(&id).await? {
            None => "recovery_required",
            Some(v)
                if v["State"]["Running"] == true && v["State"]["Health"]["Status"] == "healthy" =>
            {
                "ready"
            }
            _ => "starting",
        }
    };
    s.authorize(&h, "graph.status", None, Some(&row.owner))?;
    // Runtime health must not overwrite a newer reconciliation decision.
    s.db.lock()
        .map_err(unavailable)?
        .execute(
            "UPDATE graphs SET state=? WHERE id=? AND state=?",
            params![state, id, row.state],
        )
        .map_err(unavailable)?;
    Ok(Json(s.row(&id)?.public()))
}
async fn recover(
    State(s): State<Arc<Graphs>>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    canonical(&id)?;
    let _gate = s
        .gate
        .try_acquire()
        .map_err(|_| Failure(429, "graph_busy"))?;
    let row = s.owned(&h, &id, "graph.recover", false)?;
    let owner = row.owner.clone();
    Ok(Json(
        s.reconcile(row, true, || {
            s.authorize(&h, "graph.recover", None, Some(&owner))
                .map(|_| ())
        })
        .await?,
    ))
}
async fn resolve(
    State(s): State<Arc<Graphs>>,
    h: HeaderMap,
    Path((id, op)): Path<(String, String)>,
) -> Result<Json<Value>> {
    canonical(&id)?;
    if !["schema", "query", "mutate"].contains(&op.as_str()) {
        return Err(Failure(422, "invalid_operation"));
    }
    let action = format!("graph.{op}");
    let row = s.owned(&h, &id, &action, true)?;
    if row.state != "ready" {
        return Err(Failure(409, "graph_requires_recovery"));
    }
    if !row.volume || s.runtime.volume(&id, false).await?.is_none() {
        return Err(Failure(410, "graph_storage_unavailable"));
    }
    let found = s
        .runtime
        .inspect(&id)
        .await?
        .ok_or(Failure(503, "graph_runtime_unavailable"))?;
    if found["State"]["Running"] != true {
        return Err(Failure(503, "graph_runtime_unavailable"));
    }
    let password = s.credential(&id, false)?;
    s.authorize(&h, &action, Some(&id), Some(&row.owner))?;
    Ok(Json(json!({"graph_id":id,"password":password})))
}
pub fn router(state: Arc<Graphs>) -> Router {
    Router::new()
        .route("/graphs", get(list).post(create))
        .route("/graphs/{id}", get(status))
        .route("/graphs/{id}/recover", post(recover))
        .route("/internal/graphs/{id}/{operation}", get(resolve))
        .with_state(state)
        .layer(DefaultBodyLimit::max(4096))
        .layer(axum::middleware::from_fn(
            |r: axum::extract::Request, next: axum::middleware::Next| async move {
                use axum::response::IntoResponse;
                if r.uri().query().is_some() {
                    return Failure(422, "unexpected_query_parameters").into_response();
                }
                let mut response = next.run(r).await;
                response.headers_mut().insert(
                    "cache-control",
                    axum::http::HeaderValue::from_static("no-store"),
                );
                response
            },
        ))
}

impl Graphs {
    /// Docker reachability for readiness; carries no identifiers.
    pub(crate) async fn ping(&self) -> bool {
        // `/_ping` answers with plain text; `/version` is JSON like every other call.
        self.runtime
            .call(reqwest::Method::GET, "/version", None)
            .await
            .is_ok()
    }
    /// Catalog dispatch supplies an authorization recheck; no backend address is accepted.
    pub(crate) async fn execute_catalog(
        &self,
        id: Uuid,
        operation: Uuid,
        command: Option<crate::Command>,
        check: impl Fn() -> crate::Result<()>,
    ) -> crate::Result<Value> {
        let _timer = crate::metrics::measure(crate::metrics::Stage::GraphBackend);
        let lifecycle = command.is_none()
            || matches!(
                command,
                Some(
                    crate::Command::Recover
                        | crate::Command::Delete { .. }
                        | crate::Command::GraphMutate { .. }
                )
            );
        let _gate = if lifecycle {
            Some(
                self.gate
                    .acquire()
                    .await
                    .map_err(|_| crate::Error::Unavailable)?,
            )
        } else {
            None
        };
        let check_runtime = || check().map_err(auth_error);
        check()?;
        let id = id.to_string();
        let action_name = command.as_ref().map_or("provision", |c| c.operation());
        let perform = async {
            if command.is_none() {
                self.db.lock().map_err(unavailable)?.execute(
                    "INSERT INTO graph_backends(id,request_id,created) SELECT r.id,o.idempotency,? FROM resources r JOIN operations o ON o.resource=r.id WHERE r.id=? AND r.kind='\"graph\"' AND o.id=? ON CONFLICT(id) DO NOTHING",
                    params![jsonwebtoken::get_current_timestamp(), id, operation.to_string()],
                ).map_err(unavailable)?;
            }
            match command {
                None | Some(crate::Command::Recover) => {
                    let row = self.row(&id)?;
                    let recovering = command.is_some();
                    let mut result = self.reconcile(row, recovering, &check_runtime).await?;
                    for _ in 0..150 {
                        check_runtime().map_err(ambiguous)?;
                        if result["state"] == "ready" {
                            return Ok(result);
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        let found = self
                            .runtime
                            .inspect(&id)
                            .await?
                            .ok_or(Failure(503, "graph_runtime_unavailable"))?;
                        if found["State"]["Health"]["Status"] == "healthy" {
                            check_runtime().map_err(ambiguous)?;
                            self.state(&id, "ready")?;
                            result = self.row(&id)?.public();
                        }
                    }
                    Err(Failure(503, "graph_start_deadline"))
                }
                Some(crate::Command::Delete { .. }) => {
                    // Validate both objects before beginning the irreversible purge.
                    let runtime = self.runtime.inspect(&id).await?;
                    let volume = self.runtime.volume(&id, false).await?;
                    check_runtime()?;
                    if runtime.is_some() {
                        self.runtime
                            .call(
                                reqwest::Method::DELETE,
                                &format!("/containers/managed-graph-{id}?force=true"),
                                None,
                            )
                            .await?;
                    }
                    check_runtime().map_err(ambiguous)?;
                    if volume.is_some() {
                        self.runtime
                            .call(
                                reqwest::Method::DELETE,
                                &format!("/volumes/managed-graph-{id}"),
                                None,
                            )
                            .await?;
                    }
                    check_runtime().map_err(ambiguous)?;
                    match std::fs::remove_file(self.root.join(format!("{id}.secret"))) {
                        Ok(()) => (),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                        Err(error) => return Err(unavailable(error)),
                    }
                    self.db
                        .lock()
                        .map_err(unavailable)?
                        .execute("DELETE FROM graphs WHERE id=?", [&id])
                        .map_err(unavailable)?;
                    self.db.lock().map_err(unavailable)?.execute("UPDATE resources SET state='deleted',revision=revision+1 WHERE id=? AND state!='deleted'", [&id]).map_err(unavailable)?;
                    Ok(json!({"id":id,"state":"deleted"}))
                }
                Some(crate::Command::Inspect) => Ok(self.row(&id)?.public()),
                Some(command) => {
                    let row = self.row(&id)?;
                    let (query, parameters, write) = match command {
                        crate::Command::GraphSchema => ("MATCH (n) UNWIND labels(n) AS label RETURN 'node' AS kind, label AS name, collect(DISTINCT keys(n))[0..20] AS property_sets, count(*) AS count UNION ALL MATCH ()-[r]->() RETURN 'relationship' AS kind, type(r) AS name, collect(DISTINCT keys(r))[0..20] AS property_sets, count(*) AS count".to_owned(), json!({}), false),
                        crate::Command::GraphQuery { cypher, parameters } => (cypher, parameters, false),
                        crate::Command::GraphMutate { cypher, parameters } => (cypher, parameters, true),
                        _ => return Err(Failure(422,"unsupported_graph_operation")),
                    };
                    let (volume, runtime) = tokio::try_join!(
                        self.runtime.volume(&id, false),
                        self.runtime.inspect(&id),
                    )?;
                    if !row.volume
                        || volume.is_none()
                        || runtime.is_none_or(|v| v["State"]["Running"] != true)
                    {
                        return Err(Failure(503, "graph_runtime_unavailable"));
                    }
                    let adapter = broker_authn::GraphAdapter::new(
                        format!("http://managed-graph-{id}:7474/db/neo4j"),
                        self.credential(&id, false)?,
                    )
                    .map_err(|_| Failure(503, "graph_adapter_unavailable"))?;
                    adapter
                        .check_plan(&query, &parameters, write)
                        .await
                        .map_err(|_| Failure(422, "catalog_query_invalid"))?;
                    check_runtime()?;
                    let result = adapter.managed_execute(query, parameters).await?;
                    check_runtime().map_err(ambiguous)?;
                    Ok(result)
                }
            }
        };
        perform.await.map_err(|failure| {
            // The executor only keeps a verdict; the code is the one line that explains it.
            eprintln!(
                "control-plane: graph {id} operation {operation} {action_name}: {} ({})",
                failure.1, failure.0
            );
            match failure.1 {
                "catalog_query_invalid" => crate::Error::Invalid,
                "graph_operation_cancelled" => crate::Error::Cancelled,
                _ => crate::Error::Unavailable,
            }
        })
    }
}

/// Hex, so the password can never begin with `-`: Neo4j's entrypoint passes it to
/// `neo4j-admin dbms set-initial-password` as a positional argument, and a leading
/// dash is read as an option, leaving the database on its default credentials.
fn encode_secret(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn valid_quotas(total: i64, owner: i64) -> bool {
    (1..=32).contains(&total) && (1..=total).contains(&owner)
}

#[cfg(test)]
mod secret_tests {
    use super::encode_secret;

    #[test]
    fn quota_configuration_is_bounded_and_supports_thirty_per_owner() {
        assert!(super::valid_quotas(32, 30));
        assert!(super::valid_quotas(32, 32));
        assert!(super::valid_quotas(4, 2));
        for (total, owner) in [(0, 0), (32, 0), (32, -1), (33, 30), (4, 30), (32, 33)] {
            assert!(!super::valid_quotas(total, owner));
        }
    }

    #[test]
    fn secrets_are_positional_safe_and_long() {
        for first in [0x00u8, 0x2d, 0x5f, 0xff] {
            let mut bytes = [0u8; 40];
            bytes[0] = first;
            let s = encode_secret(&bytes);
            assert_eq!(s.len(), 80);
            assert!(s.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(!s.starts_with('-') && !s.starts_with('_'));
        }
    }
}
