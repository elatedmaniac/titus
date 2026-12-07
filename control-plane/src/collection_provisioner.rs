//! Existing tenant leases and dashboard exchange, backed by the real tenants registry.
/// Workloads allowed on the grant-free collection lease route.
const LEASE_CLIENTS: &[&str] = &["docling-ingest"];
use crate::task_auth::{TaskAuth, bearer};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use broker_authn::runtime::Failure;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;
type Result<T> = std::result::Result<T, Failure>;
fn fail(_: impl std::fmt::Debug) -> Failure {
    Failure(503, "collection_authority_unavailable")
}
fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
pub struct Collections {
    db: Mutex<Connection>,
    client: reqwest::Client,
    key: String,
    /// Transition only: the static provisioner bearer, honoured while configured.
    service: crate::workload::Secret,
    owner: String,
    dashboard: String,
    collection: String,
    work: String,
    dimension: u64,
    limit: i64,
    gate: Semaphore,
    auth: TaskAuth,
}
impl Collections {
    pub fn open() -> Result<Arc<Self>> {
        let root = PathBuf::from(env("INGEST_DATA_DIR", "/data/docling"));
        // After offline adoption the tenant and managed-collection tables live in the
        // catalog registry, which becomes the single collection authority.
        let registry = root.join("graphs/registry.sqlite3");
        let adopted = registry.exists()
            && Connection::open_with_flags(
                &registry,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .and_then(|db| {
                db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='catalog_migrations') AND EXISTS(SELECT 1 FROM sqlite_master WHERE name='tenants')",
                    [],
                    |r| r.get::<_, bool>(0),
                )
            })
            .unwrap_or(false);
        let db = Connection::open_with_flags(
            if adopted {
                registry
            } else {
                root.join("tenants.sqlite3")
            },
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(fail)?;
        db.busy_timeout(Duration::from_secs(3)).map_err(fail)?;
        db.prepare("SELECT principal,uid,state FROM tenants LIMIT 0")
            .map_err(fail)?;
        db.execute(
            "CREATE TABLE IF NOT EXISTS managed_collections(name TEXT PRIMARY KEY)",
            [],
        )
        .map_err(fail)?;
        if env("INGEST_QDRANT_URL", "https://qdrant:6333") != "https://qdrant:6333" {
            return Err(Failure(503, "invalid_qdrant_destination"));
        }
        let certificate = reqwest::Certificate::from_pem(
            &std::fs::read(env("INGEST_QDRANT_CA_CERT", "/certs/ca.crt")).map_err(fail)?,
        )
        .map_err(fail)?;
        let client = reqwest::Client::builder()
            .add_root_certificate(certificate)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(fail)?;
        let key = env("INGEST_QDRANT_API_KEY", "");
        let service = crate::workload::Secret::env("INGEST_PROVISIONER_TOKEN", 32)
            .map_err(|_| Failure(503, "missing_collection_credentials"))?;
        if key.is_empty() {
            return Err(Failure(503, "missing_collection_credentials"));
        }
        let collection = env("INGEST_COLLECTION", "research-docs");
        let work = env("INGEST_WORK_COLLECTION", "work-items");
        for name in [&collection, &work] {
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                return Err(Failure(503, "invalid_collection_name"));
            }
        }
        let dimension = env("INGEST_EMBEDDING_DIM", "768").parse().map_err(fail)?;
        let limit = env("INGEST_PRIVATE_STORE_LIMIT", "32")
            .parse()
            .map_err(fail)?;
        if dimension == 0 || limit < 1 {
            return Err(Failure(503, "invalid_collection_limits"));
        }
        let auth = TaskAuth::new(
            &env("INGEST_AGENT_TOKEN_PUBLIC_KEY", ""),
            "/roster/principals".into(),
            env("AUTH_REVOCATIONS_FILE", "/roster/revocations.json").into(),
        )
        .map_err(fail)?;
        Ok(Arc::new(Self {
            db: Mutex::new(db),
            client,
            key,
            service,
            owner: env("INGEST_PUBLIC_CORPUS_OWNER", "").trim().to_lowercase(),
            dashboard: env("INGEST_DASHBOARD_OWNER", "").trim().to_lowercase(),
            collection,
            work,
            dimension,
            limit,
            gate: Semaphore::new(1),
            auth,
        }))
    }
    pub(crate) fn dimension(&self) -> u64 {
        self.dimension
    }
    /// Qdrant readiness (plain-text endpoint); no identifiers involved.
    pub(crate) async fn ready(&self) -> bool {
        self.client
            .get("https://qdrant:6333/readyz")
            .header("api-key", &self.key)
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }
    pub(crate) async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Option<Value>> {
        let mut request = self
            .client
            .request(method, format!("https://qdrant:6333{path}"))
            .header("api-key", &self.key);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request.send().await.map_err(fail)?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(Failure(503, "collection_request_failed"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(fail)? {
            if bytes.len() + chunk.len() > 1024 * 1024 {
                return Err(Failure(503, "collection_response_limit"));
            }
            bytes.extend(chunk);
        }
        broker_authn::strict::parse(&bytes).map(Some).map_err(fail)
    }
    async fn ensure(&self, name: &str) -> Result<()> {
        let path = format!("/collections/{name}");
        let known: bool = self
            .db
            .lock()
            .map_err(fail)?
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM managed_collections WHERE name=?)",
                [name],
                |r| r.get(0),
            )
            .map_err(fail)?;
        let mut info = self.call(reqwest::Method::GET, &path, None).await?;
        if info.is_none() {
            if known {
                return Err(Failure(410, "collection_requires_explicit_recovery"));
            }
            self.call(
                reqwest::Method::PUT,
                &path,
                Some(json!({"vectors":{"size":self.dimension,"distance":"Cosine"}})),
            )
            .await?
            .ok_or(Failure(503, "collection_create_failed"))?;
            info = self.call(reqwest::Method::GET, &path, None).await?;
        }
        self.db
            .lock()
            .map_err(fail)?
            .execute(
                "INSERT OR IGNORE INTO managed_collections VALUES (?)",
                [name],
            )
            .map_err(fail)?;
        let info = info.ok_or(Failure(503, "collection_unavailable"))?;
        if info["result"]["config"]["params"]["vectors"]["size"] != self.dimension {
            return Err(Failure(503, "embedding_dimension_mismatch"));
        }
        for field in ["doc_id", "ingest_run"] {
            self.call(
                reqwest::Method::PUT,
                &format!("{path}/index?wait=true"),
                Some(json!({"field_name":field,"field_schema":"keyword"})),
            )
            .await?
            .ok_or(Failure(503, "index_create_failed"))?;
        }
        Ok(())
    }
    fn tenant(&self, principal: &str) -> Result<String> {
        let mut db = self.db.lock().map_err(fail)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(fail)?;
        let uid = tx
            .query_row(
                "SELECT uid FROM tenants WHERE principal=?",
                [principal],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(fail)?;
        let uid = if let Some(uid) = uid {
            uid
        } else {
            let count: i64 = tx
                .query_row("SELECT count(*) FROM tenants", [], |r| r.get(0))
                .map_err(fail)?;
            if count >= self.limit {
                return Err(Failure(503, "private_workspace_capacity"));
            }
            let uid = uuid::Uuid::new_v4().simple().to_string();
            tx.execute(
                "INSERT INTO tenants VALUES (?,?,'pending')",
                params![principal, uid],
            )
            .map_err(fail)?;
            uid
        };
        if uid.len() != 32 || !uid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Failure(503, "invalid_tenant_registry"));
        }
        tx.commit().map_err(fail)?;
        Ok(uid)
    }
    fn sign(&self, claims: Value) -> Result<String> {
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            // An empty key is refused here rather than signing with it.
            &EncodingKey::from_secret(self.key.as_bytes()).map_err(fail)?,
        )
        .map_err(fail)
    }
}
#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Scope {
    Public,
    Private,
    Service,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    #[serde(default)]
    principal: String,
    scope: Scope,
    #[serde(default)]
    write: bool,
}
async fn lease(
    State(s): State<Arc<Collections>>,
    h: HeaderMap,
    Json(body): Json<Lease>,
) -> Result<Json<Value>> {
    crate::workload::authenticate(
        &h,
        "authorization",
        true,
        s.auth.workload_keys(),
        "rag-provisioner",
        // The lease route carries no task grant, so only its one real caller may use it.
        LEASE_CLIENTS,
        &[(&s.service, crate::workload::Verifier::CollectionProvisioner)],
    )
    .map_err(|_| Failure(401, "service_credential_required"))?;
    let principal = body.principal.trim().to_lowercase();
    if body.scope != Scope::Service && (!principal.contains('@') || principal.len() > 254) {
        return Err(Failure(400, "verified_principal_required"));
    }
    if body.write
        && (body.scope == Scope::Service || body.scope == Scope::Public && principal != s.owner)
    {
        return Err(Failure(403, "collection_write_refused"));
    }
    let _gate = s
        .gate
        .try_acquire()
        .map_err(|_| Failure(429, "lease_busy"))?;
    let uid = if body.scope == Scope::Private {
        Some(s.tenant(&principal)?)
    } else {
        None
    };
    let name = uid
        .as_ref()
        .map(|id| format!("private_{id}"))
        .unwrap_or_else(|| s.collection.clone());
    let outcome = async {
        s.ensure(&name).await?;
        if body.scope == Scope::Service {
            s.ensure(&s.work).await?;
        }
        Ok(())
    }
    .await;
    if let Some(uid) = &uid {
        s.db.lock()
            .map_err(fail)?
            .execute(
                "UPDATE tenants SET state=? WHERE uid=?",
                params![if outcome.is_ok() { "ready" } else { "failed" }, uid],
            )
            .map_err(fail)?;
    }
    outcome?;
    let mut access = vec![json!({"collection":name,"access":if body.write{"rw"}else{"r"}})];
    if body.scope == Scope::Private {
        access.push(json!({"collection":s.collection,"access":"r"}));
    }
    if body.scope == Scope::Service {
        access.push(json!({"collection":s.work,"access":"rw"}));
    }
    let expires = jsonwebtoken::get_current_timestamp() + 120;
    Ok(Json(
        json!({"uid":uid,"collection":name,"expires":expires,"token":s.sign(json!({"exp":expires,"access":access}))?}),
    ))
}
async fn dashboard(State(s): State<Arc<Collections>>, h: HeaderMap) -> Result<Response> {
    if s.dashboard.is_empty() {
        return Err(Failure(503, "dashboard_not_configured"));
    }
    let token = bearer(&h).map_err(|_| Failure(401, "dashboard_grant_required"))?;
    let c = s
        .auth
        .signed(token, "qdrant-dashboard-grant+jwt", "qdrant-dashboard")
        .map_err(|_| Failure(401, "invalid_dashboard_grant"))?;
    let issued = c["iat"]
        .as_u64()
        .ok_or(Failure(401, "invalid_dashboard_grant"))?;
    let expires = c["exp"]
        .as_u64()
        .ok_or(Failure(401, "invalid_dashboard_grant"))?;
    let admitted = c
        .get("access_iat")
        .unwrap_or(&c["iat"])
        .as_u64()
        .and_then(|v| v.checked_mul(1_000_000_000))
        .ok_or(Failure(401, "invalid_dashboard_grant"))?;
    if c["sub"] != s.dashboard || expires <= issued || expires - issued > 30 {
        return Err(Failure(401, "invalid_dashboard_grant"));
    }
    s.auth
        .current(&s.dashboard, admitted)
        .map_err(|_| Failure(401, "dashboard_revoked"))?;
    Ok((
        StatusCode::NO_CONTENT,
        [
            (
                "X-Qdrant-Token",
                s.sign(json!({"exp":expires,"access":"m"}))?,
            ),
            ("Cache-Control", "no-store".into()),
        ],
    )
        .into_response())
}
async fn metrics(State(s): State<Arc<Collections>>) -> Result<Response> {
    let mut response = s
        .client
        .get("https://qdrant:6333/metrics")
        .header("api-key", &s.key)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(fail)?
        .error_for_status()
        .map_err(fail)?;
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(fail)? {
        if data.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(Failure(503, "metrics_limit"));
        }
        data.extend(chunk);
    }
    Ok(([("content-type", "text/plain; version=0.0.4")], data).into_response())
}
pub fn router(s: Arc<Collections>) -> Router {
    Router::new()
        .route("/lease", post(lease))
        .route("/dashboard-lease", post(dashboard))
        .route("/metrics", get(metrics))
        .with_state(s)
        .layer(DefaultBodyLimit::max(4096))
}
