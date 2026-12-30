//! Transport adapters must verify a control-plane audience and current caller status.
use crate::{Command, Error, Kind, Principal, Provision, Role, Store};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

/// Implementations own token signature/audience validation and live revocation checks.
/// They must reject identities asserted in caller-controlled headers or JSON.
pub trait Authenticator: Send + Sync {
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> Pin<Box<dyn Future<Output = crate::Result<Authorization>> + Send + 'a>>;
    /// Resolve a grant target to its verified global tier; unlinked principals are refused.
    fn target<'a>(
        &'a self,
        _principal: Uuid,
    ) -> Pin<Box<dyn Future<Output = crate::Result<String>> + Send + 'a>> {
        Box::pin(async { Err(Error::Denied) })
    }
}
/// Verified delegation; resource scope is never inferred from request JSON.
pub struct Authorization {
    pub principal: Principal,
    pub task_id: Uuid,
    pub resource: String,
    pub operations: Vec<String>,
    /// `{id, tool, bind}` when a human approved this exact call (persisted manifest).
    pub approval: Option<Value>,
}
/// An approval must name this effect's tool, and every field it pins must be
/// present and agree with what this request would do.
pub fn bound(
    approval: Option<&Value>,
    tool: &str,
    observed: &[(&str, Value)],
) -> crate::Result<()> {
    let Some(approval) = approval else {
        return Ok(());
    };
    if approval["tool"] != tool {
        crate::metrics::approval(crate::approvals::Event::Refused);
        return Err(Error::Denied);
    }
    let bind = approval["bind"].as_object().ok_or(Error::Denied)?;
    if bind.is_empty() {
        crate::metrics::approval(crate::approvals::Event::Refused);
        return Err(Error::Denied);
    }
    for (field, pinned) in bind {
        let Some((_, value)) = observed.iter().find(|(name, _)| *name == field.as_str()) else {
            crate::metrics::approval(crate::approvals::Event::Refused);
            return Err(Error::Denied);
        };
        if value != pinned {
            crate::metrics::approval(crate::approvals::Event::Refused);
            return Err(Error::Denied);
        }
    }
    Ok(())
}
/// The operations a human approval can be spent on; every handler behind one
/// binds the approval. Any other handler refuses a grant that carries one.
const APPROVED_OPERATIONS: [&str; 5] = [
    "resources.create",
    "graph.create",
    "graph.mutate",
    "resources.recover",
    "graph.recover",
];
pub fn spendable(approval: Option<&Value>, operation: &str) -> crate::Result<()> {
    if approval.is_some() && !APPROVED_OPERATIONS.contains(&operation) {
        crate::metrics::approval(crate::approvals::Event::Refused);
        return Err(Error::Denied);
    }
    Ok(())
}
impl Authorization {
    fn require(&self, operation: &str, resource: &str) -> crate::Result<()> {
        if self.resource != resource || !self.operations.iter().any(|item| item == operation) {
            return Err(Error::Denied);
        }
        spendable(self.approval.as_ref(), operation)
    }
    pub(crate) fn collection(&self, operation: &str) -> crate::Result<()> {
        self.require(operation, &format!("resources:{}", self.principal.id))
    }
    pub(crate) fn resource(&self, operation: &str, resource: Uuid) -> crate::Result<()> {
        self.require(operation, &format!("resource:{resource}"))
    }
}
#[derive(Clone)]
pub struct Api {
    store: Arc<Mutex<Store>>,
    authentication: Arc<dyn Authenticator>,
    supported: Arc<Vec<Kind>>,
    sharing: bool,
    reader: Option<Arc<dyn crate::reads::Reader>>,
    wakeup: Arc<tokio::sync::Notify>,
    completed: tokio::sync::broadcast::Sender<Uuid>,
    adapters: Arc<std::collections::HashMap<Kind, Arc<dyn crate::execution::ResourceAdapter>>>,
    readiness: Arc<tokio::sync::Mutex<Option<(std::time::Instant, Value)>>>,
    imports: Option<Arc<crate::imports::Imports>>,
}
impl Api {
    /// Advertise only resource kinds for which an executor has been installed.
    pub fn new(store: Store, authentication: Arc<dyn Authenticator>, supported: Vec<Kind>) -> Self {
        Self {
            store: Arc::new(Mutex::new(store)),
            authentication,
            supported: Arc::new(supported),
            sharing: false,
            reader: None,
            wakeup: Arc::new(tokio::sync::Notify::new()),
            completed: tokio::sync::broadcast::channel(128).0,
            adapters: Arc::new(std::collections::HashMap::new()),
            readiness: Arc::new(tokio::sync::Mutex::new(None)),
            imports: None,
        }
    }
    pub(crate) fn shared(
        store: Arc<Mutex<Store>>,
        authentication: Arc<dyn Authenticator>,
        supported: Vec<Kind>,
        sharing: bool,
        wakeup: Arc<tokio::sync::Notify>,
        completed: tokio::sync::broadcast::Sender<Uuid>,
    ) -> Self {
        Self {
            store,
            authentication,
            supported: Arc::new(supported),
            sharing,
            reader: None,
            wakeup,
            completed,
            adapters: Arc::new(std::collections::HashMap::new()),
            readiness: Arc::new(tokio::sync::Mutex::new(None)),
            imports: None,
        }
    }
    /// Serve import plan routes; execution still runs through the dispatcher.
    pub fn with_imports(mut self, imports: Arc<crate::imports::Imports>) -> Self {
        self.imports = Some(imports);
        self
    }
    pub fn with_reader(mut self, reader: Arc<dyn crate::reads::Reader>) -> Self {
        self.reader = Some(reader);
        self
    }
    /// Enable reader/writer grant creation (gated in deployments by `CONTROL_RESOURCE_SHARING`).
    pub fn with_sharing(mut self) -> Self {
        self.sharing = true;
        self
    }
    pub fn with_adapters(
        mut self,
        adapters: std::collections::HashMap<Kind, Arc<dyn crate::execution::ResourceAdapter>>,
    ) -> Self {
        self.adapters = Arc::new(adapters);
        self
    }
    async fn principal(&self, headers: &HeaderMap) -> crate::Result<Authorization> {
        crate::task_auth::bearer(headers)?;
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.authentication.authenticate(headers),
        )
        .await
        .map_err(|_| Error::Unavailable)?
    }
    async fn with_store<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Store) -> crate::Result<T> + Send + 'static,
    ) -> crate::Result<T> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            f(&mut *store.lock().map_err(|_| Error::Unavailable)?)
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Denied => {
                crate::metrics::count(crate::metrics::Count::AuthorizationFailures);
                (StatusCode::FORBIDDEN, "access_denied")
            }
            Self::Missing => (StatusCode::NOT_FOUND, "not_found"),
            Self::Conflict => (StatusCode::CONFLICT, "conflict"),
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            Self::Busy => (StatusCode::TOO_MANY_REQUESTS, "read_capacity_exhausted"),
            Self::Cancelled => (StatusCode::CONFLICT, "cancelled"),
        };
        (
            status,
            [("Cache-Control", "no-store")],
            Json(json!({"error":code})),
        )
            .into_response()
    }
}
fn id(s: &str) -> crate::Result<Uuid> {
    Uuid::parse_str(s).map_err(|_| Error::Invalid)
}
fn header_uuid(headers: &HeaderMap, name: &str) -> crate::Result<Uuid> {
    if headers.get_all(name).iter().count() != 1 {
        return Err(Error::Invalid);
    }
    id(headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::Invalid)?)
}
fn revision(headers: &HeaderMap) -> crate::Result<i64> {
    if headers.get_all("if-match").iter().count() != 1 {
        return Err(Error::Invalid);
    }
    headers
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix('"'))
        .and_then(|v| v.strip_suffix('"'))
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .ok_or(Error::Invalid)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<String>,
    limit: Option<usize>,
}
async fn list(
    State(api): State<Api>,
    headers: HeaderMap,
    Query(page): Query<Page>,
) -> crate::Result<Json<Value>> {
    let authorization = api.principal(&headers).await?;
    authorization.collection("resources.list")?;
    let p = authorization.principal;
    let after = page.after.as_deref().map(id).transpose()?;
    Ok(Json(
        json!({"resources":api.with_store(move |s|s.list(&p,after,page.limit.unwrap_or(50))).await?}),
    ))
}
async fn resource(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(resource): Path<String>,
) -> crate::Result<Json<crate::Resource>> {
    let authorization = api.principal(&headers).await?;
    let resource = id(&resource)?;
    authorization.resource("resources.inspect", resource)?;
    let p = authorization.principal;
    Ok(Json(api.with_store(move |s| s.get(&p, resource)).await?))
}
async fn provision(
    State(api): State<Api>,
    headers: HeaderMap,
    Json(spec): Json<Provision>,
) -> crate::Result<impl IntoResponse> {
    let authorization = api.principal(&headers).await?;
    authorization.collection("resources.create")?;
    if authorization.approval.is_some() {
        if spec.kind != Kind::Graph {
            return Err(Error::Denied);
        }
        bound(
            authorization.approval.as_ref(),
            "graph_create",
            &[("name", spec.name.clone().into())],
        )?;
    }
    let key = header_uuid(&headers, "idempotency-key")?;
    if !api.supported.contains(&spec.kind) {
        return Err(Error::Unavailable);
    }
    let (resource, operation) = api
        .with_store(move |s| s.provision_authorized(&authorization, key, spec))
        .await?;
    api.wakeup.notify_one();
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"resource":resource,"operation":operation})),
    ))
}
async fn read(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(resource): Path<String>,
    Json(command): Json<Command>,
) -> crate::Result<Json<Value>> {
    let auth = api.principal(&headers).await?;
    let resource = id(&resource)?;
    auth.resource(command.operation(), resource)?;
    Ok(Json(
        api.reader
            .as_ref()
            .ok_or(Error::Unavailable)?
            .read(headers, resource, command)
            .await?,
    ))
}
async fn submit(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(resource): Path<String>,
    Json(command): Json<Command>,
) -> crate::Result<impl IntoResponse> {
    let authorization = api.principal(&headers).await?;
    let resource = id(&resource)?;
    authorization.resource(command.operation(), resource)?;
    let target = ("resource_id", Value::from(resource.to_string()));
    match &command {
        Command::GraphMutate { cypher, parameters } => bound(
            authorization.approval.as_ref(),
            "graph_write",
            &[
                target,
                ("cypher", cypher.clone().into()),
                ("parameters", parameters.clone()),
            ],
        )?,
        Command::Recover => bound(authorization.approval.as_ref(), "graph_recover", &[target])?,
        // An approval is spent only on the effect it names.
        _ if authorization.approval.is_some() => return Err(Error::Denied),
        _ => {}
    }
    let key = header_uuid(&headers, "idempotency-key")?;
    let supported = api.supported.clone();
    let caller = authorization.principal.clone();
    let submitted_action = command.operation();
    let mut operation = api
        .with_store(move |s| {
            if !supported.contains(&s.get(&authorization.principal, resource)?.kind) {
                return Err(Error::Unavailable);
            }
            s.submit_authorized(&authorization, resource, key, command)
        })
        .await?;
    api.wakeup.notify_one();
    let operation_id = id(&operation.id)?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut completed = api.completed.subscribe();
    while operation.state == "requested" || operation.state == "running" {
        let caller = caller.clone();
        operation = api
            .with_store(move |s| s.operation(&caller, operation_id))
            .await?;
        if operation.state != "requested" && operation.state != "running" {
            break;
        }
        loop {
            match tokio::time::timeout_at(deadline, completed.recv()).await {
                Ok(Ok(id)) if id != operation_id => continue,
                Ok(Ok(_)) | Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => break,
                _ => break,
            }
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
    }
    // A result must not escape after the caller was revoked during the wait.
    let fresh = api.principal(&headers).await?;
    fresh.resource(submitted_action, resource)?;
    let caller = fresh.principal;
    operation = api
        .with_store(move |s| s.operation(&caller, operation_id))
        .await?;
    Ok((StatusCode::ACCEPTED, Json(operation)))
}
async fn list_operations(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(resource): Path<String>,
) -> crate::Result<Json<Value>> {
    let authorization = api.principal(&headers).await?;
    let resource = id(&resource)?;
    authorization.resource("operations.inspect", resource)?;
    let p = authorization.principal;
    Ok(Json(json!({
        "operations": api.with_store(move |s| s.operations(&p, resource)).await?
    })))
}
async fn operation(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(operation): Path<String>,
) -> crate::Result<Json<crate::Operation>> {
    let authorization = api.principal(&headers).await?;
    let operation = id(&operation)?;
    Ok(Json(
        api.with_store(move |s| {
            let op = s.operation(&authorization.principal, operation)?;
            authorization.resource("operations.inspect", id(&op.resource_id)?)?;
            Ok(op)
        })
        .await?,
    ))
}
async fn cancel(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(operation): Path<String>,
) -> crate::Result<Json<crate::Operation>> {
    let authorization = api.principal(&headers).await?;
    let operation = id(&operation)?;
    Ok(Json(
        api.with_store(move |s| {
            let op = s.operation(&authorization.principal, operation)?;
            authorization.resource("operations.cancel", id(&op.resource_id)?)?;
            s.cancel(&authorization.principal, operation)
        })
        .await?,
    ))
}
async fn permissions(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(resource): Path<String>,
) -> crate::Result<Json<Value>> {
    let authorization = api.principal(&headers).await?;
    let resource = id(&resource)?;
    authorization.resource("permissions.list", resource)?;
    let p = authorization.principal;
    Ok(Json(
        json!({"permissions":api.with_store(move |s|s.permissions(&p,resource)).await?}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    role: Role,
}
async fn grant(
    State(api): State<Api>,
    headers: HeaderMap,
    Path((resource, target)): Path<(String, String)>,
    Json(grant): Json<Grant>,
) -> crate::Result<Json<crate::Resource>> {
    let authorization = api.principal(&headers).await?;
    let resource = id(&resource)?;
    let target = id(&target)?;
    authorization.resource("permissions.update", resource)?;
    let p = authorization.principal;
    let revision = revision(&headers)?;
    if !api.sharing {
        return Err(Error::Unavailable);
    }
    let caller = p.clone();
    api.with_store(move |s| s.permissions(&caller, resource).map(|_| ()))
        .await?;
    let tier = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        api.authentication.target(target),
    )
    .await
    .map_err(|_| Error::Unavailable)??;
    // The target's global tier bounds the role before anything is recorded.
    if !grant.role.within_tier(&tier) {
        return Err(Error::Denied);
    }
    Ok(Json(
        api.with_store(move |s| s.grant(&p, resource, target, grant.role, revision, &tier))
            .await?,
    ))
}
/// Per-capability readiness: installed adapter kinds and backend reachability, cached briefly.
/// Unauthenticated-safe: fixed keys, booleans, no identifiers.
async fn readyz(State(api): State<Api>) -> Response {
    let mut cache = api.readiness.lock().await;
    if let Some((at, value)) = cache.as_ref()
        && at.elapsed() < std::time::Duration::from_secs(5)
    {
        // A cached answer keeps its verdict: degraded stays 503 for the cache window.
        let status = if value["status"] == "ok" {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return (status, Json(value.clone())).into_response();
    }
    let mut capabilities = serde_json::Map::new();
    // No installed adapter means the resource capability is not ready to serve anything.
    let mut all = !api.adapters.is_empty();
    for kind in [
        Kind::Graph,
        Kind::Collection,
        Kind::Database,
        Kind::Session,
        Kind::Model,
    ] {
        let key = serde_json::to_value(kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let ready = match api.adapters.get(&kind) {
            Some(adapter) => {
                let ok = tokio::time::timeout(std::time::Duration::from_secs(3), adapter.probe())
                    .await
                    .unwrap_or(false);
                if !ok {
                    crate::metrics::count(crate::metrics::Count::ReadinessProbesFailed);
                }
                all &= ok;
                json!({"installed":true,"ready":ok})
            }
            None => json!({"installed":false,"ready":false}),
        };
        capabilities.insert(key, ready);
    }
    let orphaned = api.with_store(|s| s.orphaned()).await.unwrap_or(0);
    crate::metrics::set_orphaned(orphaned);
    let value = json!({"status":if all {"ok"} else {"degraded"},"capabilities":capabilities,"sharing":api.sharing,"orphaned_resources":orphaned});
    *cache = Some((std::time::Instant::now(), value.clone()));
    let status = if all {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(value)).into_response()
}
async fn revoke(
    State(api): State<Api>,
    headers: HeaderMap,
    Path((resource, target)): Path<(String, String)>,
) -> crate::Result<Json<crate::Resource>> {
    let authorization = api.principal(&headers).await?;
    let resource = id(&resource)?;
    let target = id(&target)?;
    authorization.resource("permissions.update", resource)?;
    let p = authorization.principal;
    let revision = revision(&headers)?;
    Ok(Json(
        api.with_store(move |s| s.permission(&p, resource, target, None, revision))
            .await?,
    ))
}
// ── Approved dataset imports ─────────────────────────────────────────────────

async fn import_plan(
    State(api): State<Api>,
    headers: HeaderMap,
    Json(request): Json<crate::imports::PlanRequest>,
) -> crate::Result<impl IntoResponse> {
    let authorization = api.principal(&headers).await?;
    let destination = id(&request.destination)?;
    authorization.resource("import.plan", destination)?;
    let imports = api.imports.clone().ok_or(Error::Unavailable)?;
    let principal = authorization.principal.clone();
    // Hashing and pre-scanning sources is file work: off the async executor.
    let (plan, digest) = tokio::task::spawn_blocking(move || imports.plan(&principal, request))
        .await
        .map_err(|_| Error::Unavailable)??;
    let p = authorization.principal;
    let status = api.with_store(move |s| s.import_status(&p, plan)).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id":plan.to_string(),"digest":digest,"status":status})),
    ))
}
async fn import_destination(api: &Api, plan: Uuid) -> crate::Result<Uuid> {
    let destination: String = api.with_store(move |s| s.import_destination(plan)).await?;
    id(&destination)
}
async fn import_list(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(resource): Path<String>,
) -> crate::Result<Json<Value>> {
    let authorization = api.principal(&headers).await?;
    let resource = id(&resource)?;
    authorization.resource("import.inspect", resource)?;
    let p = authorization.principal;
    Ok(Json(json!({
        "plans": api.with_store(move |s| s.import_plans(&p, resource)).await?
    })))
}
async fn import_status(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(plan): Path<String>,
) -> crate::Result<Json<Value>> {
    let authorization = api.principal(&headers).await?;
    let plan = id(&plan)?;
    let destination = import_destination(&api, plan).await?;
    authorization.resource("import.inspect", destination)?;
    let p = authorization.principal;
    Ok(Json(
        api.with_store(move |s| s.import_status(&p, plan)).await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportApproval {
    digest: String,
    destination_revision: i64,
}
async fn import_approve(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(plan): Path<String>,
    Json(approval): Json<ImportApproval>,
) -> crate::Result<Json<Value>> {
    let authorization = api.principal(&headers).await?;
    let plan = id(&plan)?;
    let destination = import_destination(&api, plan).await?;
    authorization.resource("import.approve", destination)?;
    if approval.digest.len() != 64
        || !approval.digest.bytes().all(|b| b.is_ascii_hexdigit())
        || approval.destination_revision < 1
    {
        return Err(Error::Invalid);
    }
    let p = authorization.principal;
    Ok(Json(
        api.with_store(move |s| {
            s.import_plan_approve(&p, plan, &approval.digest, approval.destination_revision)
        })
        .await?,
    ))
}
async fn import_execute(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(plan): Path<String>,
) -> crate::Result<impl IntoResponse> {
    let authorization = api.principal(&headers).await?;
    let plan = id(&plan)?;
    let key = header_uuid(&headers, "idempotency-key")?;
    if api.imports.is_none() {
        return Err(Error::Unavailable);
    }
    let operation = api
        .with_store(move |s| s.import_plan_execute(&authorization, plan, key))
        .await?;
    api.wakeup.notify_one();
    Ok((StatusCode::ACCEPTED, Json(operation)))
}
async fn import_cancel(
    State(api): State<Api>,
    headers: HeaderMap,
    Path(plan): Path<String>,
) -> crate::Result<Json<crate::Operation>> {
    let authorization = api.principal(&headers).await?;
    let plan = id(&plan)?;
    let destination = import_destination(&api, plan).await?;
    authorization.resource("operations.cancel", destination)?;
    let p = authorization.principal;
    Ok(Json(
        api.with_store(move |s| {
            let operation = s.import_latest_operation(plan)?.ok_or(Error::Conflict)?;
            s.cancel(&p, operation)
        })
        .await?,
    ))
}
async fn metrics(State(api): State<Api>, headers: HeaderMap) -> crate::Result<Json<Value>> {
    let auth = api.principal(&headers).await?;
    auth.collection("resources.list")?;
    if auth.principal.tier != "admin" {
        return Err(Error::Denied);
    }
    Ok(Json(crate::metrics::snapshot()))
}
pub fn router(api: Api) -> Router {
    let budget = Arc::new(tokio::sync::Semaphore::new(32));
    Router::new()
        .route("/v1/resources", get(list).post(provision))
        .route("/v1/diagnostics/timings", get(metrics))
        .route("/v1/readyz", get(readyz))
        .route("/v1/resources/{id}", get(resource))
        .route(
            "/v1/resources/{id}/operations",
            get(list_operations)
                .post(submit)
                .layer(DefaultBodyLimit::max(crate::ARGUMENT_LIMIT + 4096)),
        )
        .route("/v1/resources/{id}/read", post(read))
        .route(
            "/v1/imports/plans",
            post(import_plan).layer(DefaultBodyLimit::max(crate::ARGUMENT_LIMIT + 4096)),
        )
        .route("/v1/resources/{id}/imports", get(import_list))
        .route("/v1/imports/plans/{id}", get(import_status))
        .route("/v1/imports/plans/{id}/approve", post(import_approve))
        .route("/v1/imports/plans/{id}/execute", post(import_execute))
        .route("/v1/imports/plans/{id}/cancel", post(import_cancel))
        .route("/v1/operations/{id}", get(operation))
        .route("/v1/operations/{id}/cancel", post(cancel))
        .route("/v1/resources/{id}/permissions", get(permissions))
        .route(
            "/v1/resources/{id}/permissions/{principal}",
            put(grant).delete(revoke),
        )
        .layer(DefaultBodyLimit::max(128 * 1024))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                response.headers_mut().insert(
                    "cache-control",
                    axum::http::HeaderValue::from_static("no-store"),
                );
                response
            },
        ))
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let budget = budget.clone();
                async move {
                    let Ok(_permit) = budget.try_acquire_owned() else {
                        return Error::Unavailable.into_response();
                    };
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(15),
                        next.run(request),
                    )
                    .await
                    {
                        Ok(response) => response,
                        Err(_) => Error::Unavailable.into_response(),
                    }
                }
            },
        ))
        .with_state(api)
}
