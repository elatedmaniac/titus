//! `/v1/tickets` routes on the catalog listener. See docs/work-items-api.md.
use super::store::{
    Actor, CheckpointRequest, CloseRequest, OpenRequest, Outcome, PatchRequest, ProposalRequest,
    WorkError, WorkResult, WorkStore,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

pub const READ: &str = "ticket.read";
pub const WRITE: &str = "ticket.write";
pub const CLOSE: &str = "ticket.close";
pub const RESOURCE: &str = "ticket:public";

/// A verified caller. `tier` comes from the live identity database.
#[derive(Clone, Debug)]
pub struct Caller {
    pub principal: String,
    pub alias: String,
    pub tier: String,
    pub task_id: String,
    pub workload: String,
    pub operations: Vec<String>,
    /// `{id, tool, bind}` when a human approved this exact call.
    pub approval: Option<serde_json::Value>,
}

pub trait WorkAuthenticator: Send + Sync {
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> Pin<Box<dyn Future<Output = crate::Result<Caller>> + Send + 'a>>;
}

impl WorkAuthenticator for Arc<crate::resource_auth::ResourceAuth> {
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> Pin<Box<dyn Future<Output = crate::Result<Caller>> + Send + 'a>> {
        let authority = self.clone();
        let headers = headers.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || authority.verify_ticket(&headers))
                .await
                .map_err(|_| crate::Error::Unavailable)?
        })
    }
}

/// Authenticates the workload-only feed: returns the calling workload's name.
pub trait FeedAuthenticator: Send + Sync {
    fn authenticate(&self, headers: &HeaderMap) -> crate::Result<String>;
}

/// The production feed check: one `X-Service-Token` workload token for audience
/// `control-plane` whose subject is in the route table's `TICKET_FEED` entry. A task
/// grant alone is not enough, and no static secret is accepted.
pub struct WorkloadFeedAuth {
    /// Fixed verification keys (tests); `None` reads the live signer set per call so
    /// key rotation is honoured.
    keys: Option<Value>,
}
impl WorkloadFeedAuth {
    pub fn from_environment() -> Self {
        Self { keys: None }
    }
    pub fn with_keys(keys: Value) -> Self {
        Self { keys: Some(keys) }
    }
}
impl FeedAuthenticator for WorkloadFeedAuth {
    fn authenticate(&self, headers: &HeaderMap) -> crate::Result<String> {
        let keys = self
            .keys
            .clone()
            .unwrap_or_else(|| crate::workload::verification_keys(None));
        match crate::workload::authenticate(
            headers,
            "x-service-token",
            false,
            &keys,
            "control-plane",
            crate::workload::route_clients(crate::workload::TICKET_FEED),
            &[],
        )? {
            crate::workload::Caller::Workload(sub) => Ok(sub),
            crate::workload::Caller::Static(_) => Err(crate::Error::Denied),
        }
    }
}

#[derive(Clone)]
pub struct WorkApi {
    store: Arc<Mutex<WorkStore>>,
    auth: Arc<dyn WorkAuthenticator>,
    feed: Option<Arc<dyn FeedAuthenticator>>,
    anchors: Option<Arc<super::anchor::Anchors>>,
    turns: Option<Arc<Mutex<super::turns::TurnStore>>>,
    goals_enabled: bool,
}

pub enum Failure {
    Work(WorkError),
    Auth(crate::Error),
}
impl From<WorkError> for Failure {
    fn from(e: WorkError) -> Self {
        Failure::Work(e)
    }
}
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let (status, body) = match self {
            Failure::Work(WorkError::NotFound(d)) => (StatusCode::NOT_FOUND, json!({"detail": d})),
            Failure::Work(WorkError::Forbidden(d)) => (StatusCode::FORBIDDEN, json!({"detail": d})),
            Failure::Work(WorkError::Conflict { detail, existing }) => {
                let mut body = json!({"detail": detail});
                if let Some(id) = existing {
                    body["existing"] = json!(id);
                }
                (StatusCode::CONFLICT, body)
            }
            Failure::Work(WorkError::Invalid(d)) => {
                (StatusCode::UNPROCESSABLE_ENTITY, json!({"detail": d}))
            }
            Failure::Work(WorkError::Unavailable) | Failure::Auth(crate::Error::Unavailable) => (
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"detail": "the work store is unavailable"}),
            ),
            Failure::Auth(crate::Error::Busy) => (
                StatusCode::TOO_MANY_REQUESTS,
                json!({"detail": "busy; retry shortly"}),
            ),
            Failure::Auth(crate::Error::Invalid) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"detail": "invalid request"}),
            ),
            Failure::Auth(_) => {
                crate::metrics::count(crate::metrics::Count::AuthorizationFailures);
                (StatusCode::FORBIDDEN, json!({"detail": "access denied"}))
            }
        };
        (status, Json(body)).into_response()
    }
}

type Reply = std::result::Result<Response, Failure>;

impl WorkApi {
    pub fn new(store: WorkStore, auth: Arc<dyn WorkAuthenticator>) -> Self {
        Self {
            store: Arc::new(Mutex::new(store)),
            auth,
            feed: None,
            anchors: None,
            turns: None,
            goals_enabled: false,
        }
    }

    /// Serve `/v1/tickets/{ref}/turns`. Without a turn store those routes answer 503.
    pub fn with_turns(mut self, turns: super::turns::TurnStore) -> Self {
        self.turns = Some(Arc::new(Mutex::new(turns)));
        self
    }

    /// Run blocking turn-store work off the async runtime.
    async fn with_turn_store<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut super::turns::TurnStore) -> WorkResult<T> + Send + 'static,
    ) -> Result<T, Failure> {
        let turns = self
            .turns
            .clone()
            .ok_or(Failure::Work(WorkError::Unavailable))?;
        tokio::task::spawn_blocking(move || {
            let mut guard = turns.lock().map_err(|_| WorkError::Unavailable)?;
            f(&mut guard)
        })
        .await
        .map_err(|_| Failure::Work(WorkError::Unavailable))?
        .map_err(Failure::Work)
    }

    /// Serve `GET /v1/tickets/feed` to callers this authenticator admits. Without one,
    /// the feed refuses everyone.
    pub fn with_feed(mut self, feed: Arc<dyn FeedAuthenticator>) -> Self {
        self.feed = Some(feed);
        self
    }

    pub fn with_goals(mut self, enabled: bool) -> Self {
        self.goals_enabled = enabled;
        self
    }

    /// Check (and, through `upkeep`, write) chain anchors in the catalog audit table.
    pub fn with_anchors(mut self, anchors: super::anchor::Anchors) -> Self {
        self.anchors = Some(Arc::new(anchors));
        self
    }

    /// The background task that anchors the chain hourly and at shutdown, and
    /// refreshes the dashboard gauges every five minutes.
    pub fn upkeep(&self) -> Upkeep {
        Upkeep {
            store: self.store.clone(),
            anchors: self.anchors.clone(),
            notifier: if self.goals_enabled {
                crate::notify::from_environment()
            } else {
                None
            },
        }
    }

    /// The caller of a route that names a ticket, once that ticket is one they may see:
    /// their own, or any for an admin. Another person's ticket answers as a missing one.
    async fn caller_of(
        &self,
        headers: &HeaderMap,
        operation: &str,
        reference: &str,
    ) -> Result<Caller, Failure> {
        let caller = self.caller(headers, operation).await?;
        let (scope, reference) = (scope(&caller), reference.to_owned());
        self.with_store(move |s| s.item_for(&scope, &reference).map(|_| ()))
            .await?;
        Ok(caller)
    }

    async fn caller(&self, headers: &HeaderMap, operation: &str) -> Result<Caller, Failure> {
        let caller = self
            .auth
            .authenticate(headers)
            .await
            .map_err(Failure::Auth)?;
        if !caller.operations.iter().any(|o| o == operation) {
            return Err(Failure::Auth(crate::Error::Denied));
        }
        // An approval is spent only on the close it names; no other route accepts one.
        if caller.approval.is_some() && operation != CLOSE {
            crate::metrics::approval(crate::approvals::Event::Refused);
            return Err(Failure::Auth(crate::Error::Denied));
        }
        // Writing is for operators and admins; readers hold ticket.read only, but the
        // tier is checked here too so a mis-minted grant cannot write.
        if operation != READ && !["operator", "admin"].contains(&caller.tier.as_str()) {
            return Err(Failure::Auth(crate::Error::Denied));
        }
        Ok(caller)
    }

    /// Run blocking store work off the async runtime.
    async fn with_store<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut WorkStore) -> WorkResult<T> + Send + 'static,
    ) -> Result<T, Failure> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = store.lock().map_err(|_| WorkError::Unavailable)?;
            f(&mut guard)
        })
        .await
        .map_err(|_| Failure::Work(WorkError::Unavailable))?
        .map_err(Failure::Work)
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/v1/tickets", post(open).get(list))
            .route("/v1/tickets/search", get(search))
            .route("/v1/tickets/feed", get(feed))
            .route("/v1/tickets/{reference}", get(read).patch(update))
            .route("/v1/tickets/{reference}/events", get(events))
            .route(
                "/v1/tickets/{reference}/goal",
                get(goal_read).post(goal_command),
            )
            .route("/v1/tickets/{reference}/notes", post(note))
            .route("/v1/tickets/{reference}/log", post(log))
            .route("/v1/tickets/{reference}/record", post(record))
            .route("/v1/tickets/{reference}/turns", get(turn_list))
            .route(
                "/v1/tickets/{reference}/turns/{rid}",
                get(turn_read)
                    .put(turn_store)
                    .layer(axum::extract::DefaultBodyLimit::max(
                        super::turns::MAX_BODY + 64 * 1024,
                    )),
            )
            .route("/v1/tickets/{reference}/attach", post(attach))
            .route("/v1/tickets/{reference}/checkpoint", put(checkpoint))
            .route("/v1/tickets/{reference}/close-proposal", post(propose))
            .route("/v1/tickets/{reference}/close", post(close))
            .route("/v1/tickets/{reference}/reopen", post(reopen))
            .route("/v1/tickets/audit/verify", get(verify))
            .with_state(self)
    }
}

/// Whose tickets this caller reads: their own, or every ticket for an admin.
fn scope(caller: &Caller) -> super::store::Scope {
    super::store::Scope::of(&actor(caller))
}

fn actor(caller: &Caller) -> Actor {
    Actor {
        alias: caller.alias.clone(),
        principal: caller.principal.clone(),
        workload: caller.workload.clone(),
        task_id: caller.task_id.clone(),
        admin: caller.tier == "admin",
    }
}

fn key(headers: &HeaderMap) -> Result<Option<String>, Failure> {
    match headers.get_all("idempotency-key").iter().count() {
        0 => Ok(None),
        1 => {
            let value = headers["idempotency-key"]
                .to_str()
                .ok()
                .filter(|v| {
                    !v.is_empty() && v.len() <= 128 && v.bytes().all(|b| b.is_ascii_graphic())
                })
                .ok_or_else(|| {
                    Failure::Work(WorkError::Invalid(
                        "Idempotency-Key: 1-128 printable ASCII characters".into(),
                    ))
                })?;
            Ok(Some(value.to_string()))
        }
        _ => Err(Failure::Work(WorkError::Invalid(
            "Idempotency-Key: send it once".into(),
        ))),
    }
}

fn digest(method: &str, path: &str, body: &Value) -> String {
    // Ticket refs are case-insensitive, so `tkt-0001` and `TKT-0001` are one request:
    // canonicalize them before hashing so a retry in other case still replays.
    let path = path
        .split('/')
        .map(|segment| {
            super::store::parse_ref(segment)
                .map(|(id, _)| id)
                .unwrap_or_else(|| segment.to_string())
        })
        .collect::<Vec<_>>()
        .join("/");
    let mut h = Sha256::new();
    h.update(method.as_bytes());
    h.update(b" ");
    h.update(path.as_bytes());
    h.update(b"\n");
    h.update(crate::identity_inference::canonical(body));
    format!("{:x}", h.finalize())
}

fn body<T: serde::de::DeserializeOwned>(
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Result<(T, Value), Failure> {
    let Json(value) = payload
        .map_err(|e| Failure::Work(WorkError::Invalid(format!("body: {}", e.body_text()))))?;
    let parsed = serde_json::from_value::<T>(value.clone())
        .map_err(|e| Failure::Work(WorkError::Invalid(format!("body: {e}"))))?;
    Ok((parsed, value))
}

fn reply(outcome: Outcome) -> Response {
    for kind in &outcome.events {
        crate::metrics::work_event(kind);
    }
    if !outcome.events.is_empty() {
        super::shadow::wake();
    }
    let status = StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::OK);
    (status, Json(outcome.body)).into_response()
}

async fn open(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller(&headers, WRITE).await?;
    let key = key(&headers)?;
    let (request, raw): (OpenRequest, Value) = body(payload)?;
    let digest = digest("POST", "/v1/tickets", &raw);
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| s.open_item(&actor, &request, key.as_deref(), &digest))
        .await?;
    Ok(reply(outcome))
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    thread: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
}
fn default_limit() -> usize {
    50
}

async fn list(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    query: std::result::Result<Query<ListQuery>, axum::extract::rejection::QueryRejection>,
) -> Reply {
    let _timer = crate::metrics::measure(crate::metrics::Stage::TicketList);
    let scope = scope(&api.caller(&headers, READ).await?);
    let Query(q) = query
        .map_err(|e| Failure::Work(WorkError::Invalid(format!("query: {}", e.body_text()))))?;
    if !(1..=200).contains(&q.limit) || q.offset > 100_000 || q.thread.chars().count() > 128 {
        return Err(Failure::Work(WorkError::Invalid(
            "limit: 1-200; offset: at most 100000; thread: at most 128 characters".into(),
        )));
    }
    if !q.thread.is_empty() {
        let thread = q.thread.clone();
        let found = api
            .with_store(move |s| s.for_thread_in(&scope, &thread))
            .await?;
        let items: Vec<Value> = found.into_iter().collect();
        let mut response = Json(&items).into_response();
        response
            .headers_mut()
            .insert("x-total-count", HeaderValue::from(items.len()));
        return Ok(response);
    }
    let status = q.status.unwrap_or_else(|| "open".into());
    let (limit, offset) = (q.limit, q.offset);
    let (total, items) = api
        .with_store(move |s| s.list_in(&scope, &status, limit, offset))
        .await?;
    let mut response = Json(items).into_response();
    response
        .headers_mut()
        .insert("x-total-count", HeaderValue::from(total));
    Ok(response)
}

async fn read(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
) -> Reply {
    let _timer = crate::metrics::measure(crate::metrics::Stage::TicketRead);
    api.caller_of(&headers, READ, &reference).await?;
    let item = api.with_store(move |s| s.get(&reference)).await?;
    Ok(Json(item).into_response())
}

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after: i64,
    #[serde(default)]
    before: Option<i64>,
    #[serde(default = "default_events")]
    limit: usize,
}
fn default_events() -> usize {
    100
}

async fn events(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    query: std::result::Result<Query<EventsQuery>, axum::extract::rejection::QueryRejection>,
) -> Reply {
    let _timer = crate::metrics::measure(crate::metrics::Stage::TicketEvents);
    api.caller_of(&headers, READ, &reference).await?;
    let Query(q) = query
        .map_err(|e| Failure::Work(WorkError::Invalid(format!("query: {}", e.body_text()))))?;
    if !(1..=500).contains(&q.limit) || q.after < 0 || q.before.is_some_and(|b| b < 1) {
        return Err(Failure::Work(WorkError::Invalid(
            "limit: 1-500; after and before: sequence numbers".into(),
        )));
    }
    if q.before.is_some() && q.after > 0 {
        return Err(Failure::Work(WorkError::Invalid(
            "use either after (oldest first) or before (newest first), not both".into(),
        )));
    }
    let page = api
        .with_store(move |s| match q.before {
            Some(before) => s.events_before(&reference, before, q.limit),
            None => s.events(&reference, q.after, q.limit),
        })
        .await?;
    Ok(Json(page).into_response())
}

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default = "default_search_status")]
    status: String,
    #[serde(default = "default_search_limit")]
    limit: usize,
}
fn default_search_status() -> String {
    "all".into()
}
fn default_search_limit() -> usize {
    10
}

async fn search(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    query: std::result::Result<Query<SearchQuery>, axum::extract::rejection::QueryRejection>,
) -> Reply {
    let _timer = crate::metrics::measure(crate::metrics::Stage::TicketSearch);
    let scope = scope(&api.caller(&headers, READ).await?);
    let Query(q) = query
        .map_err(|e| Failure::Work(WorkError::Invalid(format!("query: {}", e.body_text()))))?;
    if !(1..=25).contains(&q.limit) {
        return Err(Failure::Work(WorkError::Invalid("limit: 1-25".into())));
    }
    let hits = api
        .with_store(move |s| s.search_in(&scope, &q.q, &q.status, q.limit))
        .await?;
    Ok(Json(hits).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogBody {
    kind: String,
    text: String,
    #[serde(default)]
    evidence: Vec<String>,
}

async fn goal_read(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
) -> Reply {
    let caller = api.caller_of(&headers, READ, &reference).await?;
    if !api.goals_enabled {
        return Err(Failure::Work(WorkError::Unavailable));
    }
    let actor = actor(&caller);
    let result = api
        .with_store(move |s| s.goal_read(&actor, &reference))
        .await?;
    Ok(Json(result).into_response())
}

async fn goal_command(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, WRITE, &reference).await?;
    if !api.goals_enabled {
        return Err(Failure::Work(WorkError::Unavailable));
    }
    let key = key(&headers)?;
    let (command, raw): (super::goal::Command, Value) = body(payload)?;
    if raw.to_string().len() > 16384 {
        return Err(Failure::Work(WorkError::Invalid(
            "goal command exceeds 16 KiB".into(),
        )));
    }
    let digest = digest("POST", &format!("/v1/tickets/{reference}/goal"), &raw);
    let actor = actor(&caller);
    let result = api
        .with_store(move |s| s.goal_command(&actor, &reference, command, key.as_deref(), &digest))
        .await?;
    Ok(reply(result))
}

async fn log(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, WRITE, &reference).await?;
    let key = key(&headers)?;
    let (request, raw): (LogBody, Value) = body(payload)?;
    let digest = digest("POST", &format!("/v1/tickets/{reference}/log"), &raw);
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| {
            s.log(
                &actor,
                &reference,
                &request.kind,
                &request.text,
                &request.evidence,
                key.as_deref(),
                &digest,
            )
        })
        .await?;
    Ok(reply(outcome))
}

async fn update(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, WRITE, &reference).await?;
    let key = key(&headers)?;
    let (request, raw): (PatchRequest, Value) = body(payload)?;
    let digest = digest("PATCH", &format!("/v1/tickets/{reference}"), &raw);
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| s.patch(&actor, &reference, &request, key.as_deref(), &digest))
        .await?;
    Ok(reply(outcome))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachBody {
    thread: String,
}

async fn attach(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, WRITE, &reference).await?;
    let key = key(&headers)?;
    let (request, raw): (AttachBody, Value) = body(payload)?;
    let digest = digest("POST", &format!("/v1/tickets/{reference}/attach"), &raw);
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| s.attach(&actor, &reference, &request.thread, key.as_deref(), &digest))
        .await?;
    Ok(reply(outcome))
}

#[derive(Deserialize)]
struct NoteBody {
    text: String,
}

async fn note(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, WRITE, &reference).await?;
    let key = key(&headers)?;
    let (request, raw): (NoteBody, Value) = body(payload)?;
    let digest = digest("POST", &format!("/v1/tickets/{reference}/notes"), &raw);
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| s.note(&actor, &reference, &request.text, key.as_deref(), &digest))
        .await?;
    Ok(reply(outcome))
}

/// `POST /v1/tickets/{ref}/record`: `{kind, ...}` where the other fields are the kind's.
async fn record(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, WRITE, &reference).await?;
    let key = key(&headers)?;
    let (mut fields, raw): (Value, Value) = body(payload)?;
    let digest = digest("POST", &format!("/v1/tickets/{reference}/record"), &raw);
    let kind = fields
        .as_object_mut()
        .and_then(|map| map.remove("kind"))
        .and_then(|k| k.as_str().map(str::to_string))
        .ok_or_else(|| Failure::Work(WorkError::Invalid("kind: required".into())))?;
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| s.record(&actor, &reference, &kind, &fields, key.as_deref(), &digest))
        .await?;
    Ok(reply(outcome))
}

/// `PUT /v1/tickets/{ref}/turns/{rid}`: store what one turn was given and did. The
/// reply's digest is what the ticket's `turn` event should carry.
async fn turn_store(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path((reference, rid)): Path<(String, String)>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, WRITE, &reference).await?;
    let (_, raw): (Value, Value) = body(payload)?;
    let id = api
        .with_store(move |s| s.item(&reference).map(|item| item.id))
        .await?;
    let stored = api
        .with_turn_store(move |t| {
            t.put(&id, &rid, &caller.principal, &super::store::now_iso(), &raw)
        })
        .await?;
    let status = if stored["created"] == json!(true) {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(stored)).into_response())
}

/// `GET /v1/tickets/{ref}/turns/{rid}`: the stored turn. A turn holds what one person
/// asked and was shown, so it is read by that person, the ticket's owner or an admin.
async fn turn_read(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path((reference, rid)): Path<(String, String)>,
) -> Reply {
    // `caller_of` admits the ticket's owner or an admin, who read every turn stored on it.
    api.caller_of(&headers, READ, &reference).await?;
    let id = api
        .with_store(move |s| s.item(&reference).map(|item| item.id))
        .await?;
    let wanted = rid.clone();
    let found = api
        .with_turn_store(move |t| t.get(&id, &wanted))
        .await?
        .ok_or_else(|| Failure::Work(WorkError::NotFound(format!("no stored turn {rid:?}"))))?;
    let (_, turn) = found;
    Ok(Json(turn).into_response())
}

#[derive(Deserialize)]
struct TurnListQuery {
    #[serde(default = "default_events")]
    limit: usize,
}

/// `GET /v1/tickets/{ref}/turns`: the ticket's stored turns, newest first, no bodies.
async fn turn_list(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    Query(query): Query<TurnListQuery>,
) -> Reply {
    api.caller_of(&headers, READ, &reference).await?;
    let id = api
        .with_store(move |s| s.item(&reference).map(|item| item.id))
        .await?;
    let turns = api
        .with_turn_store(move |t| t.list(&id, query.limit))
        .await?;
    Ok(Json(turns).into_response())
}

async fn checkpoint(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, WRITE, &reference).await?;
    let key = key(&headers)?;
    let (request, raw): (CheckpointRequest, Value) = body(payload)?;
    let digest = digest("PUT", &format!("/v1/tickets/{reference}/checkpoint"), &raw);
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| s.checkpoint(&actor, &reference, &request, key.as_deref(), &digest))
        .await?;
    Ok(reply(outcome))
}

async fn propose(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, WRITE, &reference).await?;
    let key = key(&headers)?;
    let (request, raw): (ProposalRequest, Value) = body(payload)?;
    let digest = digest(
        "POST",
        &format!("/v1/tickets/{reference}/close-proposal"),
        &raw,
    );
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| s.propose_close(&actor, &reference, &request, key.as_deref(), &digest))
        .await?;
    Ok(reply(outcome))
}

async fn close(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, CLOSE, &reference).await?;
    // An approved agent close names its ticket; compare canonical numbers so WI-/TKT-
    // spellings of one ticket agree.
    if let Some(approval) = &caller.approval {
        let pinned = approval["bind"]["ticket"]
            .as_str()
            .and_then(crate::ticket::store::parse_ref);
        if approval["tool"] != "ticket_close"
            || pinned.is_none()
            || pinned.map(|p| p.1) != crate::ticket::store::parse_ref(&reference).map(|p| p.1)
        {
            crate::metrics::approval(crate::approvals::Event::Refused);
            return Err(Failure::Auth(crate::Error::Denied));
        }
    }
    let key = key(&headers)?;
    let (request, raw): (CloseRequest, Value) = body(payload)?;
    let digest = digest("POST", &format!("/v1/tickets/{reference}/close"), &raw);
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| s.close(&actor, &reference, &request, key.as_deref(), &digest))
        .await?;
    Ok(reply(outcome))
}

#[derive(Deserialize)]
struct ReopenBody {
    reason: String,
}

async fn reopen(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    payload: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply {
    let caller = api.caller_of(&headers, CLOSE, &reference).await?;
    if caller.approval.is_some() {
        crate::metrics::approval(crate::approvals::Event::Refused);
        return Err(Failure::Auth(crate::Error::Denied));
    }
    let key = key(&headers)?;
    let (request, raw): (ReopenBody, Value) = body(payload)?;
    let digest = digest("POST", &format!("/v1/tickets/{reference}/reopen"), &raw);
    let actor = actor(&caller);
    let outcome = api
        .with_store(move |s| s.reopen(&actor, &reference, &request.reason, key.as_deref(), &digest))
        .await?;
    Ok(reply(outcome))
}

async fn verify(State(api): State<WorkApi>, headers: HeaderMap) -> Reply {
    let caller = api.caller(&headers, READ).await?;
    if caller.tier != "admin" {
        return Err(Failure::Auth(crate::Error::Denied));
    }
    let anchors = api.anchors.clone();
    let report = api
        .with_store(move |s| super::anchor::verify(s, anchors.as_deref()))
        .await?;
    Ok(Json(report).into_response())
}

#[derive(Deserialize)]
struct FeedQuery {
    #[serde(default)]
    after: i64,
    #[serde(default = "default_events")]
    limit: usize,
}

/// Workload-only: docling's indexer tails every ticket's events from here.
async fn feed(
    State(api): State<WorkApi>,
    headers: HeaderMap,
    query: std::result::Result<Query<FeedQuery>, axum::extract::rejection::QueryRejection>,
) -> Reply {
    let Some(auth) = api.feed.clone() else {
        return Err(Failure::Auth(crate::Error::Denied));
    };
    let checked = headers.clone();
    tokio::task::spawn_blocking(move || auth.authenticate(&checked))
        .await
        .map_err(|_| Failure::Auth(crate::Error::Unavailable))?
        .map_err(Failure::Auth)?;
    let Query(q) = query
        .map_err(|e| Failure::Work(WorkError::Invalid(format!("query: {}", e.body_text()))))?;
    if !(1..=500).contains(&q.limit) || q.after < 0 {
        return Err(Failure::Work(WorkError::Invalid(
            "limit: 1-500; after: a sequence number".into(),
        )));
    }
    let page = api.with_store(move |s| s.feed(q.after, q.limit)).await?;
    Ok(Json(page).into_response())
}

/// Hourly (and shutdown) chain anchoring plus a five-minute gauge refresh.
pub struct Upkeep {
    store: Arc<Mutex<WorkStore>>,
    anchors: Option<Arc<super::anchor::Anchors>>,
    notifier: Option<Arc<crate::notify::Notifier>>,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| crate::safe::i64_of(d.as_secs()))
        .unwrap_or(0)
}

impl Upkeep {
    async fn wakeups(&self) {
        let Some(notifier) = &self.notifier else {
            return;
        };
        let store = self.store.clone();
        let rows = tokio::task::spawn_blocking(move || {
            store
                .lock()
                .map_err(|_| WorkError::Unavailable)?
                .due_goal_wakeups(unix_now())
        })
        .await;
        let Ok(Ok(rows)) = rows else { return };
        for body in rows {
            if notifier.deliver(&body).await {
                let store = self.store.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    store
                        .lock()
                        .map_err(|_| WorkError::Unavailable)?
                        .goal_wakeup_delivered(
                            body["ticket"].as_str().ok_or(WorkError::Unavailable)?,
                            body["wakeup_id"].as_str().ok_or(WorkError::Unavailable)?,
                            unix_now(),
                        )
                })
                .await;
            }
        }
    }
    async fn blocking(&self, anchor: bool) {
        let store = self.store.clone();
        let anchors = self.anchors.clone();
        let done = tokio::task::spawn_blocking(move || {
            let Ok(guard) = store.lock() else { return };
            super::stats::publish(&guard);
            if anchor
                && let Some(anchors) = anchors
                && super::anchor::anchor_now(&guard, &anchors, unix_now()).is_err()
            {
                eprintln!("ticket chain anchor could not be written");
            }
        })
        .await;
        if done.is_err() {
            eprintln!("ticket upkeep task failed");
        }
    }

    pub async fn run(
        self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> std::result::Result<(), &'static str> {
        let mut gauges = tokio::time::interval(std::time::Duration::from_secs(300));
        let mut hourly = tokio::time::interval(std::time::Duration::from_secs(3600));
        let mut wakeups = tokio::time::interval(std::time::Duration::from_secs(15));
        wakeups.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        gauges.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        hourly.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                _ = wakeups.tick() => self.wakeups().await,
                _ = hourly.tick() => self.blocking(true).await,
                _ = gauges.tick() => self.blocking(false).await,
                changed = shutdown.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
            }
        }
        // Record the head as the process stops, so the next anchor check covers every
        // event this process appended.
        self.blocking(true).await;
        Ok(())
    }
}

/// Open the store under the control plane's data directory and wire the production
/// authenticator (the same workload-plus-task-grant verifier as the catalog), the
/// workload-only feed, and chain anchors in the catalog's audit table. Returns the
/// router and the upkeep task to run beside it.
pub fn service() -> crate::Result<(Router, Upkeep)> {
    let root = std::path::PathBuf::from(
        std::env::var("INGEST_DATA_DIR").unwrap_or_else(|_| "/data/docling".into()),
    );
    let store =
        WorkStore::open(&super::store_path(&root)).map_err(|_| crate::Error::Unavailable)?;
    let report = store
        .verify_chain()
        .map_err(|_| crate::Error::Unavailable)?;
    if report["ok"] != true {
        // Serve reads? No: a broken chain means the log was edited; refuse to start so
        // the operator investigates instead of appending to a tampered history.
        return Err(crate::Error::Unavailable);
    }
    let authority = Arc::new(crate::resource_auth::ResourceAuth::new(
        crate::task_auth::TaskAuth::new(
            &std::env::var("INGEST_AGENT_TOKEN_PUBLIC_KEY")
                .map_err(|_| crate::Error::Unavailable)?,
            std::path::PathBuf::from("/roster/principals"),
            std::path::PathBuf::from(
                std::env::var("AUTH_REVOCATIONS_FILE")
                    .unwrap_or_else(|_| "/roster/revocations.json".into()),
            ),
        )?,
        std::path::PathBuf::from("/data/link/bindings.sqlite"),
        std::path::PathBuf::from("/run/secrets/graph-actor-token"),
    )?);
    // Who is the store. SQLite is, in both modes this build knows; `shadow` also keeps
    // tickets-db at the same head. A value this build does not know is refused, not
    // read as the default: a gate that was mistyped must not look like one that is set.
    let mode = std::env::var("CONTROL_TICKET_STORE").ok();
    match super::shadow::Mode::parse(mode.as_deref()) {
        Some(super::shadow::Mode::Sqlite) => {}
        Some(super::shadow::Mode::Shadow) => {
            super::shadow::Follower::new(super::store_path(&root))
                .spawn()
                .map_err(|_| crate::Error::Unavailable)?;
        }
        None => {
            eprintln!("CONTROL_TICKET_STORE must be sqlite or shadow");
            return Err(crate::Error::Unavailable);
        }
    }
    super::stats::publish(&store);
    let anchors = super::anchor::Anchors::open(&root.join("graphs/registry.sqlite3"))
        .map_err(|_| crate::Error::Unavailable)?;
    let api = WorkApi::new(store, Arc::new(authority))
        .with_goals(std::env::var("CONTROL_GOALS_ENABLED").as_deref() == Ok("true"))
        .with_feed(Arc::new(WorkloadFeedAuth::from_environment()))
        .with_anchors(anchors)
        .with_turns(
            super::turns::TurnStore::open(&super::turns_path(&root))
                .map_err(|_| crate::Error::Unavailable)?,
        );
    let upkeep = api.upkeep();
    Ok((api.router(), upkeep))
}

#[cfg(test)]
mod feed_auth_tests {
    use super::*;
    use crate::identity_signing::Signer;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    struct NoGrants;
    impl WorkAuthenticator for NoGrants {
        fn authenticate<'a>(
            &'a self,
            _headers: &'a HeaderMap,
        ) -> Pin<Box<dyn Future<Output = crate::Result<Caller>> + Send + 'a>> {
            Box::pin(async { Err(crate::Error::Denied) })
        }
    }

    fn token(signer: &Signer, sub: &str, aud: &str) -> String {
        let now = jsonwebtoken::get_current_timestamp();
        signer
            .sign(
                broker_authn::workload::TYPE,
                &json!({"iss": broker_authn::workload::ISSUER, "sub": sub, "aud": aud,
                        "iat": now, "nbf": now, "exp": now + 300,
                        "jti": uuid::Uuid::new_v4().simple().to_string(), "gen": 1}),
            )
            .unwrap()
    }

    async fn status(app: &Router, headers: &[(&str, String)]) -> StatusCode {
        let mut request = Request::get("/v1/tickets/feed");
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        app.clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn only_docling_ingest_workload_tokens_for_the_control_plane_read_the_feed() {
        let dir = std::env::temp_dir().join(format!("ticket-feed-{}", uuid::Uuid::new_v4()));
        let store = WorkStore::open(&dir.join("work.sqlite3")).unwrap();
        let signer = Signer::seed(&[7; 32], 16).unwrap();
        let app = WorkApi::new(store, Arc::new(NoGrants))
            .with_feed(Arc::new(WorkloadFeedAuth::with_keys(signer.jwks())))
            .router();

        let docling = token(&signer, "docling-ingest", "control-plane");
        assert_eq!(
            status(&app, &[("x-service-token", docling.clone())]).await,
            StatusCode::OK
        );
        // The bot is a legitimate control-plane client, but not of this route.
        let bot = token(&signer, "discord-bot", "control-plane");
        assert_eq!(
            status(&app, &[("x-service-token", bot)]).await,
            StatusCode::FORBIDDEN
        );
        // A user grant alone, even presented as a bearer, is not a workload token.
        assert_eq!(
            status(&app, &[("authorization", format!("Bearer {docling}"))]).await,
            StatusCode::FORBIDDEN
        );
        // Right workload, wrong audience.
        let elsewhere = token(&signer, "docling-ingest", "rag-provisioner");
        assert_eq!(
            status(&app, &[("x-service-token", elsewhere)]).await,
            StatusCode::FORBIDDEN
        );
        // Signed by an untrusted key.
        let stranger = Signer::seed(&[8; 32], 16).unwrap();
        let forged = token(&stranger, "docling-ingest", "control-plane");
        assert_eq!(
            status(&app, &[("x-service-token", forged)]).await,
            StatusCode::FORBIDDEN
        );
        // Two service tokens are ambiguous and refused.
        assert_eq!(
            status(
                &app,
                &[
                    ("x-service-token", docling.clone()),
                    ("x-service-token", docling)
                ]
            )
            .await,
            StatusCode::FORBIDDEN
        );
        // An opaque value is never accepted as a static secret on this route.
        assert_eq!(
            status(&app, &[("x-service-token", "a".repeat(48))]).await,
            StatusCode::FORBIDDEN
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_feed_route_table_entry_admits_only_docling_ingest() {
        assert_eq!(
            crate::workload::route_clients(crate::workload::TICKET_FEED),
            &["docling-ingest"]
        );
    }
}
