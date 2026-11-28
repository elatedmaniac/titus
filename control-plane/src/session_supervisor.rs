//! Native DS supervisor; only isolated broker workers execute Python.
//!
//! Session membership, worker bindings and retained cell history live in the existing
//! `sessions.sqlite3`. Workers are ephemeral: after a restart their Python memory is gone,
//! so reconciled sessions report `kernel_reset` until their next execution.
use crate::{
    Error, Result,
    identity_database::IdentityDatabase,
    session_auth::{SessionAuth, SessionUser},
    session_files::{SessionFiles, owner_slug, slug, valid_session},
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, Notify, Semaphore, watch};

const MAX_UPLOAD_BYTES: u64 = 1073741824;
const MAX_CELLS: usize = 256;
const MAX_HISTORY_BYTES: usize = 64 * 1024 * 1024;
const MAX_CELL_BYTES: usize = 32 * 1024 * 1024;

pub struct Supervisor {
    auth: SessionAuth,
    registry: IdentityDatabase,
    files: SessionFiles,
    backend: Backend,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    admission: Admission,
    publication: Mutex<()>,
    budget: Arc<Semaphore>,
    queue_wait: Duration,
}
/// Worker lifecycle transport: the in-process broker, or the legacy socket during migration.
enum Backend {
    InProcess(sandbox_broker::Service),
    Socket(reqwest::Client),
}
impl Backend {
    async fn rpc(
        client: &reqwest::Client,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        let mut request = client.request(method, format!("http://sandbox{path}"));
        if let Some(body) = body {
            request = request.json(&body)
        }
        let mut response = request.send().await.map_err(|_| Error::Unavailable)?;
        if !response.status().is_success() {
            return Err(Error::Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(part) = response.chunk().await.map_err(|_| Error::Unavailable)? {
            if bytes.len() + part.len() > 64 * 1024 * 1024 {
                return Err(Error::Unavailable);
            }
            bytes.extend_from_slice(&part);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::Unavailable)
    }
    fn worker_key(value: &Value) -> Result<String> {
        value["id"]
            .as_str()
            .filter(|v| valid_worker(v))
            .map(str::to_owned)
            .ok_or(Error::Unavailable)
    }
    async fn create(&self, owner: &str, session: &str) -> Result<String> {
        match self {
            Self::InProcess(service) => {
                let key = service
                    .create(owner, session)
                    .await
                    .map_err(|(status, _)| busy_or_unavailable(status))?;
                if !valid_worker(&key) {
                    return Err(Error::Unavailable);
                }
                Ok(key)
            }
            Self::Socket(client) => Self::worker_key(
                &Self::rpc(
                    client,
                    Method::POST,
                    "/workers",
                    Some(json!({"owner":owner,"session":session})),
                )
                .await?,
            ),
        }
    }
    async fn call(&self, worker: &str, action: &str, code: &str) -> Result<Value> {
        match self {
            Self::InProcess(service) => service
                .call(worker, action, code)
                .await
                .map_err(|(status, _)| busy_or_unavailable(status)),
            Self::Socket(client) => {
                Self::rpc(
                    client,
                    Method::POST,
                    &format!("/workers/{worker}/call"),
                    Some(json!({"action":action,"code":code})),
                )
                .await
            }
        }
    }
    async fn retire(&self, worker: &str) -> Result<bool> {
        match self {
            Self::InProcess(service) => service
                .retire(worker)
                .await
                .map_err(|(status, _)| busy_or_unavailable(status)),
            Self::Socket(client) => {
                let value =
                    Self::rpc(client, Method::DELETE, &format!("/workers/{worker}"), None).await?;
                Ok(value["stopped"] == true)
            }
        }
    }
    /// Workers the broker still tracks; `None` when the transport cannot enumerate them.
    async fn live(&self) -> Option<Vec<String>> {
        match self {
            Self::InProcess(service) => Some(service.live().await),
            Self::Socket(_) => None,
        }
    }
}
fn busy_or_unavailable(status: u16) -> Error {
    if status == 429 {
        Error::Busy
    } else {
        Error::Unavailable
    }
}
fn valid_worker(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
struct Cancellation {
    cancelled: AtomicBool,
    wake: tokio::sync::Notify,
    /// Why this request's upload was refused, for the response; the error itself stays
    /// `Invalid` like every other refusal.
    refused: std::sync::OnceLock<crate::upload_scan::Refusal>,
}
impl Cancellation {
    fn check(&self) -> Result<()> {
        if self.cancelled.load(Ordering::SeqCst) {
            Err(Error::Denied)
        } else {
            Ok(())
        }
    }
    async fn wait(&self) {
        if self.check().is_err() {
            return;
        }
        self.wake.notified().await;
    }
}
struct CancelOnDrop(Arc<Cancellation>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
        self.0.wake.notify_one();
    }
}
struct UserBudget {
    active: usize,
    starts: VecDeque<Instant>,
}
/// Per-user execution budgets: two concurrent executions, thirty starts per minute.
///
/// A caller over the concurrency limit waits up to the queue window for a slot, matching
/// the legacy supervisor's session-lock wait; the start-rate limit refuses immediately.
struct Admission {
    users: Mutex<HashMap<String, UserBudget>>,
    wake: Notify,
}
impl Admission {
    const PER_USER: usize = 2;
    const STARTS_PER_MINUTE: usize = 30;
    const IDENTITIES: usize = 1024;
    fn new() -> Self {
        Self {
            users: Mutex::new(HashMap::new()),
            wake: Notify::new(),
        }
    }
    /// Admit `who`, waiting at most `wait` for a concurrency slot; `cancel` aborts the wait.
    async fn admit(
        &self,
        who: &str,
        wait: Duration,
        cancel: impl std::future::Future<Output = ()>,
    ) -> Result<()> {
        tokio::pin!(cancel);
        let deadline = Instant::now() + wait;
        loop {
            let notified = {
                let mut users = self.users.lock().await;
                users.retain(|_, b| {
                    b.active > 0
                        || b.starts
                            .back()
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
                });
                if users.len() >= Self::IDENTITIES && !users.contains_key(who) {
                    return Err(Error::Busy);
                }
                let budget = users.entry(who.to_owned()).or_insert_with(|| UserBudget {
                    active: 0,
                    starts: VecDeque::new(),
                });
                while budget
                    .starts
                    .front()
                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(60))
                {
                    budget.starts.pop_front();
                }
                if budget.starts.len() >= Self::STARTS_PER_MINUTE {
                    return Err(Error::Busy);
                }
                if budget.active < Self::PER_USER {
                    budget.active += 1;
                    budget.starts.push_back(Instant::now());
                    return Ok(());
                }
                // Register before releasing the lock so a concurrent release is not missed.
                let mut notified = Box::pin(self.wake.notified());
                notified.as_mut().enable();
                drop(users);
                notified
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Busy);
            }
            tokio::select! {
                _ = tokio::time::timeout(remaining, notified) => {},
                _ = &mut cancel => return Err(Error::Denied),
            }
        }
    }
    async fn release(&self, who: &str) {
        if let Some(b) = self.users.lock().await.get_mut(who) {
            b.active = b.active.saturating_sub(1);
        }
        self.wake.notify_waiters();
    }
}
struct Session {
    worker: String,
    owner: String,
    created: u64,
    stopped: AtomicBool,
    /// Prior history exists but this worker started with empty Python memory; reported once.
    reset: AtomicBool,
    cells_count: AtomicUsize,
    state: Mutex<SessionState>,
}
struct SessionState {
    last: Instant,
    cells: Vec<(u64, Value)>,
    next_seq: u64,
    history_bytes: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exec {
    session: String,
    code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    email: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Save {
    #[serde(default)]
    title: Option<String>,
}
/// Outcome of startup reconciliation between persisted sessions and tracked workers.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reconciliation {
    pub adopted: Vec<String>,
    pub reset: Vec<String>,
    pub orphans: Vec<String>,
}
/// Decide which persisted sessions keep their worker, which lose it, and which workers are unowned.
///
/// `rows` are `(session, worker)` pairs; an empty worker means the session already has none.
/// `live` is `None` when the transport cannot enumerate workers: nothing is adopted then.
pub fn plan_reconciliation(rows: &[(String, String)], live: Option<&[String]>) -> Reconciliation {
    let mut plan = Reconciliation::default();
    let mut claimed = Vec::new();
    for (session, worker) in rows {
        if !worker.is_empty()
            && live.is_some_and(|live| live.contains(worker))
            && !claimed.contains(worker)
        {
            claimed.push(worker.clone());
            plan.adopted.push(session.clone());
        } else {
            plan.reset.push(session.clone());
        }
    }
    if let Some(live) = live {
        for worker in live {
            if !claimed.contains(worker) {
                plan.orphans.push(worker.clone());
            }
        }
    }
    plan
}
fn now_ns() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_nanos()
        .try_into()
        .map_err(|_| Error::Unavailable)
}
fn queue_wait_from_environment() -> Result<Duration> {
    queue_wait(std::env::var("DS_QUEUE_WAIT_SECONDS").ok().as_deref())
}
/// The legacy `DS_QUEUE_WAIT_SECONDS` bound: more than zero, at most thirty seconds.
fn queue_wait(configured: Option<&str>) -> Result<Duration> {
    let seconds: f64 = configured
        .unwrap_or("5")
        .parse()
        .map_err(|_| Error::Unavailable)?;
    if !(seconds > 0.0 && seconds <= 30.0) {
        return Err(Error::Unavailable);
    }
    Ok(Duration::from_secs_f64(seconds))
}
impl Supervisor {
    /// Legacy entry: the socket transport named by `CONTROL_SANDBOX_SOCKET`.
    pub fn open() -> Result<Arc<Self>> {
        Self::open_with(None)
    }
    /// Prefer the in-process broker; the socket is only a migration fallback.
    pub fn open_with(service: Option<sandbox_broker::Service>) -> Result<Arc<Self>> {
        let state =
            PathBuf::from(std::env::var("DS_STATE_DIR").unwrap_or_else(|_| "/state".into()));
        let inprocess_required =
            std::env::var("CONTROL_DS_BROKER_INPROCESS").as_deref() == Ok("true");
        let socket = std::env::var("CONTROL_SANDBOX_SOCKET").ok();
        let backend = if inprocess_required {
            Backend::InProcess(service.ok_or(Error::Unavailable)?)
        } else if let Some(socket) = socket {
            Backend::Socket(
                reqwest::Client::builder()
                    .unix_socket(socket)
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(155))
                    .build()
                    .map_err(|_| Error::Unavailable)?,
            )
        } else {
            Backend::InProcess(service.ok_or(Error::Unavailable)?)
        };
        let registry = IdentityDatabase::writer(state.join("sessions.sqlite3"))?;
        {
            let db = registry.lock()?;
            db.prepare("SELECT id,owner,members FROM sessions LIMIT 0")?;
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS session_runtime(id TEXT PRIMARY KEY,worker TEXT NOT NULL,owner TEXT NOT NULL,created INTEGER NOT NULL,last_ns INTEGER NOT NULL,kernel_reset INTEGER NOT NULL DEFAULT 0);
                 CREATE TABLE IF NOT EXISTS session_cells(session TEXT NOT NULL,seq INTEGER NOT NULL,cell TEXT NOT NULL,PRIMARY KEY(session,seq));",
            )?;
        }
        Ok(Arc::new(Self {
            auth: SessionAuth::open()?,
            registry,
            files: SessionFiles::open(PathBuf::from(
                std::env::var("DS_WORKSPACE_DIR").unwrap_or_else(|_| "/workspace".into()),
            ))?,
            backend,
            sessions: Mutex::new(HashMap::new()),
            admission: Admission::new(),
            publication: Mutex::new(()),
            budget: Arc::new(Semaphore::new(16)),
            queue_wait: queue_wait_from_environment()?,
        }))
    }
    fn membership(&self, id: &str, who: &str, create: bool) -> Result<(String, Vec<String>)> {
        if !valid_session(id) {
            return Err(Error::Invalid);
        }
        if id.starts_with("dm-")
            && id
                != format!(
                    "dm-{}",
                    crate::safe::hex_prefix(Sha256::digest(who.as_bytes()), 24)
                )
        {
            return Err(Error::Denied);
        }
        let mut db = self.registry.lock()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut row = tx
            .query_row("SELECT owner,members FROM sessions WHERE id=?", [id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .optional()?;
        if row.is_none() && create {
            if self
                .files
                .legacy_owner(id)?
                .is_some_and(|owner| owner != owner_slug(who))
            {
                return Err(Error::Denied);
            }
            let members = json!([who]).to_string();
            tx.execute(
                "INSERT INTO sessions(id,owner,members) VALUES (?,?,?)",
                params![id, who, members],
            )?;
            row = Some((who.into(), members));
        }
        let (owner, members) = row.ok_or(Error::Denied)?;
        let members: Vec<String> =
            serde_json::from_str(&members).map_err(|_| Error::Unavailable)?;
        if members.len() > 256 || !members.contains(&owner) || !members.iter().any(|m| m == who) {
            return Err(Error::Denied);
        }
        tx.commit()?;
        Ok((owner, members))
    }
    // ── durable runtime state ────────────────────────────────────────────────
    fn persist_worker(&self, id: &str, worker: &str, owner: &str, created: u64) -> Result<()> {
        self.registry.lock()?.execute(
            "INSERT INTO session_runtime(id,worker,owner,created,last_ns,kernel_reset) VALUES (?,?,?,?,?,0) ON CONFLICT(id) DO UPDATE SET worker=excluded.worker,owner=excluded.owner,created=excluded.created,last_ns=excluded.last_ns",
            params![id, worker, owner, created, created],
        )?;
        Ok(())
    }
    /// Drop the worker binding; flag a reset when retained history outlived Python memory.
    fn persist_stop(&self, id: &str, history: bool) -> Result<()> {
        self.registry.lock()?.execute(
            "UPDATE session_runtime SET worker='',kernel_reset=CASE WHEN ? THEN 1 ELSE kernel_reset END WHERE id=?",
            params![history, id],
        )?;
        Ok(())
    }
    fn persist_cell(
        &self,
        id: &str,
        seq: u64,
        cell: &Value,
        keep_from: u64,
        last: u64,
    ) -> Result<()> {
        let mut db = self.registry.lock()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO session_cells(session,seq,cell) VALUES (?,?,?)",
            params![id, seq, cell.to_string()],
        )?;
        tx.execute(
            "DELETE FROM session_cells WHERE session=? AND seq<?",
            params![id, keep_from],
        )?;
        tx.execute(
            "UPDATE session_runtime SET last_ns=?,kernel_reset=0 WHERE id=?",
            params![last, id],
        )?;
        tx.commit()?;
        Ok(())
    }
    fn forget(&self, id: &str) -> Result<()> {
        let mut db = self.registry.lock()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM session_cells WHERE session=?", [id])?;
        tx.execute("DELETE FROM session_runtime WHERE id=?", [id])?;
        tx.commit()?;
        Ok(())
    }
    fn reset_flag(&self, id: &str) -> Result<bool> {
        Ok(self
            .registry
            .lock()?
            .query_row(
                "SELECT kernel_reset FROM session_runtime WHERE id=?",
                [id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .is_some_and(|v| v != 0))
    }
    fn load_state(&self, id: &str) -> Result<SessionState> {
        let db = self.registry.lock()?;
        let mut stmt =
            db.prepare("SELECT seq,cell FROM session_cells WHERE session=? ORDER BY seq")?;
        let mut cells = Vec::new();
        let mut history_bytes = 0;
        for row in stmt.query_map([id], |r| Ok((r.get::<_, u64>(0)?, r.get::<_, String>(1)?)))? {
            let (seq, raw) = row?;
            let cell: Value = serde_json::from_str(&raw).map_err(|_| Error::Unavailable)?;
            if validate_result(&cell["result"]).is_err() || !cell["code"].is_string() {
                return Err(Error::Unavailable);
            }
            history_bytes += raw.len();
            cells.push((seq, cell));
        }
        while cells.len() > MAX_CELLS || history_bytes > MAX_HISTORY_BYTES {
            let (_, old) = cells.remove(0);
            history_bytes -= old.to_string().len();
        }
        Ok(SessionState {
            last: Instant::now(),
            next_seq: cells.last().map_or(0, |(seq, _)| seq + 1),
            cells,
            history_bytes,
        })
    }
    fn runtime_rows(&self) -> Result<Vec<(String, String, String, u64)>> {
        let db = self.registry.lock()?;
        let mut stmt = db.prepare("SELECT id,worker,owner,created FROM session_runtime")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
    /// Rebind persisted sessions to workers the broker still tracks; everything else resets.
    ///
    /// Python memory never survives a supervisor restart unless the worker itself did, so a
    /// session without a tracked worker keeps its membership and history but reports
    /// `kernel_reset` until its next execution.
    pub async fn reconcile(&self) -> Result<Reconciliation> {
        let rows = self.runtime_rows()?;
        let live = self.backend.live().await;
        let plan = plan_reconciliation(
            &rows
                .iter()
                .map(|(id, worker, _, _)| (id.clone(), worker.clone()))
                .collect::<Vec<_>>(),
            live.as_deref(),
        );
        let mut map = self.sessions.lock().await;
        for (id, worker, owner, created) in &rows {
            if plan.adopted.contains(id) && valid_session(id) && valid_worker(worker) {
                let state = match self.load_state(id) {
                    Ok(state) => state,
                    Err(_) => {
                        let _ = self.backend.retire(worker).await;
                        self.persist_stop(id, true)?;
                        continue;
                    }
                };
                let session = Arc::new(Session {
                    worker: worker.clone(),
                    owner: owner.clone(),
                    created: *created,
                    stopped: AtomicBool::new(false),
                    reset: AtomicBool::new(false),
                    cells_count: AtomicUsize::new(state.cells.len()),
                    state: Mutex::new(state),
                });
                map.insert(id.clone(), session);
            } else {
                self.persist_stop(id, true)?;
            }
        }
        for worker in &plan.orphans {
            let _ = self.backend.retire(worker).await;
        }
        Ok(plan)
    }
    async fn call(&self, session: &Session, action: &str, code: Option<&str>) -> Result<Value> {
        self.backend
            .call(&session.worker, action, code.unwrap_or(""))
            .await
    }
    async fn stop_locked(&self, map: &mut HashMap<String, Arc<Session>>, id: &str) -> Result<bool> {
        let Some(session) = map.get(id) else {
            return Ok(false);
        };
        session.stopped.store(true, Ordering::SeqCst);
        self.backend.retire(&session.worker).await?;
        let history = session.cells_count.load(Ordering::SeqCst) > 0;
        map.remove(id);
        self.persist_stop(id, history)?;
        Ok(true)
    }
    async fn shutdown(&self, id: &str) -> Result<bool> {
        self.stop_locked(&mut *self.sessions.lock().await, id).await
    }
    async fn session(
        &self,
        id: &str,
        user: &SessionUser,
        headers: &HeaderMap,
        cancel: &Cancellation,
    ) -> Result<Arc<Session>> {
        cancel.check()?;
        let (owner, _) = self.membership(id, &user.alias, true)?;
        let mut map = self.sessions.lock().await;
        self.auth.verify(headers, "execute", Some(id))?;
        self.membership(id, &user.alias, false)?;
        if let Some(session) = map.get(id) {
            if !session.stopped.load(Ordering::SeqCst) {
                return Ok(session.clone());
            }
            self.stop_locked(&mut map, id).await?;
        }
        while map.len() >= 8 || map.values().filter(|s| s.owner == owner).count() >= 2 {
            let owned = map.values().filter(|s| s.owner == owner).count() >= 2;
            let candidate = map
                .iter()
                .filter(|(_, s)| !owned || s.owner == owner)
                .filter_map(|(id, s)| {
                    s.state
                        .try_lock()
                        .ok()
                        .map(|state| (id.clone(), state.last))
                })
                .min_by_key(|(_, last)| *last)
                .map(|(id, _)| id)
                .ok_or(Error::Busy)?;
            self.stop_locked(&mut map, &candidate).await?;
        }
        cancel.check()?;
        self.files.session(&owner, id, true)?;
        let created = now_ns()?;
        let worker = self.backend.create(&owner_slug(&owner), id).await?;
        let state = match self.load_state(id) {
            Ok(state) => state,
            Err(error) => {
                let _ = self.backend.retire(&worker).await;
                return Err(error);
            }
        };
        let reset = !state.cells.is_empty() && self.reset_flag(id).unwrap_or(true);
        let session = Arc::new(Session {
            worker,
            owner,
            created,
            stopped: AtomicBool::new(false),
            reset: AtomicBool::new(reset),
            cells_count: AtomicUsize::new(state.cells.len()),
            state: Mutex::new(state),
        });
        map.insert(id.into(), session.clone());
        if cancel.check().is_err()
            || self.auth.verify(headers, "execute", Some(id)).is_err()
            || self.membership(id, &user.alias, false).is_err()
            || self
                .persist_worker(id, &session.worker, &session.owner, created)
                .is_err()
        {
            self.stop_locked(&mut map, id).await?;
            return Err(Error::Denied);
        }
        Ok(session)
    }
    async fn execute(
        self: &Arc<Self>,
        headers: HeaderMap,
        body: Exec,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if !valid_session(&body.session) || body.code.len() > 100000 {
            return Err(Error::Invalid);
        }
        let user = self.auth.verify(&headers, "execute", Some(&body.session))?;
        self.admission
            .admit(&user.alias, self.queue_wait, cancel.wait())
            .await?;
        let result = self.execute_admitted(&headers, &body, &user, cancel).await;
        self.admission.release(&user.alias).await;
        result
    }
    async fn execute_admitted(
        &self,
        headers: &HeaderMap,
        body: &Exec,
        user: &SessionUser,
        cancel: &Cancellation,
    ) -> Result<Value> {
        let session = self.session(&body.session, user, headers, cancel).await?;
        let mut state = tokio::select! {
            locked = tokio::time::timeout(self.queue_wait, session.state.lock()) => locked.map_err(|_| Error::Busy)?,
            _ = cancel.wait() => return Err(Error::Denied),
        };
        self.auth.verify(headers, "execute", Some(&body.session))?;
        let (_, members) = self.membership(&body.session, &user.alias, false)?;
        if session.stopped.load(Ordering::SeqCst) {
            return Err(Error::Conflict);
        }
        self.auth.current(&user.alias, user.issued)?;
        for member in &members {
            self.auth.current(member, session.created)?;
        }
        state.last = Instant::now();
        let result = async {
            cancel.check()?;
            let mut raw = tokio::select! {
                result = self.call(&session, "exec", Some(&body.code)) => result?,
                _ = cancel.wait() => return Err(Error::Denied),
            };
            self.auth.verify(headers, "execute", Some(&body.session))?;
            let (_, members) = self.membership(&body.session, &user.alias, false)?;
            for member in &members {
                self.auth.current(member, session.created)?;
            }
            if session.stopped.load(Ordering::SeqCst) {
                return Err(Error::Denied);
            }
            cancel.check()?;
            validate_result(&raw)?;
            let cell = json!({"code":body.code,"result":raw});
            let bytes = serde_json::to_vec(&cell).map_err(|_| Error::Invalid)?.len();
            if bytes > MAX_CELL_BYTES {
                return Err(Error::Invalid);
            }
            let mut trimmed = false;
            while state.cells.len() >= MAX_CELLS || state.history_bytes + bytes > MAX_HISTORY_BYTES {
                let (_, old) = state.cells.remove(0);
                state.history_bytes -= serde_json::to_vec(&old).map_err(|_| Error::Invalid)?.len();
                trimmed = true;
            }
            let seq = state.next_seq;
            state.next_seq += 1;
            state.history_bytes += bytes;
            state.cells.push((seq, cell.clone()));
            session.cells_count.store(state.cells.len(), Ordering::SeqCst);
            let keep_from = state.cells.first().map_or(seq, |(first, _)| *first);
            self.persist_cell(&body.session, seq, &cell, keep_from, now_ns()?)?;
            if trimmed {
                raw["stderr"] = format!(
                    "{}\nOlder cells were removed from retained notebook history to enforce its memory limit.",
                    raw["stderr"].as_str().unwrap_or("")
                )
                .into();
            }
            if session.reset.swap(false, Ordering::SeqCst) {
                raw["kernel_reset"] = Value::Bool(true);
                raw["stderr"] = format!(
                    "{}\nThe Python kernel restarted: earlier variables are gone; notebook history was retained.",
                    raw["stderr"].as_str().unwrap_or("")
                )
                .into();
            }
            if raw["timed_out"] == true {
                session.stopped.store(true, Ordering::SeqCst);
            } else {
                let exported = tokio::select! {
                    result = self.call(&session, "export", None) => result?,
                    _ = cancel.wait() => return Err(Error::Denied),
                };
                let _publication = tokio::select! {
                    guard = self.publication.lock() => guard,
                    _ = cancel.wait() => return Err(Error::Denied),
                };
                self.auth.verify(headers, "execute", Some(&body.session))?;
                self.membership(&body.session, &user.alias, false)?;
                if session.stopped.load(Ordering::SeqCst) {
                    return Err(Error::Denied);
                }
                cancel.check()?;
                let skipped = self.files.publish(
                    &self.files.session(&session.owner, &body.session, false)?,
                    &exported,
                )?;
                if skipped > 0 {
                    raw["stderr"] = format!(
                        "{}\n{skipped} files exceeded the publication limit.",
                        raw["stderr"].as_str().unwrap_or("")
                    )
                    .into();
                }
            }
            Ok(raw)
        }
        .await;
        state.last = Instant::now();
        if result.is_err() {
            session.stopped.store(true, Ordering::SeqCst);
            let _ = self.backend.retire(&session.worker).await;
            let _ = self.persist_stop(
                &body.session,
                session.cells_count.load(Ordering::SeqCst) > 0,
            );
        }
        result
    }
    pub async fn run_reaper(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> std::result::Result<(), &'static str> {
        if self.reconcile().await.is_err() {
            eprintln!("DS session reconciliation incomplete; affected sessions reset on use");
        }
        loop {
            tokio::select! {_=tokio::time::sleep(Duration::from_millis(500))=>{},_=shutdown.changed()=>{break}}
            let ids = self
                .sessions
                .lock()
                .await
                .keys()
                .cloned()
                .collect::<Vec<_>>();
            for id in ids {
                let session = self.sessions.lock().await.get(&id).cloned();
                let Some(session) = session else { continue };
                let revoked =
                    self.membership(&id, &session.owner, false)
                        .map_or(true, |(_, members)| {
                            members
                                .iter()
                                .any(|m| self.auth.current(m, session.created).is_err())
                        });
                let idle = session
                    .state
                    .try_lock()
                    .is_ok_and(|s| s.last.elapsed() > Duration::from_secs(3600));
                if revoked || idle || session.stopped.load(Ordering::SeqCst) {
                    let _ = self.shutdown(&id).await;
                }
            }
        }
        let ids = self
            .sessions
            .lock()
            .await
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        for id in ids {
            self.shutdown(&id)
                .await
                .map_err(|_| "worker shutdown failed")?;
        }
        Ok(())
    }
    async fn route(self: Arc<Self>, request: Request, cancel: Arc<Cancellation>) -> Result<Value> {
        let (parts, body) = request.into_parts();
        let method = &parts.method;
        let path = parts.uri.path();
        let headers = &parts.headers;
        if headers.get_all("authorization").iter().count() > 1
            || headers.get_all("x-service-token").iter().count() > 1
        {
            return Err(Error::Denied);
        }
        if path == "/exec" && method == Method::POST {
            let bytes = bounded_body(body, 1048576).await?;
            return self
                .execute(
                    headers.clone(),
                    serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?,
                    &cancel,
                )
                .await;
        }
        if path == "/sessions" && method == Method::GET {
            let user = self.auth.verify(headers, "session.list", None)?;
            let map = self.sessions.lock().await;
            let mut rows = Vec::new();
            for (id, s) in map.iter() {
                if let Ok((_, members)) = self.membership(id, &user.alias, false) {
                    let idle = s
                        .state
                        .try_lock()
                        .map(|state| state.last.elapsed().as_secs())
                        .unwrap_or(0);
                    rows.push(json!({"session":id,"owner":s.owner,"participants":members,"cells":s.cells_count.load(Ordering::SeqCst),"idle_seconds":idle}));
                }
            }
            return Ok(json!(rows));
        }
        let pieces = path.split('/').collect::<Vec<_>>();
        if pieces.len() < 3
            || pieces.len() > 4
            || pieces[1] != "sessions"
            || !valid_session(pieces[2])
        {
            return Err(Error::Invalid);
        }
        let id = pieces[2];
        let suffix = pieces.get(3).copied().unwrap_or("");
        let operation = match (method.as_str(), suffix) {
            ("POST", "save" | "data" | "admission") => "store",
            ("GET", "admission") => "session.read",
            ("DELETE", "" | "data" | "members") | ("PUT", "members") => "session.manage",
            _ => return Err(Error::Denied),
        };
        let user = self.auth.verify(headers, operation, Some(id))?;
        let (owner, members) = self.membership(
            id,
            &user.alias,
            method == Method::POST && ["admission", "data"].contains(&suffix),
        )?;
        match (method.as_str(), suffix) {
            ("GET" | "POST", "admission") => {
                Ok(json!({"owner":owner,"kernel_reset":self.reset_flag(id)?}))
            }
            ("DELETE", "") => {
                self.auth
                    .allowed(&user, "destroy", id, Some(&owner), &members)?;
                self.auth.verify(headers, operation, Some(id))?;
                let stopped = self.shutdown(id).await?;
                self.forget(id)?;
                Ok(json!({"stopped":stopped}))
            }
            ("PUT" | "DELETE", "members") => {
                if owner != user.alias || id.starts_with("dm-") {
                    return Err(Error::Denied);
                }
                let bytes = bounded_body(body, 1024).await?;
                let member: Member = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
                let member = member.email.trim().to_lowercase();
                if member == owner || member.len() > 254 || !member.contains('@') {
                    return Err(Error::Invalid);
                }
                let remove = method == Method::DELETE;
                if !remove {
                    self.auth.eligible(&member)?;
                }
                self.auth.verify(headers, operation, Some(id))?;
                let updated = {
                    let mut db = self.registry.lock()?;
                    let tx =
                        db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                    let (current, raw): (String, String) =
                        tx.query_row("SELECT owner,members FROM sessions WHERE id=?", [id], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?;
                    if current != user.alias {
                        return Err(Error::Denied);
                    }
                    let mut members: Vec<String> =
                        serde_json::from_str(&raw).map_err(|_| Error::Unavailable)?;
                    members.retain(|v| v != &member);
                    if !remove {
                        members.push(member)
                    }
                    members.sort();
                    members.dedup();
                    if members.len() > 256 {
                        return Err(Error::Invalid);
                    }
                    tx.execute(
                        "UPDATE sessions SET members=? WHERE id=?",
                        params![json!(members).to_string(), id],
                    )?;
                    tx.commit()?;
                    members
                };
                if remove {
                    self.shutdown(id).await?;
                }
                Ok(if remove {
                    json!({"members":updated,"stopped":true})
                } else {
                    json!({"members":updated})
                })
            }
            ("POST", "save") => {
                self.auth
                    .allowed(&user, "save", id, Some(&owner), &members)?;
                let bytes = bounded_body(body, 4096).await?;
                let save: Save = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
                if save.title.as_ref().is_some_and(|v| v.chars().count() > 200) {
                    return Err(Error::Invalid);
                }
                let live = self.sessions.lock().await.get(id).cloned();
                // Retained history outlives the worker, so saving works after idle reaping or restart.
                let state = match &live {
                    Some(session) => Some(
                        tokio::time::timeout(Duration::from_secs(5), session.state.lock())
                            .await
                            .map_err(|_| Error::Busy)?,
                    ),
                    None => None,
                };
                let _publication = tokio::select! {
                    guard = self.publication.lock() => guard,
                    _ = cancel.wait() => return Err(Error::Denied),
                };
                self.auth.verify(headers, operation, Some(id))?;
                self.membership(id, &user.alias, false)?;
                let cells: Vec<Value> = match &state {
                    Some(state) => state.cells.iter().map(|(_, c)| c.clone()).collect(),
                    None => self
                        .load_state(id)?
                        .cells
                        .into_iter()
                        .map(|(_, c)| c)
                        .collect(),
                };
                if cells.is_empty() {
                    return Err(Error::Invalid);
                }
                let filename = format!("{}.ipynb", slug(save.title.as_deref().unwrap_or(id), id));
                let notebook = notebook(id, save.title.as_deref(), &cells)?;
                self.files.write(
                    &self.files.session(&owner, id, false)?,
                    &filename,
                    &serde_json::to_vec(&notebook).map_err(|_| Error::Invalid)?,
                )?;
                Ok(json!({"path":self.files.path(&owner,id,&filename)}))
            }
            ("DELETE", "data") => {
                if owner != user.alias {
                    return Err(Error::Denied);
                }
                let query: HashMap<String, String> =
                    serde_urlencoded::from_str(parts.uri.query().unwrap_or(""))
                        .map_err(|_| Error::Invalid)?;
                let name = query.get("name").ok_or(Error::Invalid)?;
                let (stem, ext) = name.rsplit_once('.').ok_or(Error::Invalid)?;
                if !stem.strip_prefix("asset-").is_some_and(|v| {
                    v.len() == 16
                        && v.bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                }) || !["csv", "tsv", "parquet", "json", "jsonl", "txt", "zip", "gz"]
                    .contains(&ext)
                {
                    return Err(Error::Invalid);
                }
                // Keep creation excluded until the old worker is drained and the asset removed.
                let mut sessions = self.sessions.lock().await;
                let session = sessions.get(id).cloned();
                let stopped = self.stop_locked(&mut sessions, id).await?;
                if let Some(s) = &session {
                    let _guard = s.state.lock().await;
                }
                self.auth.verify(headers, operation, Some(id))?;
                self.membership(id, &user.alias, false)?;
                let _publication = tokio::select! {
                    guard = self.publication.lock() => guard,
                    _ = cancel.wait() => return Err(Error::Denied),
                };
                self.auth.verify(headers, operation, Some(id))?;
                self.membership(id, &user.alias, false)?;
                self.files
                    .remove(&self.files.session(&owner, id, false)?, name)?;
                Ok(json!({"removed":true,"worker_stopped":stopped}))
            }
            ("POST", "data") => {
                self.upload(
                    headers,
                    id,
                    &user,
                    &owner,
                    &members,
                    parts.uri.query().unwrap_or(""),
                    body,
                    &cancel,
                )
                .await
            }
            _ => Err(Error::Denied),
        }
    }
}
fn validate_result(raw: &Value) -> Result<()> {
    for name in ["stdout", "stderr"] {
        if raw[name].as_str().is_none_or(|v| v.len() > 200000) {
            return Err(Error::Invalid);
        }
    }
    for (name, max) in [("results", 128), ("images", 6)] {
        if raw[name]
            .as_array()
            .is_none_or(|v| v.len() > max || v.iter().any(|v| !v.is_string()))
        {
            return Err(Error::Invalid);
        }
    }
    if !raw["timed_out"].is_boolean()
        || !raw["truncated"].is_boolean()
        || (!raw["error"].is_null() && !raw["error"].is_object())
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn notebook(id: &str, title: Option<&str>, cells: &[Value]) -> Result<Value> {
    let mut output = vec![
        json!({"cell_type":"markdown","id":uuid::Uuid::new_v4().simple().to_string(),"metadata":{},"source":format!("# {}\n\nGenerated from a Discord conversation (session `{id}`).",title.unwrap_or(id))}),
    ];
    for (i, cell) in cells.iter().enumerate() {
        let r = &cell["result"];
        validate_result(r)?;
        let mut outputs = Vec::new();
        for name in ["stdout", "stderr"] {
            if let Some(text) = r[name].as_str().filter(|v| !v.is_empty()) {
                outputs.push(json!({"output_type":"stream","name":name,"text":text}));
            }
        }
        for text in r["results"].as_array().ok_or(Error::Invalid)? {
            outputs.push(json!({"output_type":"execute_result","execution_count":i+1,"data":{"text/plain":text},"metadata":{}}));
        }
        for png in r["images"].as_array().ok_or(Error::Invalid)? {
            outputs
                .push(json!({"output_type":"display_data","data":{"image/png":png},"metadata":{}}));
        }
        if let Some(error) = r["error"].as_object() {
            outputs.push(json!({"output_type":"error","ename":error.get("ename").and_then(Value::as_str).ok_or(Error::Invalid)?,"evalue":error.get("evalue").and_then(Value::as_str).ok_or(Error::Invalid)?,"traceback":error.get("traceback").cloned().unwrap_or(json!([]))}));
        }
        output.push(json!({"cell_type":"code","id":uuid::Uuid::new_v4().simple().to_string(),"metadata":{},"execution_count":i+1,"source":cell["code"],"outputs":outputs}));
    }
    Ok(
        json!({"nbformat":4,"nbformat_minor":5,"metadata":{"kernelspec":{"name":"python3","display_name":"Python 3","language":"python"}},"cells":output}),
    )
}
async fn bounded_body(body: axum::body::Body, limit: usize) -> Result<axum::body::Bytes> {
    tokio::time::timeout(Duration::from_secs(5), to_bytes(body, limit))
        .await
        .map_err(|_| Error::Invalid)?
        .map_err(|_| Error::Invalid)
}
async fn invoke(State(service): State<Arc<Supervisor>>, request: Request) -> Response {
    if request.uri().to_string().len() > 4096
        || request
            .headers()
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len())
            .sum::<usize>()
            > 32768
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if request.uri().path() == "/healthz" && request.method() == Method::GET {
        let sessions = service.sessions.lock().await.len();
        return Json(json!({"status":"ok","version":"native","sessions":sessions,"max_upload_bytes":MAX_UPLOAD_BYTES}))
            .into_response();
    }
    let Ok(permit) = service.budget.clone().try_acquire_owned() else {
        return busy();
    };
    let cancel = Arc::new(Cancellation {
        cancelled: AtomicBool::new(false),
        wake: tokio::sync::Notify::new(),
        refused: std::sync::OnceLock::new(),
    });
    let outcome = cancel.clone();
    let _cancellation = CancelOnDrop(cancel.clone());
    let task = tokio::spawn(async move {
        let _permit = permit;
        service.route(request, cancel).await
    });
    let result = task.await;
    let mut response = match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(Error::Busy)) => busy(),
        Ok(Err(Error::Invalid)) if outcome.refused.get().is_some() => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({"detail": outcome.refused.get().map(|r| r.detail())})),
        )
            .into_response(),
        result => {
            let status = match result {
                Ok(Err(Error::Denied)) => StatusCode::FORBIDDEN,
                Ok(Err(Error::Invalid)) => StatusCode::BAD_REQUEST,
                Ok(Err(Error::Missing)) => StatusCode::NOT_FOUND,
                Ok(Err(Error::Conflict)) => StatusCode::CONFLICT,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            (status, Json(json!({"detail":"Session request refused"}))).into_response()
        }
    };
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
fn busy() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [("retry-after", "1")],
        Json(json!({"detail":"Supervisor busy"})),
    )
        .into_response()
}
pub fn router(service: Arc<Supervisor>) -> Router {
    Router::new().fallback(invoke).with_state(service)
}

impl Supervisor {
    #[allow(clippy::too_many_arguments)]
    async fn upload(
        &self,
        headers: &HeaderMap,
        id: &str,
        user: &SessionUser,
        owner: &str,
        members: &[String],
        query: &str,
        mut body: axum::body::Body,
        cancel: &Cancellation,
    ) -> Result<Value> {
        use http_body_util::BodyExt;
        use tokio::io::AsyncWriteExt;
        self.auth.allowed(user, "store", id, Some(owner), members)?;
        let query: HashMap<String, String> =
            serde_urlencoded::from_str(query).map_err(|_| Error::Invalid)?;
        let name = query
            .get("name")
            .filter(|v| v.len() <= 200 && !v.contains(['/', '\\', '\0']))
            .ok_or(Error::Invalid)?;
        let (stem, extension) = name.rsplit_once('.').ok_or(Error::Invalid)?;
        let extension = extension.to_lowercase();
        if !["csv", "tsv", "parquet", "json", "jsonl", "txt", "zip", "gz"]
            .contains(&extension.as_str())
        {
            return Err(Error::Invalid);
        }
        let name = format!("{}.{}", slug(stem, "data"), extension);
        let declared = headers
            .get("content-length")
            .map(|v| {
                v.to_str()
                    .map_err(|_| Error::Invalid)?
                    .parse::<u64>()
                    .map_err(|_| Error::Invalid)
            })
            .transpose()?;
        if declared.is_some_and(|v| v > MAX_UPLOAD_BYTES) {
            return Err(Error::Invalid);
        }
        let publication = tokio::select! {
            guard = self.publication.lock() => guard,
            _ = cancel.wait() => return Err(Error::Denied),
        };
        self.auth.verify(headers, "store", Some(id))?;
        self.membership(id, &user.alias, false)?;
        cancel.check()?;
        let dir = self.files.session(owner, id, true)?;
        self.files.room(&dir, declared.unwrap_or(0))?;
        let mut upload = self.files.begin_upload(dir)?;
        let mut file = tokio::fs::File::from_std(upload.file.take().ok_or(Error::Unavailable)?);
        let mut size = 0u64;
        let mut checked = 0u64;
        tokio::time::timeout(Duration::from_secs(240), async {
            loop {
                let frame = tokio::select! { value = body.frame() => value, _ = cancel.wait() => return Err(Error::Denied) };
                let Some(frame) = frame else {break};
                let frame = frame.map_err(|_| Error::Invalid)?;
                if let Ok(bytes) = frame.into_data() {
                    size += bytes.len() as u64;
                    if size > MAX_UPLOAD_BYTES {
                        return Err(Error::Invalid);
                    }
                    file.write_all(&bytes)
                        .await
                        .map_err(|_| Error::Unavailable)?;
                    if size - checked >= 4 * 1024 * 1024 {
                        file.flush().await.map_err(|_| Error::Unavailable)?;
                        self.auth.verify(headers, "store", Some(id))?;
                        self.membership(id, &user.alias, false)?;
                        self.files.upload_room(&upload)?;
                        checked = size;
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| Error::Unavailable)??;
        file.flush().await.map_err(|_| Error::Unavailable)?;
        file.sync_all().await.map_err(|_| Error::Unavailable)?;
        drop(file);
        if declared.is_some_and(|v| v != size) {
            return Err(Error::Invalid);
        }
        // Content, not the name, decides: see upload_scan.rs. Nothing reaches the session
        // directory under its real name until this passes.
        let mut written = upload.reopen()?;
        let verdict =
            tokio::task::spawn_blocking(move || crate::upload_scan::inspect(&mut written))
                .await
                .map_err(|_| Error::Unavailable)?;
        if let Err(refusal) = verdict {
            crate::metrics::count(crate::metrics::Count::UploadsRefused);
            let _ = cancel.refused.set(refusal);
            return Err(Error::Invalid);
        }
        self.auth.verify(headers, "store", Some(id))?;
        self.membership(id, &user.alias, false)?;
        cancel.check()?;
        self.files.promote(&upload, &name)?;
        drop(publication);
        let live = self.sessions.lock().await.get(id).cloned();
        if let Some(session) = live {
            let _guard = tokio::time::timeout(Duration::from_secs(5), session.state.lock())
                .await
                .map_err(|_| Error::Busy)?;
            self.auth.verify(headers, "store", Some(id))?;
            self.membership(id, &user.alias, false)?;
            if !session.stopped.load(Ordering::SeqCst) {
                self.call(&session, "sync", None).await?;
            }
        }
        Ok(json!({"path":self.files.path(owner,id,&name),"bytes":size}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn s(v: &str) -> String {
        v.to_owned()
    }
    #[test]
    fn reconciliation_adopts_tracked_workers_and_resets_the_rest() {
        let rows = vec![
            (s("thread-a"), s("w1")),
            (s("thread-b"), s("w2")),
            (s("thread-c"), s("")),
            (s("thread-d"), s("w1")),
        ];
        let live = vec![s("w1"), s("w9")];
        let plan = plan_reconciliation(&rows, Some(&live));
        assert_eq!(plan.adopted, vec![s("thread-a")]);
        assert_eq!(
            plan.reset,
            vec![s("thread-b"), s("thread-c"), s("thread-d")]
        );
        assert_eq!(plan.orphans, vec![s("w9")]);
        // A transport that cannot enumerate workers adopts nothing and retires nothing.
        let plan = plan_reconciliation(&rows, None);
        assert!(plan.adopted.is_empty() && plan.orphans.is_empty());
        assert_eq!(plan.reset.len(), 4);
    }
    #[tokio::test]
    async fn admission_waits_for_a_slot_then_refuses() {
        let admission = Arc::new(Admission::new());
        let never = std::future::pending::<()>;
        let wait = Duration::from_millis(300);
        admission.admit("alice", wait, never()).await.unwrap();
        admission.admit("alice", wait, never()).await.unwrap();
        // Third caller waits; a release within the window admits it.
        let waiting = admission.clone();
        let third = tokio::spawn(async move { waiting.admit("alice", wait, never()).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!third.is_finished());
        admission.release("alice").await;
        assert!(third.await.unwrap().is_ok());
        // Nobody releases: the fourth caller is refused after the window.
        let started = Instant::now();
        assert!(matches!(
            admission.admit("alice", wait, never()).await,
            Err(Error::Busy)
        ));
        assert!(started.elapsed() >= wait);
        // Cancellation ends the wait without admitting.
        assert!(matches!(
            admission.admit("alice", wait, std::future::ready(())).await,
            Err(Error::Denied)
        ));
        // Other users are independent.
        admission.admit("bob", wait, never()).await.unwrap();
    }
    #[tokio::test]
    async fn admission_rate_limit_refuses_immediately() {
        let admission = Admission::new();
        for _ in 0..Admission::STARTS_PER_MINUTE {
            admission
                .admit("carol", Duration::from_secs(5), std::future::pending())
                .await
                .unwrap();
            admission.release("carol").await;
        }
        let started = Instant::now();
        assert!(matches!(
            admission
                .admit("carol", Duration::from_secs(5), std::future::pending())
                .await,
            Err(Error::Busy)
        ));
        assert!(started.elapsed() < Duration::from_millis(100));
    }
    #[test]
    fn queue_wait_is_bounded_like_the_legacy_setting() {
        assert_eq!(queue_wait(None).unwrap(), Duration::from_secs(5));
        for (value, ok) in [
            ("5", true),
            ("0.5", true),
            ("30", true),
            ("0", false),
            ("31", false),
            ("x", false),
            ("inf", false),
        ] {
            assert_eq!(queue_wait(Some(value)).is_ok(), ok, "{value}");
        }
    }
}
