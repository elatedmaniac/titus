//! Trusted lifecycle broker: fixed workers, verified host cgroups, bounded RPC.
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, Response, body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
};
use hyperlocal::{UnixConnector, Uri};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    convert::Infallible,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore},
    time::timeout,
};

const LABEL: &str = "strands.sandbox-broker";
const MAX_REPLY: usize = 64 * 1024 * 1024;
type Result<T> = std::result::Result<T, &'static str>;
type DockerClient = Client<UnixConnector, Full<Bytes>>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    owner: String,
    session: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    action: String,
    #[serde(default)]
    code: String,
}
fn identifier(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
fn docker_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn field_id(value: &Value) -> Result<String> {
    value
        .get("Id")
        .and_then(Value::as_str)
        .filter(|s| docker_id(s))
        .map(str::to_owned)
        .ok_or("invalid Docker identifier")
}
fn worker_spec(image: &str, volume: &str, instance: &str, body: &Create) -> Value {
    json!({"Image":image,"User":"10004:1000","Cmd":["uvicorn","worker.server:app","--host","127.0.0.1","--port","8101"],
        "Env":[format!("WORKER_OWNER={}",body.owner),format!("WORKER_SESSION={}",body.session),"HOME=/tmp","DS_EXEC_TIMEOUT=120","DS_MAX_SESSIONS=1","OMP_NUM_THREADS=1","OPENBLAS_NUM_THREADS=1","MKL_NUM_THREADS=1","PYTHONDONTWRITEBYTECODE=1"],
        "Labels":{LABEL:instance},"HostConfig":{"Runtime":"runsc-bounded","NetworkMode":"none","ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],"Memory":2147483648u64,"MemorySwap":2147483648u64,"CpuPeriod":100000,"CpuQuota":100000,"PidsLimit":256,"Ulimits":[{"Name":"nproc","Soft":128,"Hard":128},{"Name":"nofile","Soft":1024,"Hard":1024}],"Tmpfs":{"/tmp":"rw,nosuid,nodev,size=256m,uid=10004,gid=1000,mode=700","/workspace":"rw,nosuid,nodev,size=1g,uid=10004,gid=1000,mode=700"},"Mounts":[{"Type":"volume","Source":volume,"Target":"/inputs","ReadOnly":true,"VolumeOptions":{"NoCopy":true,"Subpath":format!("discord/u/{}/{}",body.owner,body.session)}}],"LogConfig":{"Type":"local","Config":{"max-size":"1m","max-file":"2"}}}})
}
fn verify_limits(root: &Path, cid: &str) -> Result<()> {
    if !docker_id(cid) {
        return Err("invalid cgroup identifier");
    }
    let pattern = format!(
        "{}/user.slice/user-*.slice/user@*.service/app.slice/strands-runsc-{cid}",
        root.display()
    );
    let groups: Vec<_> = glob::glob(&pattern)
        .map_err(|_| "invalid cgroup path")?
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| "cgroup inaccessible")?;
    if groups.len() != 1 {
        return Err("sandbox has no verified host cgroup");
    }
    for (name, expected) in [
        ("memory.max", "2147483648"),
        ("memory.swap.max", "0"),
        ("memory.oom.group", "1"),
        ("pids.max", "256"),
        ("cpu.max", "100000 100000"),
    ] {
        if std::fs::read_to_string(groups[0].join(name))
            .map_err(|_| "cgroup inaccessible")?
            .trim()
            != expected
        {
            return Err("sandbox limit missing");
        }
    }
    if std::fs::read_to_string(groups[0].join("cgroup.procs"))
        .map_err(|_| "cgroup inaccessible")?
        .trim()
        .is_empty()
    {
        return Err("empty sandbox cgroup");
    }
    Ok(())
}
fn decode_frames(raw: &[u8]) -> Result<Value> {
    if raw.len() > MAX_REPLY {
        return Err("worker response exceeds limit");
    }
    let mut cursor = 0;
    let mut stdout = Vec::new();
    while cursor < raw.len() {
        let h = raw
            .get(cursor..cursor + 8)
            .ok_or("truncated Docker frame")?;
        if !matches!(h[0], 1 | 2) || h[1..4] != [0, 0, 0] {
            return Err("invalid Docker frame");
        }
        let size = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
        let data = raw
            .get(cursor + 8..cursor + 8 + size)
            .ok_or("invalid Docker frame")?;
        if h[0] == 1 {
            stdout.extend_from_slice(data);
        }
        cursor += 8 + size;
    }
    let value: Value = serde_json::from_slice(&stdout).map_err(|_| "invalid worker JSON")?;
    if !value.is_object() {
        return Err("worker response is not an object");
    }
    Ok(value)
}
struct Worker {
    // Initially a broker-generated name, so ambiguous Docker create failures can be removed.
    cid: Mutex<String>,
    used: Mutex<Instant>,
    call: Mutex<()>,
    deletion: Mutex<()>,
    stopped: AtomicBool,
}
struct Broker {
    docker: DockerClient,
    image: String,
    volume: String,
    instance: String,
    workers: Mutex<HashMap<String, Arc<Worker>>>,
    create: Mutex<()>,
    rpc_slots: Semaphore,
    requests: Arc<Semaphore>,
    closing: AtomicBool,
}
impl Broker {
    async fn raw(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        limit: usize,
    ) -> Result<(u16, Bytes)> {
        timeout(Duration::from_secs(150), async {
            let data = body.map(|b| b.to_string()).unwrap_or_default();
            let uri: hyper::Uri = Uri::new("/var/run/docker.sock", &format!("/v1.47{path}")).into();
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(data)))
                .map_err(|_| "invalid Docker request")?;
            let response = self
                .docker
                .request(request)
                .await
                .map_err(|_| "Docker unavailable")?;
            let status = response.status().as_u16();
            let bytes = Limited::new(response.into_body(), limit)
                .collect()
                .await
                .map_err(|_| "Docker response unavailable or too large")?
                .to_bytes();
            Ok((status, bytes))
        })
        .await
        .map_err(|_| "Docker timed out")?
    }
    async fn api(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let (status, data) = self.raw(method, path, body, 8 * 1024 * 1024).await?;
        if !(200..300).contains(&status) {
            return Err("Docker request rejected");
        }
        if data.is_empty() {
            Ok(Value::Null)
        } else {
            serde_json::from_slice(&data).map_err(|_| "invalid Docker JSON")
        }
    }
    async fn image(&self) -> Result<String> {
        let name: String = form_urlencoded::byte_serialize(self.image.as_bytes()).collect();
        let value = self
            .api(Method::GET, &format!("/images/{name}/json"), None)
            .await?;
        value["Id"]
            .as_str()
            .filter(|s| s.strip_prefix("sha256:").is_some_and(docker_id))
            .map(str::to_owned)
            .ok_or("worker image unavailable")
    }
    async fn remove(&self, cid: &str) -> Result<()> {
        let (status, _) = self
            .raw(
                Method::DELETE,
                &format!("/containers/{cid}?force=true"),
                None,
                1024 * 1024,
            )
            .await?;
        if matches!(status, 204 | 404) {
            Ok(())
        } else {
            Err("worker deletion failed")
        }
    }
    async fn retire(&self, key: &str, row: &Worker) -> Result<()> {
        row.stopped.store(true, Ordering::SeqCst);
        let _deletion = row.deletion.lock().await;
        let cid = row.cid.lock().await.clone();
        self.remove(&cid).await?;
        self.workers.lock().await.remove(key);
        Ok(())
    }
    async fn rpc(&self, cid: &str, payload: Value) -> Result<Value> {
        let _slot = self
            .rpc_slots
            .acquire()
            .await
            .map_err(|_| "broker closing")?;
        let encoded = STANDARD.encode(payload.to_string());
        let entry=self.api(Method::POST,&format!("/containers/{cid}/exec"),Some(json!({"AttachStdout":true,"AttachStderr":true,"Cmd":["python","/app/worker/client.py",encoded],"User":"10004:1000"}))).await?;
        let id = field_id(&entry)?;
        let (status, raw) = self
            .raw(
                Method::POST,
                &format!("/exec/{id}/start"),
                Some(json!({"Detach":false,"Tty":false})),
                MAX_REPLY,
            )
            .await?;
        if status != 200 {
            return Err("worker RPC failed");
        }
        let result = decode_frames(&raw)?;
        let state = self
            .api(Method::GET, &format!("/exec/{id}/json"), None)
            .await?;
        if state["ExitCode"] != 0 || state["Running"] == true {
            return Err("worker RPC failed");
        }
        Ok(result)
    }
    async fn owned_containers(&self) -> Result<Vec<String>> {
        let filters = json!({"label":[format!("{LABEL}={}",self.instance)]}).to_string();
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("all", "true")
            .append_pair("filters", &filters)
            .finish();
        let old = self
            .api(Method::GET, &format!("/containers/json?{query}"), None)
            .await?;
        let mut ids = Vec::new();
        for item in old.as_array().ok_or("invalid worker listing")? {
            // Defense in depth: do not trust a daemon/filter mismatch to select unrelated containers.
            if item["Labels"][LABEL] != self.instance {
                return Err("worker label mismatch");
            }
            ids.push(field_id(item)?);
        }
        Ok(ids)
    }
    async fn startup(&self) -> Result<()> {
        self.image().await?;
        for cid in self.owned_containers().await? {
            self.remove(&cid).await?;
        }
        Ok(())
    }
    async fn reconcile_orphans(&self) -> Result<()> {
        // A timed-out Docker create may commit after an earlier DELETE got 404.
        // Reconcile repeatedly, and never race a tracked in-progress creation.
        let _creation = self.create.lock().await;
        let rows: Vec<_> = self.workers.lock().await.values().cloned().collect();
        let mut tracked = Vec::with_capacity(rows.len());
        for row in rows {
            tracked.push(row.cid.lock().await.clone());
        }
        for cid in self.owned_containers().await? {
            if !tracked.contains(&cid) {
                self.remove(&cid).await?;
            }
        }
        Ok(())
    }
    async fn new_worker(&self, body: Create) -> std::result::Result<Value, (u16, &'static str)> {
        let _creation = self.create.lock().await;
        if self.closing.load(Ordering::SeqCst) {
            return Err((503, "broker closing"));
        }
        if self.workers.lock().await.len() >= 8 {
            return Err((429, "sandbox capacity reached"));
        }
        let image = self.image().await.map_err(|e| (503, e))?;
        let mut random = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut random))
            .map_err(|_| (503, "random source unavailable"))?;
        let key = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let name = format!("strands-worker-{key}");
        let row = Arc::new(Worker {
            cid: Mutex::new(name.clone()),
            used: Mutex::new(Instant::now()),
            call: Mutex::new(()),
            deletion: Mutex::new(()),
            stopped: AtomicBool::new(false),
        });
        self.workers.lock().await.insert(key.clone(), row.clone());
        let result = async {
            let value = self
                .api(
                    Method::POST,
                    &format!("/containers/create?name={name}"),
                    Some(worker_spec(&image, &self.volume, &self.instance, &body)),
                )
                .await?;
            let cid = field_id(&value)?;
            *row.cid.lock().await = cid.clone();
            self.api(Method::POST, &format!("/containers/{cid}/start"), None)
                .await?;
            verify_limits(Path::new("/host-cgroup"), &cid)?;
            for attempt in 0..30 {
                if self.rpc(&cid, json!({"action":"health"})).await.is_ok() {
                    return Ok(json!({"id":key}));
                }
                if attempt < 29 {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
            Err("worker failed readiness")
        };
        match timeout(Duration::from_secs(140), result)
            .await
            .unwrap_or(Err("worker creation timed out"))
        {
            Ok(value) => Ok(value),
            Err(error) => {
                let _ = self.retire(&key, &row).await;
                Err((503, error))
            }
        }
    }
    async fn call_worker(
        &self,
        key: &str,
        body: Call,
    ) -> std::result::Result<Value, (u16, &'static str)> {
        let row = self
            .workers
            .lock()
            .await
            .get(key)
            .cloned()
            .ok_or((404, "no worker"))?;
        let _call = row.call.lock().await;
        if row.stopped.load(Ordering::SeqCst) {
            return Err((404, "no worker"));
        }
        *row.used.lock().await = Instant::now();
        let cid = row.cid.lock().await.clone();
        let result = async {
            verify_limits(Path::new("/host-cgroup"), &cid)?;
            self.rpc(&cid, json!({"action":body.action,"code":body.code}))
                .await
        };
        let result = timeout(Duration::from_secs(140), result)
            .await
            .unwrap_or(Err("worker RPC timed out"));
        *row.used.lock().await = Instant::now();
        if result.is_err()
            || result
                .as_ref()
                .is_ok_and(|r| body.action == "exec" && r["timed_out"] == true)
        {
            self.retire(key, &row).await.map_err(|e| (503, e))?;
        }
        result.map_err(|e| (503, e))
    }
    async fn route(
        &self,
        method: Method,
        path: String,
        data: Bytes,
    ) -> std::result::Result<Value, (u16, &'static str)> {
        match (method.as_str(), path.as_str()) {
            ("GET", "/healthz") => self
                .image()
                .await
                .map(|_| json!({"ok":true}))
                .map_err(|e| (503, e)),
            ("POST", "/workers") => {
                let body: Create =
                    serde_json::from_slice(&data).map_err(|_| (422, "invalid worker request"))?;
                if !identifier(&body.owner, 80) || !identifier(&body.session, 64) {
                    return Err((422, "invalid session identity"));
                }
                self.new_worker(body).await
            }
            _ => {
                let path = path.strip_prefix("/workers/").ok_or((404, "not found"))?;
                let (key, call) = path
                    .strip_suffix("/call")
                    .map(|k| (k, true))
                    .unwrap_or((path, false));
                if !identifier(key, 32) || key.len() != 32 {
                    return Err((404, "no worker"));
                }
                if method == Method::POST && call {
                    let body: Call =
                        serde_json::from_slice(&data).map_err(|_| (422, "invalid call"))?;
                    if !matches!(body.action.as_str(), "exec" | "sync" | "export")
                        || body.code.chars().count() > 100_000
                    {
                        return Err((422, "invalid call"));
                    }
                    self.call_worker(key, body).await
                } else if method == Method::DELETE && !call {
                    let row = self.workers.lock().await.get(key).cloned();
                    if let Some(ref row) = row {
                        self.retire(key, row).await.map_err(|e| (503, e))?;
                    }
                    Ok(json!({"stopped":row.is_some()}))
                } else {
                    Err((405, "method not allowed"))
                }
            }
        }
    }
    async fn reap(&self) {
        if self.reconcile_orphans().await.is_err() {
            eprintln!("orphan reconciliation pending");
        }
        let rows: Vec<_> = self
            .workers
            .lock()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, row) in rows {
            let Ok(_call) = row.call.try_lock() else {
                continue;
            };
            if !row.stopped.load(Ordering::SeqCst)
                && row.used.lock().await.elapsed() <= Duration::from_secs(3600)
            {
                continue;
            }
            if self.retire(&key, &row).await.is_err() {
                eprintln!("worker cleanup pending");
            }
        }
    }
}
fn response(status: u16, value: Value) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(value.to_string())));
    *r.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/json"),
    );
    r
}
async fn serve(
    broker: Arc<Broker>,
    request: Request<Incoming>,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    let Ok(permit) = broker.requests.clone().try_acquire_owned() else {
        return Ok(response(503, json!({"detail":"broker busy"})));
    };
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let body = timeout(
        Duration::from_secs(10),
        Limited::new(request.into_body(), 1024 * 1024).collect(),
    )
    .await;
    let data = match body {
        Ok(Ok(b)) => b.to_bytes(),
        _ => {
            return Ok(response(
                413,
                json!({"detail":"request body unavailable or too large"}),
            ));
        }
    };
    // The operation owns its lifetime; HTTP cancellation cannot interrupt Docker
    // create/delete halfway through. If its receiver disappears, retire its lease.
    let (sender, receiver) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _permit = permit;
        let creating = method == Method::POST && path == "/workers";
        let called = if method == Method::POST {
            path.strip_prefix("/workers/")
                .and_then(|s| s.strip_suffix("/call"))
                .map(str::to_owned)
        } else {
            None
        };
        let result = broker.route(method, path, data).await;
        if let Err(undelivered) = sender.send(result) {
            let key = if creating {
                undelivered
                    .ok()
                    .and_then(|v| v["id"].as_str().map(str::to_owned))
            } else {
                called
            };
            if let Some(key) = key {
                let row = broker.workers.lock().await.get(&key).cloned();
                if let Some(row) = row {
                    let _ = broker.retire(&key, &row).await;
                }
            }
        }
    });
    let result = receiver.await.unwrap_or(Err((503, "broker task failed")));
    Ok(match result {
        Ok(value) => response(200, value),
        Err((status, error)) => {
            if status == 503 {
                eprintln!("sandbox failure: {error}");
            }
            response(
                status,
                json!({"detail":if status==503 {"sandbox unavailable; cleanup will be retried"} else {error}}),
            )
        }
    })
}
async fn healthcheck() -> Result<()> {
    timeout(Duration::from_secs(4), async {
        let stream = TcpStream::connect("127.0.0.1:8112")
            .await
            .map_err(|_| "health unavailable")?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| "health unavailable")?;
        tokio::spawn(async {
            let _ = connection.await;
        });
        let request = Request::builder()
            .uri("/healthz")
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .map_err(|_| "health unavailable")?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| "health unavailable")?;
        if response.status() == 200 {
            Ok(())
        } else {
            Err("health unavailable")
        }
    })
    .await
    .map_err(|_| "health timeout")?
}
async fn raw_headers_safe(stream: &TcpStream) -> bool {
    let mut buffer = [0u8; 32768];
    timeout(Duration::from_secs(10), async {
        loop {
            let Ok(n) = stream.peek(&mut buffer).await else {
                return false;
            };
            if n == 0 {
                return false;
            }
            if let Some(end) = buffer[..n].windows(2).position(|pair| pair == b"\r\n") {
                if end > 8190 || buffer[..end].contains(&b'#') {
                    return false;
                }
                if buffer[..n].windows(4).any(|part| part == b"\r\n\r\n") {
                    return true;
                }
            } else if n >= 8192 {
                return false;
            }
            if n == buffer.len() {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or(false)
}

/// Broker error: HTTP-style status and a fixed, credential-free reason.
pub type ServiceError = (u16, &'static str);

/// In-process lifecycle authority shared by the native supervisor and the compatibility socket.
#[derive(Clone)]
pub struct Service {
    broker: Arc<Broker>,
    reaper: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}
impl Service {
    /// Configure from the environment, retire stale labelled containers, and start the reaper.
    pub async fn open() -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let broker = configured()?;
        broker.startup().await?;
        let reaper_broker = broker.clone();
        let reaper = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                reaper_broker.reap().await;
            }
        });
        Ok(Self {
            broker,
            reaper: Arc::new(Mutex::new(Some(reaper))),
        })
    }
    /// The worker image is resolvable and the broker accepts work.
    pub async fn healthy(&self) -> bool {
        !self.broker.closing.load(Ordering::SeqCst) && self.broker.image().await.is_ok()
    }
    /// Create a fixed worker for one session directory; returns the opaque worker key.
    pub async fn create(
        &self,
        owner: &str,
        session: &str,
    ) -> std::result::Result<String, ServiceError> {
        let data = Bytes::from(json!({"owner":owner,"session":session}).to_string());
        let value = self
            .broker
            .route(Method::POST, "/workers".into(), data)
            .await?;
        value["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or((503, "invalid worker identifier"))
    }
    /// Run one bounded worker action (`exec`, `sync` or `export`).
    pub async fn call(
        &self,
        key: &str,
        action: &str,
        code: &str,
    ) -> std::result::Result<Value, ServiceError> {
        let data = Bytes::from(json!({"action":action,"code":code}).to_string());
        self.broker
            .route(Method::POST, format!("/workers/{key}/call"), data)
            .await
    }
    /// Retire a worker; `Ok(false)` when it was already gone.
    pub async fn retire(&self, key: &str) -> std::result::Result<bool, ServiceError> {
        let value = self
            .broker
            .route(Method::DELETE, format!("/workers/{key}"), Bytes::new())
            .await?;
        Ok(value["stopped"] == true)
    }
    /// Keys of workers this instance tracks and has not stopped.
    pub async fn live(&self) -> Vec<String> {
        let rows: Vec<_> = self
            .broker
            .workers
            .lock()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        rows.into_iter()
            .filter(|(_, row)| !row.stopped.load(Ordering::SeqCst))
            .map(|(key, _)| key)
            .collect()
    }
    /// Stop accepting work, stop the reaper, and retire every worker.
    pub async fn close(&self) {
        self.broker.closing.store(true, Ordering::SeqCst);
        if let Some(reaper) = self.reaper.lock().await.take() {
            reaper.abort();
            let _ = reaper.await;
        }
        let _creation = self.broker.create.lock().await;
        let rows: Vec<_> = self
            .broker
            .workers
            .lock()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, row) in rows {
            if self.broker.retire(&key, &row).await.is_err() {
                eprintln!("worker cleanup deferred to next startup");
            }
        }
    }
}

pub async fn run_tcp() -> std::result::Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return healthcheck().await.map_err(Into::into);
    }
    let broker = configured()?;
    broker.startup().await?;
    let listener = TcpListener::bind("0.0.0.0:8112").await?;
    let mut signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let reaper_broker = broker.clone();
    let reaper = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            reaper_broker.reap().await;
        }
    });
    let slots = Arc::new(Semaphore::new(64));
    loop {
        tokio::select! {
            _=signal.recv()=>break,
            _=tokio::signal::ctrl_c()=>break,

            accepted=listener.accept()=> {
                let (stream,_)=accepted?; let Ok(permit)=slots.clone().try_acquire_owned() else {continue;}; let b=broker.clone();
                tokio::spawn(async move { let _permit=permit; if !raw_headers_safe(&stream).await { return; } let _=timeout(Duration::from_secs(310),hyper::server::conn::http1::Builder::new().keep_alive(false).max_buf_size(32768).serve_connection(TokioIo::new(stream),service_fn(move|r|serve(b.clone(),r)))).await; });
            }
        }
    }
    broker.closing.store(true, Ordering::SeqCst);
    reaper.abort();
    let _ = reaper.await;
    let _creation = broker.create.lock().await;
    let rows: Vec<_> = broker
        .workers
        .lock()
        .await
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (key, row) in rows {
        if broker.retire(&key, &row).await.is_err() {
            eprintln!("worker cleanup deferred to next startup");
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests;

fn configured() -> std::result::Result<Arc<Broker>, Box<dyn std::error::Error>> {
    let broker = Arc::new(Broker {
        docker: Client::builder(TokioExecutor::new()).build(UnixConnector),
        image: std::env::var("BROKER_IMAGE")
            .unwrap_or_else(|_| "strands-agents-ds-worker:latest".into()),
        volume: std::env::var("BROKER_INPUT_VOLUME")?,
        instance: std::env::var("BROKER_INSTANCE").unwrap_or_else(|_| "production".into()),
        workers: Mutex::new(HashMap::new()),
        create: Mutex::new(()),
        rpc_slots: Semaphore::new(2),
        requests: Arc::new(Semaphore::new(32)),
        closing: AtomicBool::new(false),
    });
    Ok(broker)
}

/// Serve only on a private, shared filesystem socket; never expose this on the gateway listener.
pub async fn run_unix(
    path: &Path,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let service = Service::open().await?;
    // Keep the future `Send`: hold a plain message, not a boxed error, across the close.
    let served = serve_unix(&service, path, shutdown)
        .await
        .map_err(|error| error.to_string());
    service.close().await;
    served.map_err(Into::into)
}

/// Serve an already-open broker on the compatibility socket; the caller owns its lifetime.
pub async fn serve_unix(
    service: &Service,
    path: &Path,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};
    let parent = path.parent().ok_or("socket parent required")?;
    let metadata = std::fs::symlink_metadata(parent)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o027 != 0 {
        return Err("socket directory must deny group writes and all other access".into());
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket() || UnixStream::connect(path).await.is_ok() {
            return Err("socket path occupied".into());
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    let broker = service.broker.clone();
    let slots = Arc::new(Semaphore::new(64));
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream,_) = accepted?;
                let Ok(permit) = slots.clone().try_acquire_owned() else {continue;};
                let broker=broker.clone();
                tokio::spawn(async move {
                    let _permit=permit;
                    let Some(stream)=unix_headers_safe(stream).await else{return;};
                    let _=timeout(Duration::from_secs(310),hyper::server::conn::http1::Builder::new().keep_alive(false).max_buf_size(32768).serve_connection(TokioIo::new(stream),service_fn(move |r|serve(broker.clone(),r)))).await;
                });
            }
        }
    }
    std::fs::remove_file(path)?;
    Ok(())
}

async fn unix_headers_safe(
    mut stream: tokio::net::UnixStream,
) -> Option<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> {
    use tokio::io::AsyncReadExt;
    let data = timeout(Duration::from_secs(10), async {
        let mut data = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 || data.len() + n > 32768 {
                return None;
            }
            data.extend_from_slice(&chunk[..n]);
            if let Some(end) = data.windows(2).position(|pair| pair == b"\r\n") {
                if end > 8190 || data[..end].contains(&b'#') {
                    return None;
                }
                if data.windows(4).any(|part| part == b"\r\n\r\n") {
                    return Some(data);
                }
            } else if data.len() >= 8192 {
                return None;
            }
        }
    })
    .await
    .ok()??;
    let (reader, writer) = stream.into_split();
    Some(tokio::io::join(
        std::io::Cursor::new(data).chain(reader),
        writer,
    ))
}
