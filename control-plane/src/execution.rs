//! One bounded dispatcher; ambiguous effects are never replayed automatically.
use crate::{
    Command, Error, Kind, Outcome, Result, Store,
    api::{Api, router},
    graph_provisioner::Graphs,
    resource_auth::ResourceAuth,
    task_auth::TaskAuth,
};
use std::{
    collections::HashMap,
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
};
use tokio::sync::watch;
use uuid::Uuid;

pub type Recheck<'a> = &'a (dyn Fn() -> Result<()> + Send + Sync);
pub type AdapterFuture<'a> = Pin<Box<dyn Future<Output = Result<serde_json::Value>> + Send + 'a>>;

/// Backend adapters receive catalog IDs and a live authorization checkpoint.
/// Invalid, denied and conflict errors mean no effects; other failures may be ambiguous.
pub trait ResourceAdapter: Send + Sync {
    fn kind(&self) -> Kind;
    fn execute<'a>(
        &'a self,
        resource: Uuid,
        operation: Uuid,
        command: Option<Command>,
        check: Recheck<'a>,
    ) -> AdapterFuture<'a>;
    /// Backend reachability for per-capability readiness; never carries identifiers.
    fn probe<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }
}
impl ResourceAdapter for Graphs {
    fn kind(&self) -> Kind {
        Kind::Graph
    }
    fn execute<'a>(
        &'a self,
        resource: Uuid,
        operation: Uuid,
        command: Option<Command>,
        check: Recheck<'a>,
    ) -> AdapterFuture<'a> {
        Box::pin(self.execute_catalog(resource, operation, command, check))
    }
    fn probe<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(self.ping())
    }
}

#[derive(Clone)]
pub struct Executor {
    store: Arc<Mutex<Store>>,
    authority: Arc<ResourceAuth>,
    adapters: HashMap<Kind, Arc<dyn ResourceAdapter>>,
    wakeup: Arc<tokio::sync::Notify>,
    completed: tokio::sync::broadcast::Sender<Uuid>,
    imports: Option<Arc<crate::imports::Imports>>,
    notify: Option<Arc<crate::notify::Notifier>>,
}
impl Executor {
    async fn once(&self) -> Result<bool> {
        let store = self.store.clone();
        let authority = self.authority.clone();
        let selected = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut store = store.lock().map_err(|_| Error::Unavailable)?;
            let Some(work) = store.next_dispatch()? else {
                return Ok(None);
            };
            let id = Uuid::parse_str(&work.operation.id).map_err(|_| Error::Unavailable)?;
            let principal = match authority.dispatch(&work) {
                Ok(principal) => principal,
                Err(Error::Denied | Error::Missing) => {
                    store.reject_dispatch(id)?;
                    return Ok(Some(Err(())));
                }
                Err(Error::Unavailable) => return Ok(None),
                Err(error) => return Err(error),
            };
            let resource =
                Uuid::parse_str(&work.operation.resource_id).map_err(|_| Error::Unavailable)?;
            let kind = store.resource(resource)?.kind;
            match store.claim(&principal, id) {
                Ok(claimed) => Ok(Some(Ok((work, id, resource, kind, claimed)))),
                Err(Error::Denied | Error::Missing | Error::Conflict) => {
                    store.reject_dispatch(id)?;
                    Ok(Some(Err(())))
                }
                Err(error) => Err(error),
            }
        })
        .await
        .map_err(|_| Error::Unavailable)??;
        let Some(selected) = selected else {
            return Ok(false);
        };
        let Ok((work, id, resource, kind, claimed)) = selected else {
            return Ok(true);
        };
        let adapter = self.adapters.get(&kind).ok_or(Error::Unavailable)?;
        let check = || {
            let principal = self.authority.dispatch(&work)?;
            self.store
                .lock()
                .map_err(|_| Error::Unavailable)?
                .recheck_dispatch(&principal, id, claimed.revision)
        };
        let command: Option<Command> = if work.operation.action == "provision" {
            None
        } else {
            Some(serde_json::from_str(&work.arguments).map_err(|_| Error::Unavailable)?)
        };
        let provisioning = work.operation.action == "provision";
        if matches!(command, Some(Command::Delete { .. })) {
            // Drain: running work was asked to stop at submission; wait for it to settle.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
            loop {
                check()?;
                let pending = self
                    .store
                    .lock()
                    .map_err(|_| Error::Unavailable)?
                    .in_flight(resource, id)?;
                if pending == 0 {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    return Err(Error::Conflict);
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        }
        let started = std::time::Instant::now();
        let importing = matches!(command, Some(Command::ImportExecute { .. }));
        let outcome = match (&command, &self.imports) {
            (Some(Command::ImportExecute { plan }), Some(imports)) => match Uuid::parse_str(plan) {
                Ok(plan) => {
                    let principal = self.authority.dispatch(&work)?;
                    imports
                        .execute(&principal, resource, id, plan, &check)
                        .await
                }
                Err(_) => Err(Error::Invalid),
            },
            (Some(Command::ImportExecute { .. }), None) => Err(Error::Unavailable),
            _ => adapter.execute(resource, id, command, &check).await,
        };
        let elapsed = crate::safe::micros(started.elapsed());
        crate::metrics::observe_micros(crate::metrics::Stage::ExecutionDuration, elapsed);
        if provisioning {
            crate::metrics::observe_micros(crate::metrics::Stage::ProvisioningLatency, elapsed);
        }
        let (outcome, result) = match outcome {
            Ok(result) => (Outcome::Succeeded, Some(result)),
            Err(Error::Invalid) => (
                Outcome::Failed,
                Some(serde_json::json!({"error":"query_validation_failed","effects":"none"})),
            ),
            Err(Error::Denied | Error::Conflict) => (
                Outcome::Failed,
                Some(
                    serde_json::json!({"error":"authorization_or_state_changed","effects":"none"}),
                ),
            ),
            // Observed before any backend effect began; after effects start adapters report
            // ambiguity instead, which lands in reconciliation.
            Err(Error::Cancelled) => {
                crate::metrics::count(crate::metrics::Count::CancelledOperations);
                // Imports checkpoint confirmed batches; their partial effects are recorded
                // in the plan's result rather than replayed or hidden.
                let effects = if importing { "checkpointed" } else { "none" };
                (
                    Outcome::Cancelled,
                    Some(serde_json::json!({"error":"cancelled","effects":effects})),
                )
            }
            Err(_) => (Outcome::Unknown, None),
        };
        let store = self.store.clone();
        let stored = result.clone();
        tokio::task::spawn_blocking(move || {
            store
                .lock()
                .map_err(|_| Error::Unavailable)?
                .finish_with_result(id, claimed.revision, outcome, stored)
        })
        .await
        .map_err(|_| Error::Unavailable)??;
        let _ = self.completed.send(id);
        Ok(true)
    }
    pub async fn run(self, stop: watch::Receiver<bool>) -> std::result::Result<(), &'static str> {
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(self.clone().notifications(stop.clone()));
        for _ in 0..crate::bounded_env("CONTROL_DISPATCH_WORKERS", 8, 1..=32) {
            workers.spawn(self.clone().worker(stop.clone()));
        }
        while let Some(result) = workers.join_next().await {
            if !matches!(result, Ok(Ok(()))) {
                workers.abort_all();
                return Err("resource executor failed");
            }
        }
        Ok(())
    }
    async fn notifications(
        self,
        mut stop: watch::Receiver<bool>,
    ) -> std::result::Result<(), &'static str> {
        while !*stop.borrow() {
            if let Some(notifier) = &self.notify {
                let store = self.store.clone();
                let rows = tokio::task::spawn_blocking(move || {
                    store
                        .lock()
                        .map_err(|_| Error::Unavailable)?
                        .pending_notifications()
                })
                .await;
                if let Ok(Ok(rows)) = rows {
                    for (id, body) in rows {
                        if notifier.deliver(&body).await {
                            let store = self.store.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                store
                                    .lock()
                                    .map_err(|_| Error::Unavailable)?
                                    .notification_delivered(&id)
                            })
                            .await;
                        }
                    }
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => (),
                changed = stop.changed() => if changed.is_err() { break; },
            }
        }
        Ok(())
    }
    async fn worker(
        self,
        mut stop: watch::Receiver<bool>,
    ) -> std::result::Result<(), &'static str> {
        while !*stop.borrow() {
            if self
                .once()
                .await
                .map_err(|_| "resource executor storage unavailable")?
            {
                continue;
            }
            tokio::select! {
                _ = self.wakeup.notified() => (),
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => (),
                changed = stop.changed() => if changed.is_err() { break; },
            }
        }
        Ok(())
    }
}
pub fn service(
    graphs: Arc<Graphs>,
    collections: Arc<crate::collection_provisioner::Collections>,
) -> Result<(axum::Router, Executor)> {
    let root =
        PathBuf::from(std::env::var("INGEST_DATA_DIR").unwrap_or_else(|_| "/data/docling".into()));
    let mut store = Store::open(&root.join("graphs/registry.sqlite3"))?;
    store = store.with_limits(crate::Limits {
        total_per_kind: std::env::var("INGEST_GRAPH_STORE_LIMIT")
            .unwrap_or_else(|_| "4".into())
            .parse()
            .map_err(|_| Error::Unavailable)?,
        per_owner_per_kind: std::env::var("INGEST_GRAPH_OWNER_LIMIT")
            .unwrap_or_else(|_| "2".into())
            .parse()
            .map_err(|_| Error::Unavailable)?,
    })?;
    store.require_catalog()?;
    store.recover_interrupted()?;
    let store = Arc::new(Mutex::new(store));
    let authority = Arc::new(ResourceAuth::new(
        TaskAuth::new(
            &std::env::var("INGEST_AGENT_TOKEN_PUBLIC_KEY").map_err(|_| Error::Unavailable)?,
            PathBuf::from("/roster/principals"),
            PathBuf::from(
                std::env::var("AUTH_REVOCATIONS_FILE")
                    .unwrap_or_else(|_| "/roster/revocations.json".into()),
            ),
        )?,
        PathBuf::from("/data/link/bindings.sqlite"),
        PathBuf::from("/run/secrets/graph-actor-token"),
    )?);
    let adapter: Arc<dyn ResourceAdapter> = graphs;
    let mut adapters = HashMap::from([(adapter.kind(), adapter)]);
    if std::env::var("CONTROL_RESOURCE_COLLECTIONS").as_deref() == Ok("true") {
        let adapter: Arc<dyn ResourceAdapter> = Arc::new(
            crate::resource_collections::CollectionAdapter::new(collections, store.clone())?,
        );
        adapters.insert(adapter.kind(), adapter);
    }
    if std::env::var("CONTROL_RESOURCE_POSTGRES").as_deref() == Ok("true") {
        let adapter: Arc<dyn ResourceAdapter> =
            Arc::new(crate::postgres_provisioner::Databases::open(store.clone())?);
        adapters.insert(adapter.kind(), adapter);
    }
    let wakeup = Arc::new(tokio::sync::Notify::new());
    let completed = tokio::sync::broadcast::channel(128).0;
    // Import sources need the DS session registry and workspace; without them plans are
    // refused while status and approval of existing plans keep working.
    let sources: Option<Arc<dyn crate::imports::Sources>> =
        match crate::imports::SessionSources::from_environment() {
            Ok(sources) => Some(Arc::new(sources)),
            Err(_) => None,
        };
    let imports = Arc::new(crate::imports::Imports::new(
        store.clone(),
        &adapters,
        sources,
    )?);
    let api = Api::shared(
        store.clone(),
        Arc::new(authority.clone()),
        adapters.keys().copied().collect(),
        std::env::var("CONTROL_RESOURCE_SHARING").as_deref() == Ok("true"),
        wakeup.clone(),
        completed.clone(),
    )
    .with_adapters(adapters.clone())
    .with_imports(imports.clone())
    .with_reader(Arc::new(crate::reads::DirectReads::new(
        store.clone(),
        Store::open(&root.join("graphs/registry.sqlite3"))?,
        authority.clone(),
        adapters.clone(),
    )?));
    Ok((
        router(api),
        Executor {
            notify: crate::notify::from_environment(),
            store,
            authority,
            adapters,
            wakeup,
            completed,
            imports: Some(imports),
        },
    ))
}
