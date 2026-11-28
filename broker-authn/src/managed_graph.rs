//! Registry-authorized graph routing. The caller can select a UUID, never a host.
use crate::{adapters::GraphAdapter, production::secret, runtime::Failure, strict, workload};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Path, Request, State},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;

struct Gateway {
    client: reqwest::Client,
    resolver: String,
    broker_token: String,
    actor_token: String,
    /// Workload verification keys; absent only on deployments still using static secrets.
    keys: Option<Value>,
    budget: Semaphore,
}
/// Callers of the gateway: the agent and the ingestion service.
const CALLERS: [&str; 2] = ["discord-bot", "docling-ingest"];
fn configured_keys() -> Option<Value> {
    [
        "WORKLOAD_TOKEN_PUBLIC_KEY",
        "AGENT_TOKEN_PUBLIC_KEY",
        "INGEST_AGENT_TOKEN_PUBLIC_KEY",
        "DS_AGENT_TOKEN_PUBLIC_KEY",
    ]
    .iter()
    .find_map(|name| {
        std::env::var(name)
            .ok()
            .and_then(|v| workload::keys_from(&v))
    })
}
/// A configured static secret, or `None` when it is absent (the post-migration state).
fn optional_secret(path: &str) -> Option<String> {
    secret(path).ok().filter(|v| v.len() >= 32)
}

pub fn router() -> Result<Router, Box<dyn std::error::Error>> {
    let Ok(resolver) = std::env::var("GRAPH_RESOLVER_URL") else {
        return Ok(Router::new());
    };
    // The provisioner answers over TLS only (docs/encryption.md). On loopback it is a listener
    // of this process, and its certificate names that address too.
    if ![
        "https://rag-provisioner:8120/internal/graphs",
        "https://127.0.0.1:8120/internal/graphs",
    ]
    .contains(&resolver.as_str())
    {
        return Err("invalid managed graph resolver".into());
    }
    let gateway = Gateway {
        client: crate::tls::client(std::path::Path::new(crate::tls::CA))?
            .timeout(Duration::from_secs(5))
            .build()?,
        resolver,
        broker_token: "/run/graph-broker/token".into(),
        actor_token: "/run/secrets/graph-actor-token".into(),
        keys: configured_keys(),
        budget: Semaphore::new(4),
    };
    Ok(Router::new()
        .route("/graphs/{id}/{operation}", post(invoke))
        .route("/graphs-readyz", get(ready))
        .with_state(Arc::new(gateway)))
}

async fn bounded(mut response: reqwest::Response) -> Result<Value, Failure> {
    let status = response.status().as_u16();
    if status != 200 {
        return Err(Failure(
            if matches!(status, 403 | 404 | 410) {
                status
            } else {
                503
            },
            "graph_authorization_or_runtime_unavailable",
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| Failure(503, "registry_unavailable"))?
    {
        if bytes.len() + chunk.len() > 4096 {
            return Err(Failure(503, "registry_response"));
        }
        bytes.extend(chunk);
    }
    strict::parse(&bytes).map_err(|_| Failure(503, "registry_response"))
}

impl Gateway {
    async fn resolve(
        &self,
        id: &str,
        operation: &str,
        authorization: &str,
        service: &str,
    ) -> Result<String, Failure> {
        // A verified workload token is forwarded unchanged; the resolver re-verifies it.
        let token = if workload::looks_like_token(service) {
            service.to_owned()
        } else {
            optional_secret(&self.broker_token).ok_or(Failure(503, "registry_unavailable"))?
        };
        let response = self
            .client
            .get(format!("{}/{id}/{operation}", self.resolver))
            .header("Authorization", authorization)
            .header("X-Service-Token", token)
            .send()
            .await
            .map_err(|_| Failure(503, "registry_unavailable"))?;
        let binding = bounded(response).await?;
        let password = binding["password"]
            .as_str()
            .ok_or(Failure(503, "registry_response"))?;
        if binding["graph_id"] != id
            || !(40..=128).contains(&password.len())
            || !password
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(Failure(503, "registry_response"));
        }
        Ok(password.into())
    }
}

async fn invoke(
    State(gateway): State<Arc<Gateway>>,
    Path((id, operation)): Path<(String, String)>,
    request: Request,
) -> Result<Json<Value>, Failure> {
    let _permit = gateway
        .budget
        .try_acquire()
        .map_err(|_| Failure(429, "graph_busy"))?;
    if uuid::Uuid::parse_str(&id)
        .ok()
        .is_none_or(|v| v.to_string() != id)
        || !matches!(operation.as_str(), "schema" | "query" | "mutate")
    {
        return Err(Failure(422, "invalid_graph_operation"));
    }
    if request.uri().query().is_some() {
        return Err(Failure(422, "unexpected_query_parameters"));
    }
    if ["authorization", "x-service-token"]
        .iter()
        .any(|name| request.headers().get_all(*name).iter().count() != 1)
    {
        return Err(Failure(403, "credentials_required"));
    }
    let supplied = request
        .headers()
        .get("X-Service-Token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let supplied = supplied.to_owned();
    if workload::looks_like_token(&supplied) {
        let keys = gateway
            .keys
            .as_ref()
            .ok_or(Failure(503, "workload_keys_unavailable"))?;
        workload::verify(&supplied, keys, "managed-graph", &CALLERS)
            .map_err(|_| Failure(403, "actor_denied"))?;
    } else {
        // Transition only: the static secret is honoured while it is still configured.
        let expected = optional_secret(&gateway.actor_token).ok_or(Failure(403, "actor_denied"))?;
        if !workload::static_matches(&supplied, &expected) {
            return Err(Failure(403, "actor_denied"));
        }
        workload::gateway_static_accepted();
    }
    let authorization = request
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() <= 8192 && v.starts_with("Bearer "))
        .ok_or(Failure(403, "grant_required"))?
        .to_owned();
    let bytes = tokio::time::timeout(Duration::from_secs(5), to_bytes(request.into_body(), 65536))
        .await
        .map_err(|_| Failure(408, "body_timeout"))?
        .map_err(|_| Failure(413, "body_limit"))?;
    let body = strict::parse(&bytes).map_err(|_| Failure(422, "invalid_json"))?;
    let object = body.as_object().ok_or(Failure(422, "invalid_body"))?;
    let (query, params) = if operation == "schema" {
        if !object.is_empty() {
            return Err(Failure(422, "invalid_body"));
        }
        ("MATCH (n) UNWIND labels(n) AS label RETURN 'node' AS kind, label AS name, collect(DISTINCT keys(n))[0..20] AS property_sets, count(*) AS count UNION ALL MATCH ()-[r]->() RETURN 'relationship' AS kind, type(r) AS name, collect(DISTINCT keys(r))[0..20] AS property_sets, count(*) AS count".to_owned(), json!({}))
    } else {
        if object.len() != 2 || !object.contains_key("cypher") || !body["params"].is_object() {
            return Err(Failure(422, "invalid_body"));
        }
        let query = body["cypher"]
            .as_str()
            .filter(|q| !q.trim().is_empty() && q.len() <= 32000 && !q.contains('\0'))
            .ok_or(Failure(422, "invalid_cypher"))?;
        (query.to_owned(), body["params"].clone())
    };
    let password = gateway
        .resolve(&id, &operation, &authorization, &supplied)
        .await?;
    let adapter = GraphAdapter::new(format!("http://managed-graph-{id}:7474/db/neo4j"), password)
        .map_err(|_| Failure(503, "adapter_unavailable"))?;
    adapter
        .check_plan(&query, &params, operation == "mutate")
        .await?;
    // Recheck current ownership/revocation after compilation and before execution.
    gateway
        .resolve(&id, &operation, &authorization, &supplied)
        .await?;
    let result = adapter.managed_execute(query, params).await?;
    Ok(Json(result))
}

async fn ready(State(gateway): State<Arc<Gateway>>) -> Result<Json<Value>, Failure> {
    if gateway.keys.is_none()
        && [&gateway.actor_token, &gateway.broker_token]
            .iter()
            .any(|path| optional_secret(path).is_none())
    {
        return Err(Failure(503, "graph_credentials_unavailable"));
    }
    gateway
        .client
        .get(format!(
            "{}/healthz",
            gateway
                .resolver
                .strip_suffix("/internal/graphs")
                .ok_or(Failure(503, "invalid_resolver"))?
        ))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .map_err(|_| Failure(503, "registry_unavailable"))?
        .error_for_status()
        .map_err(|_| Failure(503, "registry_unavailable"))?;
    crate::inference::ready().await?;
    Ok(Json(json!({"status":"ready"})))
}

pub async fn serve(address: std::net::SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("GRAPH_RESOLVER_URL").is_err() {
        return Err("managed graph resolver required".into());
    }
    let app = application()?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            // Without a SIGTERM handler the service still stops on ctrl-c.
            let terminate = async {
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(mut signal) => {
                        signal.recv().await;
                    }
                    Err(_) => std::future::pending::<()>().await,
                }
            };
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, () = terminate => {} }
        })
        .await?;
    Ok(())
}

pub fn application() -> Result<Router, Box<dyn std::error::Error>> {
    Ok(router()?
        .merge(crate::inference::router()?)
        .route("/healthz", get(|| async { Json(json!({"status":"ok"})) })))
}
