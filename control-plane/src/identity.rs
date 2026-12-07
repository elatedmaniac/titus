//! Native identity service: admission limits, then exactly one Rust handler per route.
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;
pub struct Identity {
    budget: Arc<Semaphore>,
    reads: Arc<crate::identity_reads::IdentityReads>,
    writes: Arc<crate::identity_writes::IdentityWrites>,
    api: Arc<crate::identity_api::IdentityApi>,
}
impl Identity {
    pub async fn initialize() -> Result<Arc<Self>, &'static str> {
        tokio::task::spawn_blocking(|| -> Result<Arc<Self>, &'static str> {
            let principals = std::env::var("LINK_PRINCIPALS").unwrap_or_default();
            let allowed = std::env::var("LINK_ALLOWED_CHANNELS").unwrap_or_default();
            let exec = std::env::var("LINK_EXEC_CHANNELS").unwrap_or_default();
            let (seeded, channels) = crate::identity_startup::prepare(
                &crate::identity_startup::data_dir(),
                &principals,
                &allowed,
                &exec,
            )
            .map_err(|_| "identity database preparation failed")?;
            if seeded > 0 {
                eprintln!("identity roster seeded with {seeded} principal(s) from LINK_PRINCIPALS");
            }
            if channels > 0 {
                eprintln!(
                    "channel registry seeded with {channels} channel(s) from LINK_ALLOWED_CHANNELS"
                );
            }
            let reads = Arc::new(
                crate::identity_reads::IdentityReads::from_environment()
                    .map_err(|_| "native identity reader initialization failed")?,
            );
            let writes = Arc::new(
                crate::identity_writes::IdentityWrites::from_environment()
                    .map_err(|_| "native identity writes initialization failed")?,
            );
            let api = Arc::new(
                crate::identity_api::IdentityApi::from_environment()
                    .map_err(|_| "native identity API initialization failed")?,
            );
            // Render the roster and revocation projection before any consumer reads them.
            api.publish()
                .map_err(|_| "initial identity publication failed")?;
            Ok(Arc::new(Self {
                budget: Arc::new(Semaphore::new(16)),
                reads,
                writes,
                api,
            }))
        })
        .await
        .map_err(|_| "identity startup task failed")?
    }
    pub async fn worker(
        self: Arc<Self>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        self.api.clone().run_worker(shutdown).await
    }
}
fn error(status: StatusCode) -> Response {
    (status, Json(json!({"error":"identity_request_refused"}))).into_response()
}
async fn invoke(State(identity): State<Arc<Identity>>, request: Request) -> Response {
    let google_connection =
        request.method() == Method::GET && request.uri().path() == "/broker-google";
    crate::identity_ops::secured(dispatch(identity, request).await, google_connection)
}
async fn dispatch(identity: Arc<Identity>, request: Request) -> Response {
    let Ok(permit) = identity.budget.clone().try_acquire_owned() else {
        return error(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (parts, body) = request.into_parts();
    if parts.uri.to_string().len() > 8192
        || parts
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len())
            .sum::<usize>()
            > 32768
    {
        return error(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    if [
        "authorization",
        "cf-access-jwt-assertion",
        "host",
        "origin",
        "x-forwarded-proto",
    ]
    .iter()
    .any(|name| parts.headers.get_all(*name).iter().count() > 1)
    {
        return error(StatusCode::BAD_REQUEST);
    }
    let body = match tokio::time::timeout(Duration::from_secs(5), to_bytes(body, 65536)).await {
        Ok(Ok(body)) => body,
        _ => return error(StatusCode::PAYLOAD_TOO_LARGE),
    };
    if parts.method == Method::GET && crate::identity_reads::IdentityReads::matches(&parts.uri) {
        let reads = identity.reads.clone();
        return tokio::task::spawn_blocking(move || {
            let _permit = permit;
            reads.respond(&parts.headers, &parts.uri)
        })
        .await
        .unwrap_or_else(|_| error(StatusCode::SERVICE_UNAVAILABLE));
    }
    if crate::identity_invite_page::matches(&parts.method, &parts.uri) {
        return identity
            .writes
            .clone()
            .invite_page(parts.headers, parts.uri, body.to_vec(), permit)
            .await;
    }
    if crate::identity_unlink::matches(&parts.method, &parts.uri) {
        return identity
            .writes
            .clone()
            .unlink_page(parts.method, parts.headers, body.to_vec(), permit)
            .await;
    }
    if crate::identity_writes::IdentityWrites::matches(&parts.method, &parts.uri) {
        return identity
            .writes
            .clone()
            .respond(
                parts.method,
                parts.headers,
                parts.uri,
                body.to_vec(),
                permit,
            )
            .await;
    }
    if crate::identity_api::IdentityApi::ops_matches(&parts.method, &parts.uri) {
        return identity
            .api
            .clone()
            .ops_respond(parts.uri, parts.headers, permit)
            .await;
    }
    if crate::identity_api::IdentityApi::matches(&parts.method, &parts.uri) {
        return identity
            .api
            .clone()
            .respond(
                parts.method,
                parts.uri,
                parts.headers,
                body.to_vec(),
                permit,
            )
            .await;
    }
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({"error":"route_not_migrated"})),
    )
        .into_response()
}
pub fn router(identity: Arc<Identity>) -> Router {
    Router::new().fallback(invoke).with_state(identity)
}
