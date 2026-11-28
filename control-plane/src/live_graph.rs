//! Compatibility lifecycle routes backed by the authoritative provisioner registry.
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Path, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use uuid::Uuid;

struct Gateway {
    client: reqwest::Client,
    budget: Semaphore,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    request_id: String,
}
fn error(status: u16, code: &'static str) -> Response {
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
        Json(json!({"error":code})),
    )
        .into_response()
}
/// The UUID `id` spells in canonical form, and nothing for any other text. A path sent to
/// the provisioner is built from this parsed value, never from the caller's string.
fn canonical(id: &str) -> Option<Uuid> {
    Uuid::parse_str(id).ok().filter(|u| u.to_string() == id)
}
async fn forward(gateway: Arc<Gateway>, request: Request, path: String, create: bool) -> Response {
    let Ok(_permit) = gateway.budget.try_acquire() else {
        return error(429, "graph_busy");
    };
    if request.uri().query().is_some() {
        return error(422, "unexpected_query_parameters");
    }
    let mut headers = reqwest::header::HeaderMap::new();
    for name in ["authorization", "x-service-token"] {
        if request.headers().get_all(name).iter().count() != 1 {
            return error(403, "credentials_required");
        }
        let Some(value) = request
            .headers()
            .get(name)
            .filter(|v| v.as_bytes().len() <= 8192)
        else {
            return error(403, "credentials_required");
        };
        headers.insert(name, value.clone());
    }
    let method = request.method().clone();
    let bytes =
        match tokio::time::timeout(Duration::from_secs(5), to_bytes(request.into_body(), 4096))
            .await
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => return error(413, "body_limit"),
            Err(_) => return error(408, "body_timeout"),
        };
    let mut upstream = gateway
        .client
        .request(method, format!("https://rag-provisioner:8120{path}"))
        .headers(headers);
    if create {
        let Ok(body) = serde_json::from_slice::<Create>(&bytes) else {
            return error(422, "invalid_create");
        };
        if canonical(&body.request_id).is_none()
            || body.name.is_empty()
            || body.name.len() > 80
            || !body.name.as_bytes()[0].is_ascii_alphanumeric()
            || !body
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" _.-".contains(&b))
        {
            return error(422, "invalid_create");
        }
        upstream = upstream.json(&body);
    } else if !bytes.is_empty() && bytes.as_ref() != b"null" {
        return error(422, "unexpected_body");
    }
    let mut response = match upstream.send().await {
        Ok(response) => response,
        Err(_) => return error(503, "provisioner_unavailable"),
    };
    let status = response.status().as_u16();
    if status != 200 {
        return error(
            if matches!(status, 401 | 403 | 404 | 409 | 410 | 422 | 429) {
                status
            } else {
                503
            },
            "graph_lifecycle_refused",
        );
    }
    let mut output = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if output.len() + chunk.len() <= 32768 => output.extend(chunk),
            Ok(None) => break,
            _ => return error(503, "invalid_provisioner_response"),
        }
    }
    match serde_json::from_slice::<Value>(&output) {
        Ok(value) => Json(value).into_response(),
        Err(_) => error(503, "invalid_provisioner_response"),
    }
}
async fn list(State(g): State<Arc<Gateway>>, request: Request) -> Response {
    forward(g, request, "/graphs".into(), false).await
}
async fn create(State(g): State<Arc<Gateway>>, request: Request) -> Response {
    forward(g, request, "/graphs".into(), true).await
}
async fn status(
    State(g): State<Arc<Gateway>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let Some(id) = canonical(&id) else {
        return error(422, "invalid_graph_id");
    };
    forward(g, request, format!("/graphs/{id}"), false).await
}
async fn recover(
    State(g): State<Arc<Gateway>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let Some(id) = canonical(&id) else {
        return error(422, "invalid_graph_id");
    };
    forward(g, request, format!("/graphs/{id}/recover"), false).await
}
pub fn router() -> Result<Router, Box<dyn std::error::Error>> {
    let state = Arc::new(Gateway {
        // The provisioner answers over TLS only (docs/encryption.md).
        client: broker_authn::tls::client(std::path::Path::new(broker_authn::tls::CA))?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(50))
            .build()?,
        budget: Semaphore::new(4),
    });
    Ok(Router::new()
        .route("/graphs", get(list).post(create))
        .route("/graphs/{id}", get(status))
        .route("/graphs/{id}/recover", post(recover))
        .with_state(state)
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                response.headers_mut().insert(
                    "cache-control",
                    axum::http::HeaderValue::from_static("no-store"),
                );
                response
            },
        )))
}
