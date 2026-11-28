// A test file: a failed assumption here is a failed test, so unwrap, expect and panic are the
// right tools, and a fixture's numbers and slices are written by hand.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::string_slice,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc};
use titus_control_plane::{
    Error, Kind, Principal, Store,
    api::{Api, Authenticator, Authorization, router},
    describe,
};
use tower::ServiceExt;
use uuid::Uuid;
struct TestIdentity {
    resource: Option<Uuid>,
    operations: Vec<String>,
}
impl Authenticator for TestIdentity {
    fn authenticate<'a>(
        &'a self,
        headers: &'a axum::http::HeaderMap,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = titus_control_plane::Result<Authorization>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if titus_control_plane::task_auth::bearer(headers)? != "synthetic-test-identity" {
                return Err(Error::Denied);
            }
            Ok(Authorization {
                approval: None,
                task_id: Uuid::from_u128(10),
                resource: self
                    .resource
                    .map(|id| format!("resource:{id}"))
                    .unwrap_or_else(|| format!("resources:{}", Uuid::from_u128(1))),
                operations: self.operations.clone(),
                principal: Principal {
                    id: Uuid::from_u128(1),
                    actor: "test".into(),
                    tier: "admin".into(),
                },
            })
        })
    }
}
struct Fixture {
    dir: PathBuf,
    app: axum::Router,
}
impl Fixture {
    fn new(supported: Vec<Kind>) -> Self {
        let dir = std::env::temp_dir().join(format!("control-api-test-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open(&dir.join("registry.sqlite3")).unwrap();
        Self {
            dir,
            app: router(Api::new(
                store,
                Arc::new(TestIdentity {
                    resource: None,
                    operations: vec!["resources.list".into(), "resources.create".into()],
                }),
                supported,
            )),
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}
fn request(method: &str, path: &str, body: &str, auth: bool) -> Request<Body> {
    let mut r = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("idempotency-key", Uuid::new_v4().to_string())
        .header("if-match", "\"1\"");
    if auth {
        r = r.header("authorization", "Bearer synthetic-test-identity");
    }
    r.body(Body::from(body.to_owned())).unwrap()
}
#[tokio::test]
async fn every_resource_route_refuses_unauthenticated_calls() {
    // Every non-public route this router mounts, straight from the describe table (whose
    // own test proves it matches the router), with sample path parameters.
    let f = Fixture::new(vec![]);
    let id = Uuid::new_v4().to_string();
    let routes: Vec<_> = describe::ROUTES
        .iter()
        .filter(|r| r.service == "resources" && !r.auth.is_public())
        .collect();
    assert!(
        routes.len() >= 9,
        "the resources table shrank: {}",
        routes.len()
    );
    for route in routes {
        let path = route.path.replace("{id}", &id).replace("{principal}", &id);
        let body = match (route.method, route.path) {
            ("POST", "/v1/resources") => r#"{"kind":"graph","name":"example"}"#,
            ("POST", p) if p.ends_with("/operations") || p.ends_with("/read") => {
                r#"{"operation":"graph_schema"}"#
            }
            ("POST", "/v1/imports/plans") => {
                r#"{"destination":"00000000-0000-0000-0000-000000000001","sources":[{"session":"s-test","name":"a"}],"target":{"collection":{"vector":"embedding","payload":{"title":"title"}}}}"#
            }
            ("POST", p) if p.ends_with("/approve") => r#"{"digest":"x","destination_revision":1}"#,
            ("PUT", _) => r#"{"role":"reader"}"#,
            ("POST", _) => "{}",
            _ => "",
        };
        let response = f
            .app
            .clone()
            .oneshot(request(route.method, &path, body, false))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "{} {} ({})",
            route.method,
            path,
            route.auth.label()
        );
    }
}
#[tokio::test]
async fn no_executor_fails_closed_and_owner_cannot_be_supplied() {
    let f = Fixture::new(vec![]);
    let response = f
        .app
        .clone()
        .oneshot(request(
            "POST",
            "/v1/resources",
            r#"{"kind":"graph","name":"example"}"#,
            true,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let response = f
        .app
        .clone()
        .oneshot(request(
            "POST",
            "/v1/resources",
            r#"{"kind":"graph","name":"example","owner":"forged"}"#,
            true,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = f
        .app
        .clone()
        .oneshot(request("GET", "/v1/resources", "", true))
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"resources":[]})
    );
}
#[tokio::test]
async fn creation_returns_pending_not_success_and_retry_reuses_operation() {
    let f = Fixture::new(vec![Kind::Graph]);
    let key = Uuid::new_v4().to_string();
    let mut bodies = vec![];
    for _ in 0..2 {
        let mut request = request(
            "POST",
            "/v1/resources",
            r#"{"kind":"graph","name":"example"}"#,
            true,
        );
        request
            .headers_mut()
            .insert("idempotency-key", key.parse().unwrap());
        let response = f.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(response.headers()["cache-control"], "no-store");
        bodies.push(
            serde_json::from_slice::<serde_json::Value>(
                &to_bytes(response.into_body(), 8192).await.unwrap(),
            )
            .unwrap(),
        );
    }
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(bodies[0]["resource"]["state"], "pending");
    assert_eq!(bodies[0]["operation"]["state"], "requested");
    // Listing a resource's operations is resource-scoped: the collection grant that
    // created it does not reach it (the route exists and refuses, rather than 404).
    let resource = bodies[0]["resource"]["id"].as_str().unwrap().to_string();
    let response = f
        .app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v1/resources/{resource}/operations"),
            "",
            true,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
#[tokio::test]
async fn repeated_authorization_headers_are_rejected() {
    let f = Fixture::new(vec![]);
    let mut r = request("GET", "/v1/resources", "", true);
    r.headers_mut()
        .append("authorization", "Bearer second".parse().unwrap());
    assert_eq!(
        f.app.clone().oneshot(r).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}
#[tokio::test]
async fn oversized_payload_is_rejected() {
    let f = Fixture::new(vec![]);
    let body = " ".repeat(128 * 1024 + 1);
    assert_eq!(
        f.app
            .clone()
            .oneshot(request("POST", "/v1/resources", &body, true))
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn owner_identity_does_not_override_delegated_action_or_resource() {
    use titus_control_plane::{Outcome, Provision};
    let f = Fixture::new(vec![]);
    let mut store = Store::open(&f.dir.join("scoped.sqlite3")).unwrap();
    let p = Principal {
        id: Uuid::from_u128(1),
        actor: "test".into(),
        tier: "admin".into(),
    };
    let (resource, op) = store
        .provision(
            &p,
            Uuid::new_v4(),
            Provision {
                kind: Kind::Graph,
                name: "scope test".into(),
            },
        )
        .unwrap();
    let id = Uuid::parse_str(&resource.id).unwrap();
    let op_id = Uuid::parse_str(&op.id).unwrap();
    let claimed = store.claim(&p, op_id).unwrap();
    store
        .finish(op_id, claimed.revision, Outcome::Succeeded)
        .unwrap();
    let app = router(Api::new(
        store,
        Arc::new(TestIdentity {
            resource: Some(id),
            operations: vec!["graph.query".into(), "operations.inspect".into()],
        }),
        vec![Kind::Graph],
    ));
    for (path, body) in [
        (
            format!("/v1/resources/{id}/operations"),
            r#"{"operation":"graph_mutate","arguments":{"cypher":"CREATE (:Forbidden)","parameters":{}}}"#,
        ),
        (
            format!("/v1/resources/{}/operations", Uuid::new_v4()),
            r#"{"operation":"graph_query","arguments":{"cypher":"RETURN 1","parameters":{}}}"#,
        ),
    ] {
        assert_eq!(
            app.clone()
                .oneshot(request("POST", &path, body, true))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        app.clone()
            .oneshot(request("GET", "/v1/resources", "", true))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(request("GET", &format!("/v1/operations/{op_id}"), "", true))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(request(
                "POST",
                &format!("/v1/resources/{id}/operations"),
                r#"{"operation":"graph_query","arguments":{"cypher":"RETURN 1","parameters":{}}}"#,
                true
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );
    let db = rusqlite::Connection::open(f.dir.join("scoped.sqlite3")).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM operations WHERE action='write'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}
