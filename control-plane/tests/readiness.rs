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
//! Readiness and grant-time tier bounds through the HTTP surface.
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
use titus_control_plane::{
    Kind, Outcome, Principal, Provision, Store,
    api::{Api, Authenticator, Authorization, router},
};
use tower::ServiceExt;
use uuid::Uuid;

struct ReaderTarget {
    resource: Uuid,
}
impl Authenticator for ReaderTarget {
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
            titus_control_plane::task_auth::bearer(headers)?;
            Ok(Authorization {
                approval: None,
                task_id: Uuid::from_u128(10),
                resource: format!("resource:{}", self.resource),
                operations: vec!["permissions.update".into(), "permissions.list".into()],
                principal: Principal {
                    id: Uuid::from_u128(1),
                    actor: "test".into(),
                    tier: "admin".into(),
                },
            })
        })
    }
    fn target<'a>(
        &'a self,
        _: Uuid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = titus_control_plane::Result<String>> + Send + 'a>,
    > {
        Box::pin(async { Ok("reader".into()) })
    }
}

#[tokio::test]
async fn readiness_reports_installed_capabilities_without_credentials() {
    let dir = std::env::temp_dir().join(format!("control-ready-{}", Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(&dir.join("registry.sqlite3")).unwrap();
    let app = router(Api::new(
        store,
        Arc::new(ReaderTarget {
            resource: Uuid::nil(),
        }),
        vec![],
    ));
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    // The cached answer (within 5 s) must carry the same verdict, not a bare 200.
    let cached = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cached.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["capabilities"]["graph"]["installed"], false);
    assert_eq!(body["orphaned_resources"], 0);
    assert!(body.get("principal").is_none());
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn grant_target_tier_bounds_the_role_before_recording() {
    let dir = std::env::temp_dir().join(format!("control-grant-{}", Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut store = Store::open(&dir.join("registry.sqlite3")).unwrap();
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
                name: "shared".into(),
            },
        )
        .unwrap();
    let op_id = Uuid::parse_str(&op.id).unwrap();
    let claimed = store.claim(&p, op_id).unwrap();
    store
        .finish(op_id, claimed.revision, Outcome::Succeeded)
        .unwrap();
    let id = Uuid::parse_str(&resource.id).unwrap();
    let app = router(
        Api::new(
            store,
            Arc::new(ReaderTarget { resource: id }),
            vec![Kind::Graph],
        )
        .with_sharing(),
    );
    let target = Uuid::from_u128(5);
    let path = format!("/v1/resources/{id}/permissions/{target}");
    let request = |role: &str| {
        Request::builder()
            .method("PUT")
            .uri(&path)
            .header("content-type", "application/json")
            .header("authorization", "Bearer synthetic")
            .header("if-match", "\"2\"")
            .body(Body::from(format!(r#"{{"role":"{role}"}}"#)))
            .unwrap()
    };
    assert_eq!(
        app.clone()
            .oneshot(request("writer"))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/resources/{id}/permissions"))
                .header("authorization", "Bearer synthetic")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(listed.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(body["permissions"], serde_json::json!([]));
    assert_eq!(
        app.clone()
            .oneshot(request("reader"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    fs::remove_dir_all(&dir).unwrap();
}
