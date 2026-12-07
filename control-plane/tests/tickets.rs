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
//! Work items: the golden operation transcript, the hash-chained store, replay of imported events, and routes.
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use titus_control_plane::ticket::{
    api::{Caller, WorkApi, WorkAuthenticator},
    store::{
        Actor, CheckpointRequest, CloseRequest, Draft, OpenRequest, ProposalRequest, WorkError,
        WorkStore, apply, leak_kind,
    },
};
use tower::ServiceExt;
use uuid::Uuid;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/work");

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("work-test-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }
    fn db(&self) -> PathBuf {
        self.0.join("work").join("work.sqlite3")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The golden transcript's clock: `2026-10-0{1 + n // 60}T10:{n % 60:02d}:00+00:00`, n from 1.
fn golden_clock() -> impl Fn() -> String + Send + 'static {
    let n = Arc::new(AtomicUsize::new(0));
    move || {
        let n = n.fetch_add(1, Ordering::SeqCst) + 1;
        format!("2026-10-0{}T10:{:02}:00+00:00", 1 + n / 60, n % 60)
    }
}

fn actor(alias: &str, admin: bool) -> Actor {
    Actor {
        alias: alias.into(),
        principal: format!("principal-{alias}"),
        workload: "discord-bot".into(),
        task_id: "task".into(),
        admin,
    }
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| x.as_str().unwrap_or("").to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Every field a work item serves, compared exactly.
fn assert_same_item(label: &str, got: &Value, want: &Value) {
    for field in [
        "id",
        "status",
        "opened",
        "requester",
        "category",
        "summary",
        "exit_criteria",
        "success_definition",
        "checkpoint",
        "constraints",
        "commits",
        "hints",
        "thread",
        "digest",
        "close_proposal",
        "recent_notes",
    ] {
        assert_eq!(got[field], want[field], "{label}: field {field}");
    }
    for field in ["close_proposed_at", "close_proposed_by"] {
        let want = want.get(field).cloned().unwrap_or(json!(""));
        assert_eq!(got[field], want, "{label}: field {field}");
    }
}

#[test]
fn every_operation_matches_the_golden_transcript() {
    let steps: Vec<Value> = serde_json::from_str(
        &fs::read_to_string(Path::new(FIXTURES).join("ops_expected.json")).unwrap(),
    )
    .unwrap();
    let dir = Dir::new();
    // The transcript was recorded with WI- ids; digests are cut to a byte budget, so the
    // id's width is part of the expected text. Renumbering would rewrite the golden.
    let mut store = WorkStore::open(&dir.db())
        .unwrap()
        .with_clock(golden_clock())
        .with_prefix("WI");
    for (i, step) in steps.iter().enumerate() {
        let a = &step["args"];
        let by = a["by"].as_str().unwrap_or("");
        let admin = a["admin"].as_bool().unwrap_or(false);
        let label = format!("step {i} {}", step["op"]);
        let result = match step["op"].as_str().unwrap() {
            "open" => {
                let request: OpenRequest = serde_json::from_value(json!({
                    "summary": a["summary"], "exit_criteria": a["exit_criteria"],
                    "success_definition": a.get("success_definition").cloned().unwrap_or(json!("")),
                    "category": a.get("category").cloned().unwrap_or(json!("feature")),
                    "constraints": a.get("constraints").cloned().unwrap_or(json!([])),
                    "hints": a.get("hints").cloned().unwrap_or(json!({})),
                    "thread": a["thread"],
                }))
                .unwrap();
                let who = actor(a["requester"].as_str().unwrap(), false);
                store.open_item(&who, &request, None, "d")
            }
            "note" => store.note(
                &actor(by, admin),
                a["item_id"].as_str().unwrap(),
                a["text"].as_str().unwrap(),
                None,
                "d",
            ),
            "checkpoint" => {
                let request: CheckpointRequest = serde_json::from_value(json!({
                    "completed": a["completed"], "current_state": a["current_state"],
                    "next_step": a["next_step"], "evidence": a["evidence"], "auto": a["auto"],
                }))
                .unwrap();
                store.checkpoint(
                    &actor(by, admin),
                    a["item_id"].as_str().unwrap(),
                    &request,
                    None,
                    "d",
                )
            }
            "propose" => {
                let request = ProposalRequest {
                    outcome: a["outcome"].as_str().unwrap().into(),
                    evidence: strs(&a["evidence"]),
                };
                store.propose_close(
                    &actor(by, admin),
                    a["item_id"].as_str().unwrap(),
                    &request,
                    None,
                    "d",
                )
            }
            "close" => {
                let request = CloseRequest {
                    commits: strs(&a["commits"]),
                    reason: a["reason"].as_str().unwrap().into(),
                };
                store.close(
                    &actor(by, admin),
                    a["item_id"].as_str().unwrap(),
                    &request,
                    None,
                    "d",
                )
            }
            "reopen" => store.reopen(
                &actor(by, admin),
                a["item_id"].as_str().unwrap(),
                a["reason"].as_str().unwrap(),
                None,
                "d",
            ),
            other => panic!("unknown op {other}"),
        };
        match (result, step.get("ok"), step["error"].as_str()) {
            (Ok(outcome), Some(want), _) => {
                // Compare the stored projection, as a later GET serves it.
                let id = want["id"].as_str().unwrap();
                assert_same_item(&label, &store.get(id).unwrap(), want);
                assert_same_item(&label, &outcome.body, want);
            }
            (Err(WorkError::Forbidden(detail)), None, Some("Forbidden")) => {
                assert_eq!(detail, step["detail"].as_str().unwrap(), "{label}")
            }
            (Err(WorkError::Conflict { detail, existing }), None, Some(kind))
                if kind == "Conflict" || kind == "DuplicateOpen" =>
            {
                assert_eq!(detail, step["detail"].as_str().unwrap(), "{label}");
                assert_eq!(existing.is_some(), kind == "DuplicateOpen", "{label}");
            }
            // docling's tickets layer has no per-field limit (its route does); the Rust
            // route-level validation refuses the same request as invalid.
            (Err(WorkError::Invalid(_)), None, Some("VaultError")) => {}
            (got, _, _) => panic!(
                "{label}: got {:?}, want {step}",
                got.map(|o| o.body).map_err(|e| format!("{e:?}"))
            ),
        }
    }
    let chain = store.verify_chain().unwrap();
    assert_eq!(chain["ok"], true);
}

/// The markdown vault was imported once (2026-10) and its importer is gone, but the
/// events it wrote are in the log for good and every rebuild replays them. The fixture
/// holds the importer's output for three vault files; replaying it must still produce
/// the items docling served for those files.
#[test]
fn imported_events_replay_to_their_golden_items() {
    let read = |name: &str| -> Value {
        serde_json::from_str(&fs::read_to_string(Path::new(FIXTURES).join(name)).unwrap()).unwrap()
    };
    let events = read("imported_events.json");
    let expected = read("vault_expected.json");
    let text = |v: &Value| v.as_str().unwrap().to_string();
    assert_eq!(events.as_object().unwrap().len(), 3);
    for (id, want) in expected.as_object().unwrap() {
        let mut item = None;
        let mut kinds = Vec::new();
        for (i, e) in events[id].as_array().unwrap().iter().enumerate() {
            let draft = Draft {
                kind: leak_kind(e["kind"].as_str().unwrap()),
                at: text(&e["at"]),
                actor: text(&e["actor"]),
                actor_principal: text(&e["actor_principal"]),
                workload: text(&e["workload"]),
                task_id: text(&e["task_id"]),
                payload: e["payload"].clone(),
                imported: e["imported"].as_bool().unwrap(),
            };
            assert!(draft.imported);
            kinds.push(draft.kind);
            item = Some(apply(item, i as i64 + 1, &draft, id).unwrap());
        }
        assert_same_item(id, &item.unwrap().to_json(), want);
        // Text that fit no section, and state the legacy lines never recorded, both
        // live in `imported_legacy` events: the two shapes that event has to replay.
        match id.as_str() {
            "WI-0001" => assert_eq!(kinds, ["opened", "note", "closed", "imported_legacy"]),
            "WI-0003" => assert_eq!(kinds.last(), Some(&"imported_legacy")),
            _ => assert!(!kinds.contains(&"imported_legacy")),
        }
    }
}

// ── store ─────────────────────────────────────────────────────────────────────

fn opened(store: &mut WorkStore, thread: &str, who: &Actor) -> String {
    let request: OpenRequest = serde_json::from_value(json!({
        "summary": "an item", "exit_criteria": "it is done", "thread": thread
    }))
    .unwrap();
    store.open_item(who, &request, None, "d").unwrap().body["id"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn the_event_log_rejects_updates_and_deletes() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    opened(&mut store, "t", &actor("a@example.com", false));
    let db = rusqlite::Connection::open(dir.db()).unwrap();
    assert!(db.execute("UPDATE work_events SET actor='x'", []).is_err());
    assert!(db.execute("DELETE FROM work_events", []).is_err());
}

#[test]
fn verification_finds_a_tampered_row() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let who = actor("a@example.com", false);
    let id = opened(&mut store, "t", &who);
    store.note(&who, &id, "honest", None, "n1").unwrap();
    store.note(&who, &id, "also honest", None, "n2").unwrap();
    assert_eq!(store.verify_chain().unwrap()["ok"], true);
    let db = rusqlite::Connection::open(dir.db()).unwrap();
    // Only an attacker with file access can do this, and only by dropping the guard.
    db.execute_batch(
        "DROP TRIGGER work_events_no_update;
         UPDATE work_events SET payload='{\"text\":\"forged\"}' WHERE seq=2;",
    )
    .unwrap();
    let report = store.verify_chain().unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["first_bad_seq"], 2);
}

#[test]
fn the_projection_rebuilds_identically_and_survives_reopening() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db())
        .unwrap()
        .with_clock(golden_clock());
    let owner = actor("a@example.com", false);
    let id = opened(&mut store, "t", &owner);
    store.note(&owner, &id, "n", None, "d").unwrap();
    let request: CheckpointRequest = serde_json::from_value(json!({
        "completed": "c", "current_state": "s", "next_step": "n"
    }))
    .unwrap();
    store.checkpoint(&owner, &id, &request, None, "d").unwrap();
    store
        .close(
            &owner,
            &id,
            &CloseRequest {
                commits: vec!["abc".into()],
                reason: String::new(),
            },
            None,
            "d",
        )
        .unwrap();
    let live = store.snapshot().unwrap();
    store.rebuild_projection().unwrap();
    assert_eq!(store.snapshot().unwrap(), live);
    drop(store);
    let reopened = WorkStore::open(&dir.db()).unwrap();
    assert_eq!(reopened.snapshot().unwrap(), live);
    assert_eq!(reopened.verify_chain().unwrap()["ok"], true);
}

#[test]
fn idempotent_replays_return_the_original_and_append_nothing() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let who = actor("a@example.com", false);
    let id = opened(&mut store, "t", &who);
    let first = store
        .note(&who, &id, "once", Some("k1"), "digest-a")
        .unwrap();
    let again = store
        .note(&who, &id, "once", Some("k1"), "digest-a")
        .unwrap();
    assert_eq!(first.body, again.body);
    assert!(again.events.is_empty());
    assert_eq!(
        store.get(&id).unwrap()["recent_notes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        store.note(&who, &id, "different", Some("k1"), "digest-b"),
        Err(WorkError::Conflict { .. })
    ));
    // Keys are per principal: another caller may use the same key independently.
    let other = actor("b@example.com", false);
    store
        .note(&other, &id, "theirs", Some("k1"), "digest-c")
        .unwrap();
}

#[test]
fn concurrent_opens_on_one_thread_produce_one_item() {
    let dir = Dir::new();
    WorkStore::open(&dir.db()).unwrap();
    let path = dir.db();
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let path = path.clone();
            std::thread::spawn(move || {
                let mut store = WorkStore::open(&path).unwrap();
                let request: OpenRequest = serde_json::from_value(json!({
                    "summary": format!("racer {i}"), "exit_criteria": "one wins", "thread": "race"
                }))
                .unwrap();
                store.open_item(&actor("a@example.com", false), &request, None, "d")
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let wins = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(
        wins,
        1,
        "{results:?}",
        results = results
            .iter()
            .map(|r| r.as_ref().map(|o| o.status).map_err(|e| format!("{e:?}")))
            .collect::<Vec<_>>()
    );
    assert!(results.iter().all(|r| match r {
        Ok(_) => true,
        Err(WorkError::Conflict { existing, .. }) => existing.as_deref() == Some("TKT-0001"),
        _ => false,
    }));
    let store = WorkStore::open(&path).unwrap();
    assert_eq!(store.list("all", 10, 0).unwrap().0, 1);
}

// ── routes ────────────────────────────────────────────────────────────────────

/// Callers are chosen by an `x-test-caller` header: reader, operator, other, admin.
struct TestAuth;
impl WorkAuthenticator for TestAuth {
    fn authenticate<'a>(
        &'a self,
        headers: &'a axum::http::HeaderMap,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = titus_control_plane::Result<Caller>> + Send + 'a>,
    > {
        Box::pin(async move {
            // The production verifier refuses a missing workload credential or a grant
            // for another audience; this stand-in models those as refusals too.
            if headers.get("x-service-token").is_none() {
                return Err(titus_control_plane::Error::Denied);
            }
            if headers
                .get("x-test-audience")
                .is_some_and(|v| v != "control-plane")
            {
                return Err(titus_control_plane::Error::Denied);
            }
            let who = headers
                .get("x-test-caller")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let (alias, tier, ops): (&str, &str, &[&str]) = match who {
                "reader" => ("reader@example.com", "reader", &["ticket.read"]),
                "reader-overgranted" => (
                    "reader@example.com",
                    "reader",
                    &["ticket.read", "ticket.write", "ticket.close"],
                ),
                "operator" => (
                    "owner@example.com",
                    "operator",
                    &["ticket.read", "ticket.write", "ticket.close"],
                ),
                "other" => (
                    "other@example.com",
                    "operator",
                    &["ticket.read", "ticket.write", "ticket.close"],
                ),
                "admin" => (
                    "admin@example.com",
                    "admin",
                    &["ticket.read", "ticket.write", "ticket.close"],
                ),
                _ => return Err(titus_control_plane::Error::Denied),
            };
            Ok(Caller {
                approval: None,
                principal: format!("principal-{who}"),
                alias: alias.into(),
                tier: tier.into(),
                task_id: Uuid::from_u128(9).to_string(),
                workload: "discord-bot".into(),
                operations: ops.iter().map(|v| (*v).to_owned()).collect(),
            })
        })
    }
}

struct App {
    _dir: Dir,
    router: axum::Router,
}
impl App {
    fn new() -> Self {
        let dir = Dir::new();
        let store = WorkStore::open(&dir.db()).unwrap();
        Self {
            router: WorkApi::new(store, Arc::new(TestAuth)).router(),
            _dir: dir,
        }
    }
    async fn call(
        &self,
        method: &str,
        path: &str,
        who: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value, axum::http::HeaderMap) {
        self.call_with(method, path, who, body, &[]).await
    }
    async fn call_with(
        &self,
        method: &str,
        path: &str,
        who: &str,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> (StatusCode, Value, axum::http::HeaderMap) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-service-token", "workload")
            .header("x-test-caller", who)
            .header("content-type", "application/json");
        for (k, v) in extra {
            request = request.header(*k, *v);
        }
        let request = request
            .body(
                body.map(|b| Body::from(b.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value, headers)
    }
}

fn open_body(thread: &str) -> Value {
    json!({"summary": "Route item", "exit_criteria": "routes work", "thread": thread, "severity": 2, "languages": ["rust"]})
}

#[tokio::test]
async fn routes_authorize_by_operation_tier_and_ownership() {
    let app = App::new();
    // No workload credential, an unknown caller, or the wrong audience: refused.
    let request = Request::builder()
        .uri("/v1/tickets")
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        app.call("GET", "/v1/tickets", "nobody", None).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, _) = app
        .call_with(
            "GET",
            "/v1/tickets",
            "operator",
            None,
            &[("x-test-audience", "docling-ingest")],
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Readers read but never write, even with a mis-minted grant.
    assert_eq!(
        app.call("POST", "/v1/tickets", "reader", Some(open_body("t1")))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.call(
            "POST",
            "/v1/tickets",
            "reader-overgranted",
            Some(open_body("t1"))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    let (status, item, _) = app
        .call("POST", "/v1/tickets", "operator", Some(open_body("t1")))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{item}");
    assert_eq!(item["id"], "TKT-0001");
    assert_eq!(item["requester"], "owner@example.com");
    assert_eq!(item["hints"], json!({"severity": 2, "languages": ["rust"]}));
    assert_eq!(
        item["digest"].as_str().unwrap().lines().next().unwrap(),
        "TKT-0001 [open]"
    );

    // A ticket is its owner's and an admin's. To anyone else it answers exactly as a
    // ticket that does not exist, on every route that names it, read or write.
    let (_, missing, _) = app
        .call("GET", "/v1/tickets/TKT-9999", "operator", None)
        .await;
    let as_missing = |body: &Value| body.to_string().replace("TKT-0001", "TKT-9999");
    for who in ["reader", "other"] {
        for path in ["", "/events", "/turns", "/turns/r1"] {
            let (status, body, _) = app
                .call("GET", &format!("/v1/tickets/tkt-0001{path}"), who, None)
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{who} GET {path}");
            assert_eq!(as_missing(&body), missing.to_string(), "{who} GET {path}");
        }
    }
    for (path, body) in [
        ("notes", json!({"text": "seen it"})),
        ("close", json!({})),
        ("reopen", json!({"reason": "mine now"})),
        ("attach", json!({"thread": "another-thread"})),
    ] {
        let (status, reply, _) = app
            .call(
                "POST",
                &format!("/v1/tickets/TKT-0001/{path}"),
                "other",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "other POST {path}");
        assert_eq!(as_missing(&reply), missing.to_string(), "other POST {path}");
    }
    // Their lists, searches and thread lookups do not hold it either.
    for who in ["reader", "other"] {
        for query in ["status=all", "thread=t1"] {
            let (status, items, _) = app
                .call("GET", &format!("/v1/tickets?{query}"), who, None)
                .await;
            assert_eq!(
                (status, items),
                (StatusCode::OK, json!([])),
                "{who} {query}"
            );
        }
        let (_, hits, _) = app
            .call("GET", "/v1/tickets/search?q=route", who, None)
            .await;
        assert_eq!(hits["hits"], json!([]), "{who} search");
    }
    let (_, hits, _) = app
        .call("GET", "/v1/tickets/search?q=route", "operator", None)
        .await;
    assert_eq!(hits["hits"][0]["ref"], "TKT-0001");
    // The owner and an admin read it, and the owner writes on it.
    for who in ["operator", "admin"] {
        assert_eq!(
            app.call("GET", "/v1/tickets/tkt-0001", who, None).await.0,
            StatusCode::OK
        );
        let (_, items, _) = app.call("GET", "/v1/tickets?thread=t1", who, None).await;
        assert_eq!(items[0]["id"], "TKT-0001", "{who}");
    }
    let (status, _, _) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0001/notes",
            "operator",
            Some(json!({"text": "seen it"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Closing: the owner; an admin closes anyone's.
    let (status, _, _) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0001/close",
            "operator",
            Some(json!({"commits": ["abc"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body, _) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0001/close",
            "operator",
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["detail"], "TKT-0001 is already closed");
    let (status, _, _) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0001/reopen",
            "admin",
            Some(json!({"reason": "regression found"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0001/close",
            "admin",
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Chain verification is admin-only.
    assert_eq!(
        app.call("GET", "/v1/tickets/audit/verify", "operator", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, report, _) = app
        .call("GET", "/v1/tickets/audit/verify", "admin", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["ok"], true);
    // The static audit path never reaches the `{ref}` routes, and they still resolve.
    assert!(report.get("events").is_some() && report.get("id").is_none());
    assert_eq!(
        app.call("GET", "/v1/tickets/audit", "admin", None).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, item, _) = app
        .call("GET", "/v1/tickets/TKT-0001", "operator", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item["id"], "TKT-0001");
    assert_eq!(
        app.call("GET", "/v1/tickets/TKT-0001/events", "operator", None)
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn routes_use_the_contract_error_shapes() {
    let app = App::new();
    let (status, body, _) = app
        .call("GET", "/v1/tickets/TKT-0404", "reader", None)
        .await;
    assert_eq!(
        (status, body["detail"].is_string()),
        (StatusCode::NOT_FOUND, true)
    );
    assert_eq!(
        app.call("GET", "/v1/tickets/nonsense", "reader", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    app.call("POST", "/v1/tickets", "operator", Some(open_body("dup")))
        .await;
    let (status, body, _) = app
        .call("POST", "/v1/tickets", "other", Some(open_body("dup")))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({"detail": "TKT-0001 is already open for this thread", "existing": "TKT-0001"})
    );

    let (status, body, _) = app
        .call(
            "POST",
            "/v1/tickets",
            "operator",
            Some(json!({"summary": "x".repeat(301), "exit_criteria": "e", "thread": "t"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body["detail"].as_str().unwrap().starts_with("summary:"),
        "{body}"
    );
    let request = Request::builder()
        .method("POST")
        .uri("/v1/tickets")
        .header("x-service-token", "w")
        .header("x-test-caller", "operator")
        .header("content-type", "application/json")
        .body(Body::from("{not json"))
        .unwrap();
    let response = app.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert!(body["detail"].is_string());

    let too_big = json!({"completed": "c".repeat(450), "current_state": "s".repeat(450), "next_step": "n".repeat(450), "evidence": ["e".repeat(300)]});
    let (status, body, _) = app
        .call(
            "PUT",
            "/v1/tickets/TKT-0001/checkpoint",
            "operator",
            Some(too_big),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body["detail"]
            .as_str()
            .unwrap()
            .contains("the limit is 1400"),
        "{body}"
    );
}

#[tokio::test]
async fn idempotency_keys_replay_and_refuse_reuse() {
    let app = App::new();
    let key = [("idempotency-key", "open-1")];
    let (s1, first, _) = app
        .call_with(
            "POST",
            "/v1/tickets",
            "operator",
            Some(open_body("k")),
            &key,
        )
        .await;
    let (s2, second, _) = app
        .call_with(
            "POST",
            "/v1/tickets",
            "operator",
            Some(open_body("k")),
            &key,
        )
        .await;
    assert_eq!((s1, s2), (StatusCode::CREATED, StatusCode::CREATED));
    assert_eq!(first, second);
    let mut changed = open_body("k");
    changed["summary"] = json!("a different request");
    let (status, _, _) = app
        .call_with("POST", "/v1/tickets", "operator", Some(changed), &key)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, events, _) = app
        .call("GET", "/v1/tickets/TKT-0001/events", "operator", None)
        .await;
    assert_eq!(
        events["events"].as_array().unwrap().len(),
        1,
        "the replay appended nothing"
    );
}

#[tokio::test]
async fn listing_paging_and_events() {
    let app = App::new();
    for i in 0..3 {
        app.call(
            "POST",
            "/v1/tickets",
            "operator",
            Some(open_body(&format!("t{i}"))),
        )
        .await;
    }
    app.call(
        "POST",
        "/v1/tickets/TKT-0002/close-proposal",
        "operator",
        Some(json!({"outcome": "looks done"})),
    )
    .await;
    let (_, items, headers) = app
        .call("GET", "/v1/tickets?status=open&limit=2", "operator", None)
        .await;
    assert_eq!(headers["x-total-count"], "3");
    assert_eq!(items.as_array().unwrap().len(), 2);
    assert_eq!(items[0]["id"], "TKT-0003", "newest first");
    let (_, items, _) = app
        .call("GET", "/v1/tickets?status=proposed", "operator", None)
        .await;
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert!(
        items[0]["close_proposal"]
            .as_str()
            .unwrap()
            .contains("Outcome: looks done")
    );
    let (_, items, _) = app
        .call("GET", "/v1/tickets?thread=t1", "operator", None)
        .await;
    assert_eq!(items[0]["id"], "TKT-0002");
    let (_, none, _) = app
        .call("GET", "/v1/tickets?thread=missing", "operator", None)
        .await;
    assert_eq!(none, json!([]));
    assert_eq!(
        app.call("GET", "/v1/tickets?limit=0", "operator", None)
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    for i in 0..4 {
        app.call(
            "POST",
            "/v1/tickets/TKT-0001/notes",
            "operator",
            Some(json!({"text": format!("n{i}")})),
        )
        .await;
    }
    let (_, page, _) = app
        .call(
            "GET",
            "/v1/tickets/TKT-0001/events?limit=2",
            "operator",
            None,
        )
        .await;
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["kind"], "opened");
    assert_eq!(events[0]["actor"], "owner@example.com");
    assert_eq!(events[0]["workload"], "discord-bot");
    let next = page["next"].as_i64().unwrap();
    let (_, rest, _) = app
        .call(
            "GET",
            &format!("/v1/tickets/TKT-0001/events?after={next}&limit=10"),
            "operator",
            None,
        )
        .await;
    assert_eq!(rest["events"].as_array().unwrap().len(), 3);
    assert_eq!(rest["next"], Value::Null);
    // Hashes link: each event's prev_hash is the previous event's hash (global chain).
    assert_eq!(events[1]["prev_hash"].as_str().unwrap().len(), 64);
}
