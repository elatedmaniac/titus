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
//! The ticket record: turn, question, answer, file, approval and feedback events, their
//! projection, and the erasable turn store (docs/ticket-workspace.md, step 1).
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc};
use titus_control_plane::ticket::{
    api::{Caller, WorkApi, WorkAuthenticator},
    store::{Actor, CloseRequest, OpenRequest, WorkError, WorkStore},
    turns::{MAX_BODY, TurnStore},
};
use tower::ServiceExt;
use uuid::Uuid;

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ticket-record-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }
    fn db(&self) -> PathBuf {
        self.0.join("work").join("work.sqlite3")
    }
    fn turns(&self) -> PathBuf {
        self.0.join("work").join("turns.sqlite3")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn who(alias: &str, admin: bool) -> Actor {
    Actor {
        alias: alias.into(),
        principal: format!("principal-{alias}"),
        workload: "discord-bot".into(),
        task_id: "task".into(),
        admin,
    }
}

fn owner() -> Actor {
    who("owner@example.com", false)
}

fn open(store: &mut WorkStore) -> String {
    let request: OpenRequest = serde_json::from_value(json!({
        "summary": "Unpack the sample", "exit_criteria": "it is explained", "thread": "t1"
    }))
    .unwrap();
    store.open_item(&owner(), &request, None, "d").unwrap().body["id"]
        .as_str()
        .unwrap()
        .to_string()
}

fn record(store: &mut WorkStore, actor: &Actor, id: &str, kind: &str, body: Value) -> Value {
    store
        .record(actor, id, kind, &body, None, "d")
        .unwrap_or_else(|e| panic!("{kind}: {e:?}"))
        .body
}

fn refused(store: &mut WorkStore, actor: &Actor, id: &str, kind: &str, body: Value) -> WorkError {
    store
        .record(actor, id, kind, &body, None, "d")
        .err()
        .unwrap_or_else(|| panic!("{kind} was accepted: {body}"))
}

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn a_turn_is_counted_and_leaves_the_ticket_text_alone() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    let before = store.get(&id).unwrap();
    let out = record(
        &mut store,
        &owner(),
        &id,
        "turn",
        json!({
            "rid": "7c1e9a02", "surface": "discord", "stop": "end_turn",
            "tokens_in": 1200, "tokens_out": 300,
            "tools": [{"name": "binary_inspect", "outcome": "ok", "ms": 812}],
            "claims": {"checked": 4, "supported": 3},
            "variants": {"prompt": "base"}, "digest": SHA,
        }),
    );
    assert_eq!(out["kind"], "turn");
    assert_eq!(out["record"]["turns"], 1);
    assert_eq!(out["record"]["last_turn"]["rid"], "7c1e9a02");
    let after = store.get(&id).unwrap();
    for key in ["digest", "context", "status", "checkpoint"] {
        assert_eq!(before[key], after[key], "{key} changed");
    }
    assert_eq!(store.verify_chain().unwrap()["ok"], true);
}

#[test]
fn a_turn_is_validated() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    for body in [
        json!({"surface": "discord"}),
        json!({"rid": "ab", "surface": "discord"}),
        json!({"rid": "7c1e9a02", "surface": "carrier-pigeon"}),
        json!({"rid": "7c1e9a02", "surface": "discord", "answer": "text does not go here"}),
        json!({"rid": "7c1e9a02", "surface": "discord", "tokens_in": -1}),
        json!({"rid": "7c1e9a02", "surface": "discord", "digest": "abc"}),
        json!({"rid": "7c1e9a02", "surface": "discord", "tools": [{"name": "has space"}]}),
    ] {
        assert!(matches!(
            refused(&mut store, &owner(), &id, "turn", body.clone()),
            WorkError::Invalid(_)
        ));
    }
    assert!(matches!(
        store.record(&owner(), &id, "rumour", &json!({}), None, "d"),
        Err(WorkError::Invalid(_))
    ));
}

#[test]
fn a_question_stays_open_until_a_valid_answer() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    let asked = record(
        &mut store,
        &owner(),
        &id,
        "question",
        json!({
            "text": "Which sample should be analyzed?", "answer_type": "choice",
            "options": ["packed", "unpacked"], "to": ["Helper@Example.com"],
            "milestone": "m2", "blocks": "the decompilation", "default": "packed after a day",
        }),
    );
    assert_eq!(asked["event"]["id"], "q1");
    assert_eq!(asked["event"]["to"][0], "helper@example.com");
    assert_eq!(asked["record"]["questions"][0]["by"], "owner@example.com");

    // A value outside the options, and a stranger, are both refused.
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "answer",
            json!({"question": "q1", "value": "both"})
        ),
        WorkError::Invalid(_)
    ));
    assert!(matches!(
        refused(
            &mut store,
            &who("stranger@example.com", false),
            &id,
            "answer",
            json!({"question": "q1", "value": "packed"})
        ),
        WorkError::Forbidden(_)
    ));

    // The addressed person answers; the question closes and cannot be answered twice.
    let answered = record(
        &mut store,
        &who("helper@example.com", false),
        &id,
        "answer",
        json!({"question": "q1", "value": "unpacked", "note": "the packer is known"}),
    );
    assert_eq!(answered["event"]["answer_type"], "choice");
    assert_eq!(answered["record"]["questions"], json!([]));
    assert_eq!(answered["record"]["answered"], 1);
    // The answer waits, with what was asked, until a turn reads it.
    let unread = &answered["record"]["answers"][0];
    assert_eq!(unread["question"], "q1");
    assert_eq!(unread["text"], "Which sample should be analyzed?");
    assert_eq!(unread["value"], "unpacked");
    assert_eq!(unread["milestone"], "m2");
    assert_eq!(unread["by"], "helper@example.com");
    let read = record(
        &mut store,
        &owner(),
        &id,
        "feedback_consumed",
        json!({"ids": ["q1"], "rid": "8d2f0b13"}),
    );
    assert_eq!(read["record"]["answers"], json!([]));
    assert_eq!(read["record"]["consumed"], 1);
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "feedback_consumed",
            json!({"ids": ["q1"], "rid": "8d2f0b13"})
        ),
        WorkError::Conflict { .. }
    ));
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "answer",
            json!({"question": "q1", "value": "packed"})
        ),
        WorkError::Conflict { .. }
    ));

    // Numbering continues, and each answer type checks its value.
    let second = record(
        &mut store,
        &owner(),
        &id,
        "question",
        json!({"text": "Proceed?", "answer_type": "yes_no"}),
    );
    assert_eq!(second["event"]["id"], "q2");
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "answer",
            json!({"question": "q2", "value": "yes"})
        ),
        WorkError::Invalid(_)
    ));
    // A person may answer in their own words instead; it is marked as such.
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "answer",
            json!({"question": "q2", "value": true, "other": "it depends"})
        ),
        WorkError::Invalid(_)
    ));
    let free = record(
        &mut store,
        &owner(),
        &id,
        "answer",
        json!({"question": "q2", "other": "Only after the backup finishes."}),
    );
    assert_eq!(free["event"]["value"], "Only after the backup finishes.");
    assert_eq!(free["event"]["other"], true);
    assert_eq!(free["record"]["answers"][0]["other"], true);
    assert_eq!(free["record"]["questions"], json!([]));
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "question",
            json!({"text": "Pick", "answer_type": "choice", "options": ["only one"]})
        ),
        WorkError::Invalid(_)
    ));
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "question",
            json!({"text": "Free text", "options": ["a", "b"]})
        ),
        WorkError::Invalid(_)
    ));
}

#[test]
fn a_closed_ticket_takes_no_question() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    let close: CloseRequest = serde_json::from_value(json!({"reason": "done"})).unwrap();
    store.close(&owner(), &id, &close, None, "d").unwrap();
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "question",
            json!({"text": "Late?"})
        ),
        WorkError::Conflict { .. }
    ));
    // Feedback on a finished ticket is still wanted.
    record(
        &mut store,
        &owner(),
        &id,
        "feedback",
        json!({"target": {"milestone": "m1"}, "category": "good"}),
    );
}

#[test]
fn a_file_is_one_entry_that_later_events_update() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    assert!(matches!(
        refused(&mut store, &owner(), &id, "file", json!({"sha256": SHA})),
        WorkError::Invalid(_)
    ));
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "file",
            json!({"sha256": SHA, "name": "huge.img", "size": 17u64 * 1024 * 1024 * 1024})
        ),
        WorkError::Invalid(_)
    ));
    let first = record(
        &mut store,
        &owner(),
        &id,
        "file",
        json!({
            "sha256": SHA, "name": "disk.img", "size": 15_000_000_000u64,
            "declared": "disk_image", "expires": "2027-11-10T00:00:00+00:00",
        }),
    );
    assert_eq!(first["record"]["files"][0]["state"], "registered");
    let later = record(
        &mut store,
        &owner(),
        &id,
        "file",
        json!({"sha256": SHA, "state": "triaged"}),
    );
    let files = later["record"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["state"], "triaged");
    assert_eq!(files[0]["name"], "disk.img");
    assert_eq!(files[0]["size"], 15_000_000_000u64);
    assert!(files[0]["updated"].is_string());
    // The file name is searchable.
    let hits = store.search("disk.img", "all", 5).unwrap();
    assert_eq!(hits["hits"][0]["ref"], json!(id));
    assert_eq!(hits["hits"][0]["kind"], "file");
}

#[test]
fn code_analysis_has_its_own_field_and_leaves_triage_alone() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    record(
        &mut store,
        &owner(),
        &id,
        "file",
        json!({"sha256": SHA, "name": "fw.bin", "size": 4096u64}),
    );
    // Analysis starts while triage is still running: the triage state is untouched.
    let started = record(
        &mut store,
        &owner(),
        &id,
        "file",
        json!({"sha256": SHA, "analysis": "analyzing"}),
    );
    let file = &started["record"]["files"][0];
    assert_eq!(file["state"], "registered");
    assert_eq!(file["analysis"], "analyzing");
    // Triage fails, then analysis fails: each says so.
    record(
        &mut store,
        &owner(),
        &id,
        "file",
        json!({"sha256": SHA, "state": "failed"}),
    );
    let ended = record(
        &mut store,
        &owner(),
        &id,
        "file",
        json!({"sha256": SHA, "analysis": "failed"}),
    );
    let file = &ended["record"]["files"][0];
    assert_eq!(file["state"], "failed");
    assert_eq!(file["analysis"], "failed");
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "file",
            json!({"sha256": SHA, "analysis": "done"})
        ),
        WorkError::Invalid(_)
    ));
}

#[test]
fn feedback_is_anchored_and_leaves_when_a_turn_reads_it() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    for body in [
        json!({"category": "wrong_fact", "text": "no target"}),
        json!({"target": {"claim": 2}, "category": "wrong_fact", "text": "claim without a turn"}),
        json!({"target": {"milestone": "m1"}, "category": "missing"}),
        json!({"target": {"milestone": "m1"}, "category": "rude", "text": "not a category"}),
    ] {
        assert!(matches!(
            refused(&mut store, &owner(), &id, "feedback", body),
            WorkError::Invalid(_)
        ));
    }
    let first = record(
        &mut store,
        &owner(),
        &id,
        "feedback",
        json!({
            "target": {"rid": "7c1e9a02", "claim": 4}, "category": "wrong_fact",
            "text": "The service is installed by the dropper, not the loader.",
        }),
    );
    assert_eq!(first["event"]["id"], "f1");
    record(
        &mut store,
        &owner(),
        &id,
        "feedback",
        json!({"target": {"milestone": "m2"}, "category": "missing", "text": "No scheduled task."}),
    );
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "feedback_consumed",
            json!({"ids": ["f9"], "rid": "8d2f0b13"})
        ),
        WorkError::Conflict { .. }
    ));
    let read = record(
        &mut store,
        &owner(),
        &id,
        "feedback_consumed",
        json!({"ids": ["f1"], "rid": "8d2f0b13"}),
    );
    let open = read["record"]["feedback"].as_array().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["id"], "f2");
    assert_eq!(read["record"]["consumed"], 1);
    let third = record(
        &mut store,
        &owner(),
        &id,
        "feedback",
        json!({"target": {"seq": 3}, "category": "good"}),
    );
    assert_eq!(third["event"]["id"], "f3");
}

#[test]
fn a_comment_is_discussion_on_the_ticket_or_one_part_of_it() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    for body in [
        json!({"text": ""}),
        json!({"target": {}, "text": "an empty target"}),
        json!({"target": {"claim": 2}, "text": "claim without a turn"}),
        json!({"target": {"milestone": "m1"}, "text": "x", "category": "good"}),
    ] {
        assert!(matches!(
            refused(&mut store, &owner(), &id, "comment", body),
            WorkError::Invalid(_)
        ));
    }
    let whole = record(
        &mut store,
        &owner(),
        &id,
        "comment",
        json!({"text": "Scope looks right."}),
    );
    assert_eq!(whole["event"]["id"], "c1");
    assert!(whole["event"].get("target").is_none());
    let step = record(
        &mut store,
        &owner(),
        &id,
        "comment",
        json!({"target": {"seq": 1}, "text": "Why this order?"}),
    );
    assert_eq!(step["event"]["id"], "c2");
    record(
        &mut store,
        &owner(),
        &id,
        "comment",
        json!({"target": {"milestone": "m2"}, "text": "Blocked on access."}),
    );
    // Comments wait unread for the agent's next turn, apart from feedback; a turn marks
    // them read with the same event it uses for feedback, once.
    let item = store.item(&id).unwrap();
    assert_eq!(item.record.comments, 3);
    assert!(item.record.feedback.is_empty());
    let unread = &item.record.unread_comments;
    assert_eq!(unread.len(), 3);
    assert_eq!(unread[0]["id"], "c1");
    assert_eq!(unread[0]["text"], "Scope looks right.");
    assert_eq!(unread[0]["by"], "owner@example.com");
    assert_eq!(unread[2]["target"]["milestone"], "m2");
    let read = record(
        &mut store,
        &owner(),
        &id,
        "feedback_consumed",
        json!({"ids": ["c1", "c3"], "rid": "8d2f0b13"}),
    );
    assert_eq!(read["record"]["unread_comments"][0]["id"], "c2");
    assert_eq!(read["record"]["consumed"], 2);
    assert_eq!(read["record"]["comments"], 3);
    assert!(matches!(
        refused(
            &mut store,
            &owner(),
            &id,
            "feedback_consumed",
            json!({"ids": ["c1"], "rid": "8d2f0b13"})
        ),
        WorkError::Conflict { .. }
    ));
    // A closed ticket still takes a comment, and the projection survives a rebuild.
    let close: CloseRequest = serde_json::from_value(json!({"reason": "done"})).unwrap();
    store.close(&owner(), &id, &close, None, "d").unwrap();
    let late = record(
        &mut store,
        &owner(),
        &id,
        "comment",
        json!({"text": "Closed correctly."}),
    );
    assert_eq!(late["event"]["id"], "c4");
    let before = store.item(&id).unwrap();
    store.rebuild_projection().unwrap();
    assert_eq!(store.item(&id).unwrap(), before);
}

#[test]
fn an_approval_is_history_and_the_projection_survives_a_rebuild() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    record(
        &mut store,
        &owner(),
        &id,
        "approval",
        json!({
            "approval": "ap-17", "tool": "binary_open", "decision": "declined",
            "by": "owner@example.com", "reason": "wrong file", "rid": "7c1e9a02",
        }),
    );
    record(
        &mut store,
        &owner(),
        &id,
        "question",
        json!({"text": "How many hosts?", "answer_type": "number"}),
    );
    record(
        &mut store,
        &owner(),
        &id,
        "file",
        json!({"sha256": SHA, "name": "fw.bin", "size": 4096}),
    );
    record(
        &mut store,
        &owner(),
        &id,
        "turn",
        json!({"rid": "7c1e9a02", "surface": "goal"}),
    );
    let before = store.item(&id).unwrap();
    let events = store.events(&id, 0, 50).unwrap();
    let kinds: Vec<&str> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["opened", "approval", "question", "file", "turn"]);
    store.rebuild_projection().unwrap();
    assert_eq!(store.item(&id).unwrap(), before);
    assert_eq!(store.verify_chain().unwrap()["ok"], true);
}

#[test]
fn the_turn_store_keeps_one_body_per_rid_and_can_forget() {
    let dir = Dir::new();
    let mut turns = TurnStore::open(&dir.turns()).unwrap();
    let body = json!({"system": "You are Titus.", "messages": [{"role": "user", "content": "hi"}]});
    let first = turns
        .put(
            "TKT-0001",
            "7c1e9a02",
            "principal-a",
            "2026-11-10T10:00:00+00:00",
            &body,
        )
        .unwrap();
    assert_eq!(first["created"], true);
    // Key order does not change the digest; the same body again is a no-op.
    let reordered: Value = serde_json::from_str(
        r#"{"messages":[{"content":"hi","role":"user"}],"system":"You are Titus."}"#,
    )
    .unwrap();
    let again = turns
        .put(
            "TKT-0001",
            "7c1e9a02",
            "principal-a",
            "2026-11-10T10:05:00+00:00",
            &reordered,
        )
        .unwrap();
    assert_eq!(again["created"], false);
    assert_eq!(again["digest"], first["digest"]);
    assert!(matches!(
        turns.put(
            "TKT-0001",
            "7c1e9a02",
            "principal-a",
            "x",
            &json!({"system": "other"})
        ),
        Err(WorkError::Conflict { .. })
    ));
    assert!(matches!(
        turns.put("TKT-0001", "no", "principal-a", "x", &body),
        Err(WorkError::Invalid(_))
    ));
    let big = json!({"blob": "x".repeat(MAX_BODY)});
    assert!(matches!(
        turns.put("TKT-0001", "big-turn", "principal-a", "x", &big),
        Err(WorkError::Invalid(_))
    ));

    let (principal, stored) = turns.get("TKT-0001", "7c1e9a02").unwrap().unwrap();
    assert_eq!(principal, "principal-a");
    assert_eq!(stored["body"], body);
    // A turn is only found under its own ticket.
    assert!(turns.get("TKT-0002", "7c1e9a02").unwrap().is_none());

    turns
        .put(
            "TKT-0001",
            "8d2f0b13",
            "principal-b",
            "2026-11-11T10:00:00+00:00",
            &body,
        )
        .unwrap();
    let listed = turns.list("TKT-0001", 10).unwrap();
    assert_eq!(listed["turns"][0]["rid"], "8d2f0b13");
    assert!(listed["turns"][0].get("body").is_none());

    assert_eq!(turns.prune("2026-11-11T00:00:00+00:00").unwrap(), 1);
    assert_eq!(turns.erase_principal("principal-b").unwrap(), 1);
    assert_eq!(turns.count().unwrap(), 0);
}

// ── routes ────────────────────────────────────────────────────────────────────

struct TestAuth;
impl WorkAuthenticator for TestAuth {
    fn authenticate<'a>(
        &'a self,
        headers: &'a axum::http::HeaderMap,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = titus_control_plane::Result<Caller>> + Send + 'a>,
    > {
        Box::pin(async move {
            let caller = headers
                .get("x-test-caller")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let all: &[&str] = &["ticket.read", "ticket.write", "ticket.close"];
            let (alias, tier, ops): (&str, &str, &[&str]) = match caller {
                "reader" => ("reader@example.com", "reader", &["ticket.read"]),
                "operator" => ("owner@example.com", "operator", all),
                "other" => ("other@example.com", "operator", all),
                "admin" => ("admin@example.com", "admin", all),
                _ => return Err(titus_control_plane::Error::Denied),
            };
            Ok(Caller {
                approval: None,
                principal: format!("principal-{caller}"),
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
    fn new(turns: bool) -> Self {
        let dir = Dir::new();
        let store = WorkStore::open(&dir.db()).unwrap();
        let mut api = WorkApi::new(store, Arc::new(TestAuth));
        if turns {
            api = api.with_turns(TurnStore::open(&dir.turns()).unwrap());
        }
        Self {
            router: api.router(),
            _dir: dir,
        }
    }
    async fn call(
        &self,
        method: &str,
        path: &str,
        caller: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-test-caller", caller)
            .header("content-type", "application/json")
            .body(
                body.map(|b| Body::from(b.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 22).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
    async fn ticket(&self) -> String {
        let (status, item) = self
            .call(
                "POST",
                "/v1/tickets",
                "operator",
                Some(json!({"summary": "Route ticket", "exit_criteria": "done", "thread": "rt"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        item["id"].as_str().unwrap().to_string()
    }
}

#[tokio::test]
async fn record_route_writes_for_operators_only() {
    let app = App::new(true);
    let id = app.ticket().await;
    let path = format!("/v1/tickets/{id}/record");
    let turn = json!({"kind": "turn", "rid": "7c1e9a02", "surface": "api"});
    let (status, _) = app.call("POST", &path, "reader", Some(turn.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, out) = app.call("POST", &path, "operator", Some(turn)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(out["record"]["turns"], 1);
    let (status, _) = app
        .call("POST", &path, "operator", Some(json!({"rid": "7c1e9a02"})))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = app
        .call(
            "POST",
            "/v1/tickets/TKT-9999/record",
            "operator",
            Some(json!({"kind": "turn", "rid": "7c1e9a02", "surface": "api"})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The ticket read carries the record.
    let (_, item) = app
        .call("GET", &format!("/v1/tickets/{id}"), "operator", None)
        .await;
    assert_eq!(item["record"]["last_turn"]["rid"], "7c1e9a02");
}

#[tokio::test]
async fn turn_routes_store_and_guard_the_body() {
    let app = App::new(true);
    let id = app.ticket().await;
    let path = format!("/v1/tickets/{id}/turns/7c1e9a02");
    let body = json!({"system": "You are Titus.", "answer": "It beacons over HTTP."});
    let (status, _) = app.call("PUT", &path, "reader", Some(body.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Another operator cannot store a turn on a ticket that is not theirs.
    let (status, _) = app.call("PUT", &path, "other", Some(body.clone())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, stored) = app.call("PUT", &path, "admin", Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, again) = app.call("PUT", &path, "admin", Some(body.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["digest"], stored["digest"]);
    let (status, _) = app
        .call("PUT", &path, "admin", Some(json!({"system": "changed"})))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The ticket's owner and an admin read it, whoever asked; to anyone else the ticket
    // is not there.
    for (caller, expected) in [
        ("operator", StatusCode::OK),
        ("admin", StatusCode::OK),
        ("other", StatusCode::NOT_FOUND),
        ("reader", StatusCode::NOT_FOUND),
    ] {
        let (status, turn) = app.call("GET", &path, caller, None).await;
        assert_eq!(status, expected, "{caller}");
        if expected == StatusCode::OK {
            assert_eq!(turn["body"], body);
        }
    }
    let (status, listed) = app
        .call("GET", &format!("/v1/tickets/{id}/turns"), "operator", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["turns"][0]["digest"], stored["digest"]);
    let (status, _) = app
        .call(
            "GET",
            &format!("/v1/tickets/{id}/turns/ffffffff"),
            "operator",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn turn_routes_are_unavailable_without_a_turn_store() {
    let app = App::new(false);
    let id = app.ticket().await;
    let (status, _) = app
        .call(
            "PUT",
            &format!("/v1/tickets/{id}/turns/7c1e9a02"),
            "operator",
            Some(json!({"system": "x"})),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// Who may act on a ticket they did not open: for each owner-only action, a stranger
/// (another operator) is refused, and the owner and an admin may. The bot and the page
/// only pass the caller through; this is where cross-person access is decided.
#[test]
fn owner_only_actions_refuse_a_stranger_and_allow_the_owner_and_an_admin() {
    let stranger = who("stranger@example.com", false);
    let admin = who("admin@example.com", true);
    let close = |s: &mut WorkStore, a: &Actor, id: &str| {
        let r: CloseRequest = serde_json::from_value(json!({"reason": "done"})).unwrap();
        s.close(a, id, &r, None, "d").map(|_| ())
    };
    let reopen = |s: &mut WorkStore, a: &Actor, id: &str| {
        s.reopen(a, id, "more to do", None, "d").map(|_| ())
    };
    let answer = |s: &mut WorkStore, a: &Actor, id: &str| {
        s.record(
            a,
            id,
            "answer",
            &json!({"question": "q1", "value": "x"}),
            None,
            "d",
        )
        .map(|_| ())
    };
    for actor in [owner(), admin.clone()] {
        let dir = Dir::new();
        let mut store = WorkStore::open(&dir.db()).unwrap();
        let id = open(&mut store);
        record(
            &mut store,
            &owner(),
            &id,
            "question",
            json!({"text": "Which?", "to": ["helper@example.com"]}),
        );
        // A stranger: every owner-only action is Forbidden, and nothing changes.
        let before = store.item(&id).unwrap();
        assert!(matches!(
            answer(&mut store, &stranger, &id),
            Err(WorkError::Forbidden(_))
        ));
        assert!(matches!(
            close(&mut store, &stranger, &id),
            Err(WorkError::Forbidden(_))
        ));
        assert_eq!(store.item(&id).unwrap(), before);
        // The owner or an admin may answer, close and reopen.
        answer(&mut store, &actor, &id).unwrap();
        close(&mut store, &actor, &id).unwrap();
        assert!(matches!(
            reopen(&mut store, &stranger, &id),
            Err(WorkError::Forbidden(_))
        ));
        reopen(&mut store, &actor, &id).unwrap();
        // Writes that are not owner-only (feedback, comments) stay open to any writer.
        record(
            &mut store,
            &stranger,
            &id,
            "comment",
            json!({"text": "Seen."}),
        );
        record(
            &mut store,
            &stranger,
            &id,
            "feedback",
            json!({"target": {"seq": 1}, "category": "good"}),
        );
    }
}
