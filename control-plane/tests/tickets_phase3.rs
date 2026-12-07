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
//! Tickets, phase 3: TKT- ids, log/patch/attach/search, `before=` paging, open
//! questions, thread attachments, the context pack, and the derived tables.
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use titus_control_plane::ticket::{
    api::{Caller, WorkApi, WorkAuthenticator},
    store::{
        Actor, Amend, CheckpointRequest, CloseRequest, OpenRequest, PatchRequest, WorkError,
        WorkStore, fts_query, parse_ref,
    },
};
use tower::ServiceExt;
use uuid::Uuid;

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ticket-p3-{}", Uuid::new_v4()));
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

fn clock() -> impl Fn() -> String + Send + 'static {
    let n = Arc::new(AtomicUsize::new(0));
    move || {
        let n = n.fetch_add(1, Ordering::SeqCst) + 1;
        format!("2026-10-0{}T10:{:02}:00+00:00", 1 + n / 60, n % 60)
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

fn open_request(thread: &str, summary: &str) -> OpenRequest {
    serde_json::from_value(json!({
        "summary": summary, "exit_criteria": "it is done", "thread": thread
    }))
    .unwrap()
}

fn open(store: &mut WorkStore, thread: &str, summary: &str) -> String {
    store
        .open_item(&owner(), &open_request(thread, summary), None, "d")
        .unwrap()
        .body["id"]
        .as_str()
        .unwrap()
        .to_string()
}

fn handoff(completed: &str, state: &str, next: &str, questions: &[&str]) -> CheckpointRequest {
    serde_json::from_value(json!({
        "completed": completed, "current_state": state, "next_step": next,
        "open_questions": questions,
    }))
    .unwrap()
}

fn log(store: &mut WorkStore, id: &str, kind: &str, text: &str) -> Value {
    store
        .log(&owner(), id, kind, text, &[], None, "d")
        .unwrap()
        .body
}

fn patch(status: Option<&str>, amend: Option<Amend>, reason: &str) -> PatchRequest {
    PatchRequest {
        status: status.map(str::to_owned),
        amend,
        reason: reason.into(),
    }
}

fn kinds(store: &WorkStore, id: &str) -> Vec<String> {
    store.events(id, 0, 500).unwrap()["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap().to_string())
        .collect()
}

// ── ids ───────────────────────────────────────────────────────────────────────

#[test]
fn refs_parse_by_prefix_case_insensitively_and_never_cross() {
    assert_eq!(parse_ref("TKT-0013"), Some(("TKT-0013".into(), 13)));
    assert_eq!(parse_ref("tkt-0013"), Some(("TKT-0013".into(), 13)));
    assert_eq!(parse_ref("Wi-0005"), Some(("WI-0005".into(), 5)));
    assert_eq!(parse_ref("TKT-000123"), Some(("TKT-000123".into(), 123)));
    for bad in [
        "TKT-13",
        "TKT-0013a",
        "XX-0001",
        "TKT0001",
        "TKT-",
        "-0001",
        "TKT-1234567890",
    ] {
        assert_eq!(parse_ref(bad), None, "{bad}");
    }
}

#[test]
fn new_tickets_are_tkt_and_continue_after_the_highest_wi_number() {
    let dir = Dir::new();
    let mut legacy = WorkStore::open(&dir.db()).unwrap().with_prefix("WI");
    for n in 1..=12 {
        open(&mut legacy, &format!("legacy-{n}"), "legacy ticket");
    }
    drop(legacy);
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store, "new-thread", "a new ticket");
    assert_eq!(id, "TKT-0013");
    // Each ref resolves only under its own prefix.
    assert!(store.get("WI-0012").is_ok());
    assert!(store.get("wi-0012").is_ok());
    assert!(store.get("tkt-0013").is_ok());
    assert!(matches!(store.get("TKT-0012"), Err(WorkError::NotFound(_))));
    assert!(matches!(store.get("WI-0013"), Err(WorkError::NotFound(_))));
    assert_eq!(store.get("WI-0012").unwrap()["ref_prefix"], "WI");
    assert_eq!(store.get("TKT-0013").unwrap()["ref_prefix"], "TKT");
    assert_eq!(open(&mut store, "next-thread", "and the next"), "TKT-0014");
}

// ── log ───────────────────────────────────────────────────────────────────────

#[test]
fn log_records_each_kind_and_a_blocker_blocks() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store, "t", "log things");
    log(&mut store, &id, "note", "plain note");
    log(&mut store, &id, "decision", "use the Wave label");
    log(&mut store, &id, "finding", "64 waves in the source");
    let blocked = log(&mut store, &id, "blocker", "neo4j is down");
    assert_eq!(blocked["status"], "blocked");
    assert_eq!(blocked["blockers"], json!(["neo4j is down"]));
    assert_eq!(
        kinds(&store, &id),
        ["opened", "note", "decision", "finding", "blocker"]
    );
    // The legacy notes view still shows them, tagged with their kind.
    let notes = blocked["recent_notes"].as_array().unwrap();
    assert!(
        notes[0]
            .as_str()
            .unwrap()
            .ends_with("[blocker] neo4j is down")
    );
    assert!(
        notes[2]
            .as_str()
            .unwrap()
            .ends_with("[decision] use the Wave label")
    );
    // A blocked ticket is still its thread's ticket.
    assert_eq!(store.for_thread("t").unwrap().unwrap()["id"], id);
    // Evidence is carried on the entry.
    let with_proof = store
        .log(
            &owner(),
            &id,
            "finding",
            "measured",
            &["p95 12ms".into()],
            None,
            "d",
        )
        .unwrap()
        .body;
    assert!(
        with_proof["recent_notes"][0]
            .as_str()
            .unwrap()
            .ends_with("measured (evidence: p95 12ms)")
    );
}

#[test]
fn log_refuses_bad_input_and_blocking_a_closed_ticket() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store, "t", "refusals");
    for (kind, said) in [("warning", "x"), ("note", ""), ("note", &"x".repeat(2001))] {
        assert!(
            matches!(
                store.log(&owner(), &id, kind, said, &[], None, "d"),
                Err(WorkError::Invalid(_))
            ),
            "{kind}"
        );
    }
    assert!(matches!(
        store.log(&owner(), "TKT-9999", "note", "x", &[], None, "d"),
        Err(WorkError::NotFound(_))
    ));
    store
        .close(&owner(), &id, &CloseRequest::default(), None, "d")
        .unwrap();
    assert!(matches!(
        store.log(&owner(), &id, "blocker", "late", &[], None, "d"),
        Err(WorkError::Conflict { .. })
    ));
    // Notes on a closed ticket stay allowed, as docling allowed them.
    log(&mut store, &id, "note", "post-mortem");
}

// ── patch ─────────────────────────────────────────────────────────────────────

#[test]
fn patch_amends_with_before_and_after_and_moves_status() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store, "t", "first summary");
    let amended = store
        .patch(
            &owner(),
            &id,
            &patch(
                None,
                Some(Amend {
                    summary: Some("second summary".into()),
                    exit_criteria: Some("tests pass".into()),
                    constraints: Some(vec!["no network".into()]),
                }),
                "scope changed",
            ),
            None,
            "d",
        )
        .unwrap()
        .body;
    assert_eq!(amended["summary"], "second summary");
    assert_eq!(amended["exit_criteria"], "tests pass");
    assert_eq!(amended["constraints"], json!(["no network"]));
    let events = store.events(&id, 0, 50).unwrap();
    let amend = &events["events"][1];
    assert_eq!(amend["kind"], "amended");
    assert_eq!(amend["payload"]["before"]["summary"], "first summary");
    assert_eq!(amend["payload"]["after"]["summary"], "second summary");
    assert_eq!(amend["payload"]["before"]["constraints"], json!([]));
    assert_eq!(amend["payload"]["reason"], "scope changed");

    let blocked = store
        .patch(
            &owner(),
            &id,
            &patch(Some("blocked"), None, "waiting on access"),
            None,
            "d",
        )
        .unwrap()
        .body;
    assert_eq!(blocked["status"], "blocked");
    assert_eq!(blocked["blockers"], json!(["waiting on access"]));
    let unblocked = store
        .patch(
            &owner(),
            &id,
            &patch(Some("open"), None, "access granted"),
            None,
            "d",
        )
        .unwrap()
        .body;
    assert_eq!(unblocked["status"], "open");
    assert_eq!(unblocked["blockers"], json!([]));
    assert_eq!(
        kinds(&store, &id),
        ["opened", "amended", "blocker", "unblocked"]
    );
    // An amendment and a status change in one call: two events, one transaction.
    let both = store
        .patch(
            &owner(),
            &id,
            &patch(
                Some("blocked"),
                Some(Amend {
                    summary: Some("third summary".into()),
                    ..Default::default()
                }),
                "re-scoped and stuck",
            ),
            None,
            "d",
        )
        .unwrap();
    assert_eq!(both.events, vec!["amended", "blocker"]);
    assert_eq!(both.body["summary"], "third summary");
    assert_eq!(both.body["status"], "blocked");
}

#[test]
fn patch_refusals() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store, "t", "patch refusals");
    let invalid = |r: Result<_, WorkError>| matches!(r, Err(WorkError::Invalid(_)));
    assert!(invalid(store.patch(
        &owner(),
        &id,
        &patch(Some("done"), None, "nope"),
        None,
        "d"
    )));
    assert!(invalid(store.patch(
        &owner(),
        &id,
        &patch(Some("open"), None, "x"),
        None,
        "d"
    )));
    assert!(invalid(store.patch(
        &owner(),
        &id,
        &patch(None, None, "nothing given"),
        None,
        "d"
    )));
    assert!(invalid(store.patch(
        &owner(),
        &id,
        &patch(
            None,
            Some(Amend {
                summary: Some("ab".into()),
                ..Default::default()
            }),
            "too short",
        ),
        None,
        "d",
    )));
    // Already open, nothing else: a state conflict, not a silent no-op.
    assert!(matches!(
        store.patch(
            &owner(),
            &id,
            &patch(Some("open"), None, "already open"),
            None,
            "d"
        ),
        Err(WorkError::Conflict { .. })
    ));
    store
        .close(&owner(), &id, &CloseRequest::default(), None, "d")
        .unwrap();
    assert!(matches!(
        store.patch(
            &owner(),
            &id,
            &patch(Some("blocked"), None, "too late"),
            None,
            "d"
        ),
        Err(WorkError::Conflict { .. })
    ));
}

// ── attach ────────────────────────────────────────────────────────────────────

#[test]
fn attach_binds_threads_and_the_latest_binding_wins() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let first = open(&mut store, "thread-a", "first");
    let second = open(&mut store, "thread-b", "second");
    // A fresh session resolves to the ticket it was attached to.
    let attached = store
        .attach(&owner(), &first, "session-z", None, "d")
        .unwrap();
    assert_eq!(attached.events, vec!["attached"]);
    assert_eq!(attached.body["threads"], json!(["thread-a", "session-z"]));
    assert_eq!(store.for_thread("session-z").unwrap().unwrap()["id"], first);
    // Attaching it again records nothing.
    let again = store
        .attach(&owner(), &first, "session-z", None, "d")
        .unwrap();
    assert!(again.events.is_empty());
    // A thread with a different open ticket is refused, naming it.
    match store.attach(&owner(), &second, "session-z", None, "d") {
        Err(WorkError::Conflict { existing, .. }) => {
            assert_eq!(existing.as_deref(), Some(first.as_str()))
        }
        other => panic!("{:?}", other.map(|o| o.status)),
    }
    // Once the first is closed the session may move on; the latest binding wins.
    store
        .close(&owner(), &first, &CloseRequest::default(), None, "d")
        .unwrap();
    assert!(store.for_thread("session-z").unwrap().is_none());
    store
        .attach(&owner(), &second, "session-z", None, "d")
        .unwrap();
    store
        .reopen(&owner(), &first, "more to do", None, "d")
        .unwrap();
    assert_eq!(
        store.for_thread("session-z").unwrap().unwrap()["id"],
        second,
        "the most recent attachment wins over an older one"
    );
    // Attaching a closed ticket is allowed and it stays closed.
    let third = open(&mut store, "thread-c", "third");
    store
        .close(&owner(), &third, &CloseRequest::default(), None, "d")
        .unwrap();
    let done = store
        .attach(&owner(), &third, "session-y", None, "d")
        .unwrap();
    assert_eq!(done.body["status"], "done");
    assert!(store.for_thread("session-y").unwrap().is_none());
    // Opening on an attached thread is refused like any thread with an open ticket.
    match store.open_item(&owner(), &open_request("session-z", "dup"), None, "d") {
        Err(WorkError::Conflict { existing, .. }) => {
            assert_eq!(existing.as_deref(), Some(second.as_str()))
        }
        other => panic!("{:?}", other.map(|o| o.status)),
    }
}

// ── search ────────────────────────────────────────────────────────────────────

#[test]
fn search_ranks_dedupes_filters_and_snippets() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let strong = open(&mut store, "t1", "Load the neo4j wave graph");
    log(
        &mut store,
        &strong,
        "finding",
        "neo4j accepted 64 wave nodes",
    );
    log(&mut store, &strong, "decision", "neo4j label is Wave");
    let weak = open(&mut store, "t2", "Bankruptcy model");
    log(
        &mut store,
        &weak,
        "note",
        "unrelated, but mentions neo4j once",
    );
    let closed = open(&mut store, "t3", "Old neo4j migration");
    store
        .close(&owner(), &closed, &CloseRequest::default(), None, "d")
        .unwrap();
    let hits = store.search("neo4j wave", "all", 10).unwrap()["hits"]
        .as_array()
        .unwrap()
        .clone();
    let refs: Vec<&str> = hits.iter().map(|h| h["ref"].as_str().unwrap()).collect();
    assert_eq!(refs[0], strong, "{hits:#?}");
    assert_eq!(refs.len(), 3, "one hit per ticket");
    assert!(refs.contains(&weak.as_str()) && refs.contains(&closed.as_str()));
    for hit in &hits {
        assert!(hit["snippet"].as_str().unwrap().chars().count() <= 300);
        for field in ["summary", "status", "kind", "seq", "at"] {
            assert!(!hit[field].is_null(), "{field}");
        }
    }
    let open_only = store.search("neo4j", "open", 10).unwrap();
    assert!(
        open_only["hits"]
            .as_array()
            .unwrap()
            .iter()
            .all(|h| h["ref"] != closed.as_str())
    );
    // Handoff text is searchable too.
    store
        .checkpoint(
            &owner(),
            &weak,
            &handoff("filed chapter 11 data", "staged", "fit model", &[]),
            None,
            "d",
        )
        .unwrap();
    assert_eq!(
        store.search("chapter", "all", 10).unwrap()["hits"][0]["ref"],
        weak
    );
    let limited = store.search("neo4j", "all", 1).unwrap();
    assert_eq!(limited["hits"].as_array().unwrap().len(), 1);
}

#[test]
fn search_input_is_literal_never_fts_syntax() {
    assert_eq!(
        fts_query("neo4j wave"),
        Some("\"neo4j\" OR \"wave\"".into())
    );
    assert_eq!(
        fts_query("\"x\" AND y*"),
        Some("\"x\" OR \"AND\" OR \"y\"".into())
    );
    assert_eq!(
        fts_query("body:secret"),
        Some("\"body\" OR \"secret\"".into())
    );
    assert_eq!(
        fts_query("NEAR(a b)"),
        Some("\"NEAR\" OR \"a\" OR \"b\"".into())
    );
    assert_eq!(fts_query("\"\" * () - ^"), None);
    assert_eq!(fts_query(""), None);

    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store, "t", "Plain ticket about AND logic");
    // Operator-looking input runs as literal terms and never errors.
    for q in [
        "\"unterminated",
        "a AND",
        "OR",
        "NOT x",
        "item:TKT",
        "* ^ -x",
        "NEAR(a b, 2)",
        "body:logic",
    ] {
        assert!(store.search(q, "all", 10).is_ok(), "{q}");
    }
    assert_eq!(
        store.search("AND", "all", 10).unwrap()["hits"][0]["ref"],
        id
    );
    for q in ["", "   ", "\"\" ()", &"x ".repeat(151)] {
        assert!(
            matches!(store.search(q, "all", 10), Err(WorkError::Invalid(_))),
            "{q:?}"
        );
    }
    assert!(matches!(
        store.search("x", "closed", 10),
        Err(WorkError::Invalid(_))
    ));
}

// ── events paging and open questions ─────────────────────────────────────────

#[test]
fn events_page_backwards_newest_first() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store, "t", "paging");
    for n in 0..5 {
        log(&mut store, &id, "note", &format!("note {n}"));
    }
    let page = store.events_before(&id, i64::MAX, 2).unwrap();
    let seqs: Vec<i64> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs, [6, 5]);
    assert_eq!(page["next"], 5);
    let older = store.events_before(&id, 5, 10).unwrap();
    let seqs: Vec<i64> = older["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs, [4, 3, 2, 1]);
    assert!(older["next"].is_null());
}

#[test]
fn checkpoint_open_questions_render_and_reach_the_pack() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store, "t", "questions");
    let body = store
        .checkpoint(
            &owner(),
            &id,
            &handoff("did a", "at b", "do c", &["which label?", "  "]),
            None,
            "d",
        )
        .unwrap()
        .body;
    assert_eq!(
        body["checkpoint"],
        "- Completed: did a\n- Current state: at b\n- Next step: do c\n- Open questions: which label?"
    );
    assert!(
        body["context"]
            .as_str()
            .unwrap()
            .contains("- Open questions: which label?")
    );
    let too_many: CheckpointRequest = serde_json::from_value(json!({
        "completed": "a", "current_state": "b", "next_step": "c",
        "open_questions": vec!["q"; 9],
    }))
    .unwrap();
    assert!(matches!(
        store.checkpoint(&owner(), &id, &too_many, None, "d"),
        Err(WorkError::Invalid(_))
    ));
}

// ── context pack ──────────────────────────────────────────────────────────────

#[test]
fn context_pack_golden() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap().with_clock(clock());
    let request: OpenRequest = serde_json::from_value(json!({
        "summary": "Load the graph", "exit_criteria": "graph has 64 nodes",
        "constraints": ["no network"], "thread": "t"
    }))
    .unwrap();
    let id = store.open_item(&owner(), &request, None, "d").unwrap().body["id"]
        .as_str()
        .unwrap()
        .to_string();
    let fresh = store.get(&id).unwrap();
    assert_eq!(
        fresh["context"],
        "No handoff yet.\n\n\
         Ticket TKT-0001 [open]: Load the graph\n\
         Done when: graph has 64 nodes\n\
         Constraints: no network\n\n\
         Older history: call ticket_recall."
    );
    store
        .checkpoint(
            &owner(),
            &id,
            &handoff(
                "parsed waves",
                "64 nodes staged",
                "load into neo4j",
                &["which label?"],
            ),
            None,
            "d",
        )
        .unwrap();
    log(&mut store, &id, "decision", "use Wave label");
    log(&mut store, &id, "note", "loader written");
    let trace: CheckpointRequest = serde_json::from_value(json!({
        "completed": "(auto) Successful tools this turn: run_python",
        "current_state": "noise", "next_step": "Resume", "auto": true
    }))
    .unwrap();
    store.checkpoint(&owner(), &id, &trace, None, "d").unwrap();
    let body = log(&mut store, &id, "blocker", "neo4j down");
    assert_eq!(
        body["context"],
        "Last handoff (2026-10-01T10:02:00+00:00, by owner@example.com):\n\
         - Done: parsed waves\n\
         - State: 64 nodes staged\n\
         - Next: load into neo4j\n\
         - Open questions: which label?\n\n\
         Open blockers:\n\
         - 2026-10-01T10:06:00+00:00: neo4j down\n\n\
         Since the handoff:\n\
         - blocker 2026-10-01T10:06:00+00:00: neo4j down\n\
         - note 2026-10-01T10:04:00+00:00: loader written\n\
         - decision 2026-10-01T10:03:00+00:00: use Wave label\n\
         - tools ran: Successful tools this turn: run_python (2026-10-01T10:05:00+00:00)\n\n\
         Ticket TKT-0001 [blocked]: Load the graph\n\
         Done when: graph has 64 nodes\n\
         Constraints: no network\n\n\
         Older history: call ticket_recall."
    );
    // The automatic trace never became the handoff, and the legacy digest agrees.
    assert!(
        body["checkpoint"]
            .as_str()
            .unwrap()
            .contains("parsed waves")
    );
    // A new handoff resets "since" and the trace.
    let after = store
        .checkpoint(
            &owner(),
            &id,
            &handoff("loaded", "graph live", "verify counts", &[]),
            None,
            "d",
        )
        .unwrap()
        .body;
    let context = after["context"].as_str().unwrap();
    assert!(context.starts_with("Last handoff (2026-10-01T10:07:00+00:00"));
    assert!(!context.contains("Since the handoff:"));
    assert!(!context.contains("tools ran"));
    assert!(context.contains("Open blockers:\n- 2026-10-01T10:06:00+00:00: neo4j down"));
}

#[test]
fn context_pack_collapses_traces_and_keeps_the_newest_five_entries() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap().with_clock(clock());
    let id = open(&mut store, "t", "many entries");
    let trace = |n: usize| -> CheckpointRequest {
        serde_json::from_value(json!({
            "completed": format!("(auto) Successful tools this turn: tool_{n}"),
            "current_state": "x", "next_step": "Resume", "auto": true
        }))
        .unwrap()
    };
    store
        .checkpoint(&owner(), &id, &trace(1), None, "d")
        .unwrap();
    for n in 0..7 {
        log(&mut store, &id, "note", &format!("entry {n}"));
    }
    let body = store
        .checkpoint(&owner(), &id, &trace(2), None, "d")
        .unwrap()
        .body;
    let context = body["context"].as_str().unwrap();
    assert!(context.starts_with("No handoff yet."));
    assert_eq!(context.matches("tools ran:").count(), 1);
    assert!(context.contains("tools ran: Successful tools this turn: tool_2"));
    assert!(!context.contains("tool_1"));
    for n in 0..2 {
        assert!(
            !context.contains(&format!("entry {n}\n")),
            "entry {n} is older than the newest five"
        );
    }
    let positions: Vec<usize> = (2..7)
        .map(|n| context.find(&format!("entry {n}")).unwrap())
        .collect();
    assert!(positions.windows(2).all(|w| w[0] > w[1]), "newest first");
}

#[test]
fn context_pack_cuts_from_the_bottom_and_never_the_handoff() {
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.db()).unwrap().with_clock(clock());
    let id = open(&mut store, "t", "budget");
    // Three 440-character fields fill most of the 1400-character checkpoint block.
    let long = |c: char| c.to_string().repeat(440);
    let big = handoff(&long('a'), &long('b'), &long('c'), &[]);
    store.checkpoint(&owner(), &id, &big, None, "d").unwrap();
    for n in 0..4 {
        log(
            &mut store,
            &id,
            "blocker",
            &format!("blocker {n} {}", "x".repeat(400)),
        );
    }
    let body = store.get(&id).unwrap();
    let context = body["context"].as_str().unwrap();
    assert!(
        context.chars().count() <= 2400,
        "{}",
        context.chars().count()
    );
    // The handoff is whole.
    for c in ['a', 'b', 'c'] {
        assert!(context.contains(&long(c)));
    }
    // Lowest priority goes first: the pointer and the header before blockers.
    assert!(!context.contains("Older history"));
    assert!(!context.contains("Ticket TKT-0001"));
    assert!(context.contains("Open blockers:"));
    // Blockers are listed newest first and cut from the bottom: the newest survives.
    assert!(context.contains("blocker 3"));
}

// ── integrity of the new kinds ────────────────────────────────────────────────

fn busy_store(dir: &Dir) -> (WorkStore, String, String) {
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let a = open(&mut store, "thread-a", "alpha ticket");
    let b = open(&mut store, "thread-b", "beta ticket");
    log(&mut store, &a, "decision", "alpha decision");
    log(&mut store, &a, "finding", "alpha finding");
    log(&mut store, &a, "blocker", "alpha blocker");
    store
        .patch(
            &owner(),
            &a,
            &patch(
                Some("open"),
                Some(Amend {
                    summary: Some("alpha renamed".into()),
                    ..Default::default()
                }),
                "unblocked and renamed",
            ),
            None,
            "d",
        )
        .unwrap();
    store.attach(&owner(), &a, "session-q", None, "d").unwrap();
    store
        .checkpoint(
            &owner(),
            &b,
            &handoff("beta done", "beta state", "beta next", &["beta q"]),
            None,
            "d",
        )
        .unwrap();
    (store, a, b)
}

#[test]
fn the_chain_verifies_and_the_projection_rebuilds_after_the_new_kinds() {
    let dir = Dir::new();
    let (mut store, a, _) = busy_store(&dir);
    assert_eq!(store.verify_chain().unwrap()["ok"], true);
    let before = store.snapshot().unwrap();
    let search_before = store.search("alpha", "all", 10).unwrap();
    store.rebuild_projection().unwrap();
    assert_eq!(store.snapshot().unwrap(), before);
    assert_eq!(store.search("alpha", "all", 10).unwrap(), search_before);
    assert_eq!(store.for_thread("session-q").unwrap().unwrap()["id"], a);
    // Tampering with a new-kind row is still detected.
    let raw = store.raw();
    raw.execute_batch("DROP TRIGGER work_events_no_update")
        .unwrap();
    raw.execute(
        "UPDATE work_events SET payload=json_set(payload,'$.text','forged') WHERE kind='decision'",
        [],
    )
    .unwrap();
    assert_eq!(store.verify_chain().unwrap()["ok"], false);
}

#[test]
fn derived_tables_are_backfilled_for_a_store_that_predates_them() {
    let dir = Dir::new();
    let (store, a, b) = busy_store(&dir);
    // Simulate a phase 2 database: no thread index, no search index, no version mark.
    store
        .raw()
        .execute_batch(
            "DELETE FROM ticket_threads; DELETE FROM ticket_fts; DELETE FROM ticket_meta;",
        )
        .unwrap();
    assert!(store.for_thread("session-q").unwrap().is_none());
    drop(store);
    let store = WorkStore::open(&dir.db()).unwrap();
    assert_eq!(store.for_thread("session-q").unwrap().unwrap()["id"], a);
    assert_eq!(store.for_thread("thread-b").unwrap().unwrap()["id"], b);
    assert_eq!(
        store.search("beta", "all", 10).unwrap()["hits"][0]["ref"],
        b
    );
    assert_eq!(store.verify_chain().unwrap()["ok"], true);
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
            let (alias, tier, ops): (&str, &str, &[&str]) = match caller {
                "reader" => ("reader@example.com", "reader", &["ticket.read"]),
                "operator" => (
                    "owner@example.com",
                    "operator",
                    &["ticket.read", "ticket.write", "ticket.close"],
                ),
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
        caller: &str,
        body: Option<Value>,
        key: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-test-caller", caller)
            .header("content-type", "application/json");
        if let Some(key) = key {
            request = request.header("idempotency-key", key);
        }
        let request = request
            .body(
                body.map(|b| Body::from(b.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

#[tokio::test]
async fn new_routes_authorize_validate_and_replay() {
    let app = App::new();
    let (status, item) = app
        .call(
            "POST",
            "/v1/tickets",
            "operator",
            Some(json!({"summary": "Route ticket", "exit_criteria": "done", "thread": "rt"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(item["id"], "TKT-0001");

    // log: readers cannot write; bad kinds are 422 with a readable string.
    let note = json!({"kind": "decision", "text": "route decision"});
    assert_eq!(
        app.call(
            "POST",
            "/v1/tickets/TKT-0001/log",
            "reader",
            Some(note.clone()),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, body) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0001/log",
            "operator",
            Some(json!({"kind": "rant", "text": "x"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body["detail"].is_string());
    assert_eq!(
        app.call(
            "POST",
            "/v1/tickets/TKT-0404/log",
            "operator",
            Some(note.clone()),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // Idempotent replay: same key and body appends once; another body is 409.
    let (first_status, first) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0001/log",
            "operator",
            Some(note.clone()),
            Some("k-log"),
        )
        .await;
    let (again_status, again) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0001/log",
            "operator",
            Some(note.clone()),
            Some("k-log"),
        )
        .await;
    assert_eq!(
        (first_status, again_status),
        (StatusCode::OK, StatusCode::OK)
    );
    assert_eq!(first, again);
    assert_eq!(
        app.call(
            "POST",
            "/v1/tickets/TKT-0001/log",
            "operator",
            Some(json!({"kind": "note", "text": "other"})),
            Some("k-log")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    // patch
    let (status, patched) = app
        .call(
            "PATCH",
            "/v1/tickets/tkt-0001",
            "operator",
            Some(json!({"status": "blocked", "reason": "waiting on data"})),
            Some("k-patch"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["status"], "blocked");
    assert_eq!(
        app.call(
            "PATCH",
            "/v1/tickets/TKT-0001",
            "operator",
            Some(json!({"status": "blocked", "reason": "waiting on data"})),
            Some("k-patch")
        )
        .await
        .1,
        patched
    );
    assert_eq!(
        app.call(
            "PATCH",
            "/v1/tickets/TKT-0001",
            "operator",
            Some(json!({"reason": "nothing"})),
            None
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        app.call(
            "PATCH",
            "/v1/tickets/TKT-0001",
            "operator",
            Some(json!({"status": "blocked", "reason": "x", "extra": 1})),
            None
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        app.call(
            "PATCH",
            "/v1/tickets/TKT-0001",
            "reader",
            Some(json!({"status": "open", "reason": "nope"})),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // attach and lookup through the attached session
    let (status, attached) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0001/attach",
            "operator",
            Some(json!({"thread": "bridge-1"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(attached["threads"], json!(["rt", "bridge-1"]));
    let (status, found) = app
        .call("GET", "/v1/tickets?thread=bridge-1", "operator", None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(found[0]["id"], "TKT-0001");
    app.call(
        "POST",
        "/v1/tickets",
        "operator",
        Some(json!({"summary": "Second", "exit_criteria": "done", "thread": "rt2"})),
        None,
    )
    .await;
    let (status, conflict) = app
        .call(
            "POST",
            "/v1/tickets/TKT-0002/attach",
            "operator",
            Some(json!({"thread": "bridge-1"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["existing"], "TKT-0001");

    // search: over the caller's own tickets (a reader owns none); empty is 422; the static
    // path is not a ticket ref
    for (who, found) in [("operator", json!("TKT-0001")), ("reader", Value::Null)] {
        let (status, hits) = app
            .call(
                "GET",
                "/v1/tickets/search?q=route%20decision",
                who,
                None,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{hits}");
        assert_eq!(hits["hits"][0]["ref"], found, "{who}");
    }
    assert_eq!(
        app.call("GET", "/v1/tickets/search?q=", "reader", None, None)
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        app.call(
            "GET",
            "/v1/tickets/search?q=x&limit=26",
            "reader",
            None,
            None
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        app.call("GET", "/v1/tickets/search?q=x", "nobody", None, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // events paging backwards; before and after together are refused
    let (status, page) = app
        .call(
            "GET",
            "/v1/tickets/TKT-0001/events?before=1000&limit=2",
            "operator",
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let seqs: Vec<i64> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|w| w[0] > w[1]));
    assert_eq!(
        app.call(
            "GET",
            "/v1/tickets/TKT-0001/events?before=5&after=1",
            "operator",
            None,
            None
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // the full ticket carries the phase 3 fields
    let (_, item) = app
        .call("GET", "/v1/tickets/TKT-0001", "operator", None, None)
        .await;
    for field in ["ref_prefix", "threads", "blockers", "context", "digest"] {
        assert!(!item[field].is_null(), "{field}");
    }
    assert_eq!(item["blockers"], json!(["waiting on data"]));
}
