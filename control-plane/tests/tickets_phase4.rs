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
//! Tickets, phase 4: the indexer feed, chain anchors, dashboard stats and the
//! markdown export. Feed authentication with real workload tokens is covered by the
//! unit tests in `src/ticket/api.rs` (the token signer is crate-private).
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
    anchor::{self, Anchors},
    api::{Caller, FeedAuthenticator, WorkApi, WorkAuthenticator},
    export,
    stats::{STALE_AFTER, Stats},
    store::{
        Actor, CheckpointRequest, CloseRequest, OpenRequest, ProposalRequest, WorkStore,
        iso_from_unix, unix_from_iso,
    },
};
use tower::ServiceExt;
use uuid::Uuid;

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ticket-p4-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }
    fn db(&self) -> PathBuf {
        self.0.join("work").join("work.sqlite3")
    }
    fn registry(&self) -> PathBuf {
        self.0.join("graphs-registry.sqlite3")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One minute per call, starting 2026-10-01T10:01:00Z.
fn clock() -> impl Fn() -> String + Send + 'static {
    let n = Arc::new(AtomicUsize::new(0));
    move || {
        let n = n.fetch_add(1, Ordering::SeqCst) as i64 + 1;
        iso_from_unix(unix_from_iso("2026-10-01T10:00:00+00:00").unwrap() + n * 60)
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

fn store(dir: &Dir) -> WorkStore {
    WorkStore::open(&dir.db()).unwrap().with_clock(clock())
}

fn open(store: &mut WorkStore, thread: &str, summary: &str) -> String {
    let request: OpenRequest = serde_json::from_value(json!({
        "summary": summary, "exit_criteria": "it is done", "thread": thread
    }))
    .unwrap();
    store.open_item(&owner(), &request, None, "d").unwrap().body["id"]
        .as_str()
        .unwrap()
        .to_string()
}

fn handoff(store: &mut WorkStore, id: &str) {
    let request: CheckpointRequest = serde_json::from_value(json!({
        "completed": "first part", "current_state": "halfway", "next_step": "finish"
    }))
    .unwrap();
    store.checkpoint(&owner(), id, &request, None, "c").unwrap();
}

fn close(store: &mut WorkStore, id: &str) {
    let request: CloseRequest =
        serde_json::from_value(json!({"commits": [], "reason": "done"})).unwrap();
    store.close(&owner(), id, &request, None, "x").unwrap();
}

// ── timestamps ──────────────────────────────────────────────────────────────

#[test]
fn iso_timestamps_round_trip_and_reject_garbage() {
    for secs in [0, 1, 86_399, 951_782_400, 1_791_000_000, 4_102_444_800] {
        assert_eq!(unix_from_iso(&iso_from_unix(secs)), Some(secs), "{secs}");
    }
    assert_eq!(
        unix_from_iso("2026-10-04T21:23:04Z"),
        unix_from_iso("2026-10-04T21:23:04+00:00")
    );
    assert_eq!(
        unix_from_iso("2026-10-04T23:23:04.512+02:00"),
        unix_from_iso("2026-10-04T21:23:04+00:00")
    );
    for bad in [
        "",
        "2026-10-04",
        "2026-13-04T00:00:00Z",
        "2026-10-04T24:00:00Z",
        "2026-10-04T21:23:04+0200",
        "2026-10-04T21:23:04.Z",
        "2026-1O-04T21:23:04Z",
    ] {
        assert_eq!(unix_from_iso(bad), None, "{bad}");
    }
}

// ── feed ────────────────────────────────────────────────────────────────────

#[test]
fn feed_pages_every_ticket_in_order_with_ref_summary_status_and_head() {
    let dir = Dir::new();
    let mut s = store(&dir);
    let a = open(&mut s, "t-a", "First ticket");
    let b = open(&mut s, "t-b", "Second ticket");
    s.note(&owner(), &a, "a note", None, "n1").unwrap();
    close(&mut s, &b);

    let page = s.feed(0, 2).unwrap();
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events
            .iter()
            .map(|e| e["seq"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(events[0]["ref"], json!(a));
    assert_eq!(events[0]["summary"], json!("First ticket"));
    assert_eq!(events[0]["status"], json!("open"));
    // A closed ticket's events carry its current status, even the opening event.
    assert_eq!(events[1]["ref"], json!(b));
    assert_eq!(events[1]["status"], json!("done"));
    assert_eq!(page["next"], json!(2));
    assert_eq!(page["head"], json!(4));

    let rest = s.feed(2, 10).unwrap();
    let kinds: Vec<_> = rest["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(kinds, vec!["note", "closed"]);
    assert_eq!(rest["next"], Value::Null);
    assert_eq!(rest["head"], json!(4));

    let empty = s.feed(4, 10).unwrap();
    assert_eq!(empty["events"], json!([]));
    assert_eq!(empty["next"], Value::Null);
}

struct NoGrants;
impl WorkAuthenticator for NoGrants {
    fn authenticate<'a>(
        &'a self,
        _headers: &'a axum::http::HeaderMap,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = titus_control_plane::Result<Caller>> + Send + 'a>,
    > {
        Box::pin(async { Err(titus_control_plane::Error::Denied) })
    }
}
/// Admits only requests carrying `x-service-token: indexer`.
struct Indexer;
impl FeedAuthenticator for Indexer {
    fn authenticate(&self, headers: &axum::http::HeaderMap) -> titus_control_plane::Result<String> {
        match headers.get("x-service-token").and_then(|v| v.to_str().ok()) {
            Some("indexer") => Ok("docling-ingest".into()),
            _ => Err(titus_control_plane::Error::Denied),
        }
    }
}

async fn get(app: &axum::Router, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::get(uri);
    if let Some(token) = token {
        request = request.header("x-service-token", token);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn feed_route_pages_and_validates_and_needs_its_own_authenticator() {
    let dir = Dir::new();
    let mut s = store(&dir);
    let a = open(&mut s, "t-a", "Feed me");
    s.note(&owner(), &a, "one", None, "n1").unwrap();
    s.note(&owner(), &a, "two", None, "n2").unwrap();
    let app = WorkApi::new(s, Arc::new(NoGrants))
        .with_feed(Arc::new(Indexer))
        .router();

    let (status, page) = get(&app, "/v1/tickets/feed?after=0&limit=2", Some("indexer")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["events"].as_array().unwrap().len(), 2);
    assert_eq!(page["next"], json!(2));
    assert_eq!(page["head"], json!(3));
    let (_, last) = get(&app, "/v1/tickets/feed?after=2", Some("indexer")).await;
    assert_eq!(last["events"][0]["payload"]["text"], json!("two"));
    assert_eq!(last["next"], Value::Null);

    assert_eq!(
        get(&app, "/v1/tickets/feed", None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&app, "/v1/tickets/feed", Some("other")).await.0,
        StatusCode::FORBIDDEN
    );
    for bad in ["limit=0", "limit=501", "after=-1", "after=x"] {
        let (status, _) = get(&app, &format!("/v1/tickets/feed?{bad}"), Some("indexer")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    // `feed` is a static segment: it never resolves as a ticket ref.
    let (status, _) = get(&app, "/v1/tickets/TKT-0001", Some("indexer")).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "ticket reads still need a grant"
    );

    // Without a feed authenticator nobody is admitted.
    let closed = WorkApi::new(
        WorkStore::open(&Dir::new().db()).unwrap(),
        Arc::new(NoGrants),
    )
    .router();
    assert_eq!(
        get(&closed, "/v1/tickets/feed", Some("indexer")).await.0,
        StatusCode::FORBIDDEN
    );
}

// ── anchors ─────────────────────────────────────────────────────────────────

#[test]
fn anchors_record_the_head_once_and_verification_reports_them() {
    let dir = Dir::new();
    let mut s = store(&dir);
    let anchors = Anchors::open(&dir.registry()).unwrap();

    // Empty log: nothing to anchor; verification reports no anchor.
    assert_eq!(anchor::anchor_now(&s, &anchors, 1_000).unwrap(), None);
    let report = anchor::verify(&s, Some(&anchors)).unwrap();
    assert_eq!(report["ok"], json!(true));
    assert_eq!(report["last_anchor"], Value::Null);

    let id = open(&mut s, "t", "Anchor me");
    s.note(&owner(), &id, "something", None, "n").unwrap();
    let written = anchor::anchor_now(&s, &anchors, 1_791_000_000)
        .unwrap()
        .unwrap();
    assert_eq!(written.events, 2);
    assert_eq!(written.head, s.head().unwrap().1);
    assert_eq!(written.at, "2026-10-03T04:00:00+00:00");
    // An unchanged head is not anchored again.
    assert_eq!(
        anchor::anchor_now(&s, &anchors, 1_791_003_600).unwrap(),
        None
    );

    let report = anchor::verify(&s, Some(&anchors)).unwrap();
    assert_eq!(report["ok"], json!(true));
    assert_eq!(report["last_anchor"]["matches"], json!(true));
    assert_eq!(report["last_anchor"]["events"], json!(2));

    // Later events do not disturb the anchored position.
    s.note(&owner(), &id, "more", None, "n2").unwrap();
    assert_eq!(
        anchor::verify(&s, Some(&anchors)).unwrap()["ok"],
        json!(true)
    );

    // The anchor row sits in the catalog audit table with the catalog's columns.
    let audit = rusqlite::Connection::open(dir.registry()).unwrap();
    let (resource, action, outcome): (String, String, String) = audit
        .query_row(
            "SELECT resource, action, outcome FROM audit ORDER BY sequence DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (resource.as_str(), action.as_str()),
        ("ticket:public", "ticket.anchor")
    );
    let outcome: Value = serde_json::from_str(&outcome).unwrap();
    assert_eq!(outcome["events"], json!(2));
}

#[test]
fn verification_fails_when_history_was_rewritten_after_an_anchor() {
    // The anchored store and a store whose history differs (as if the log had been
    // rewritten with every hash recomputed: its own chain is internally valid).
    let original = Dir::new();
    let mut a = store(&original);
    let id = open(&mut a, "t", "Original history");
    a.note(&owner(), &id, "what really happened", None, "n")
        .unwrap();
    let anchors = Anchors::open(&original.registry()).unwrap();
    anchor::anchor_now(&a, &anchors, 1_791_000_000)
        .unwrap()
        .unwrap();

    let forged = Dir::new();
    let mut b = store(&forged);
    let id = open(&mut b, "t", "Original history");
    b.note(&owner(), &id, "a different story", None, "n")
        .unwrap();
    b.note(&owner(), &id, "and more", None, "n2").unwrap();
    assert_eq!(
        b.verify_chain().unwrap()["ok"],
        json!(true),
        "self-consistent"
    );

    let report = anchor::verify(&b, Some(&anchors)).unwrap();
    assert_eq!(report["ok"], json!(false));
    assert_eq!(report["last_anchor"]["matches"], json!(false));

    // A truncated log (fewer events than the anchor recorded) also fails.
    let short = Dir::new();
    let mut c = store(&short);
    open(&mut c, "t", "Original history");
    let report = anchor::verify(&c, Some(&anchors)).unwrap();
    assert_eq!(report["ok"], json!(false));
    assert_eq!(report["last_anchor"]["matches"], json!(false));
}

// ── stats ───────────────────────────────────────────────────────────────────

#[test]
fn stats_count_status_stale_handoffs_and_pending_proposals() {
    let dir = Dir::new();
    let mut s = store(&dir);
    let a = open(&mut s, "t-a", "Has a handoff");
    handoff(&mut s, &a);
    let b = open(&mut s, "t-b", "Blocked one");
    s.log(&owner(), &b, "blocker", "waiting", &[], None, "bl")
        .unwrap();
    let c = open(&mut s, "t-c", "Proposed");
    let proposal: ProposalRequest =
        serde_json::from_value(json!({"outcome": "all done here", "evidence": []})).unwrap();
    s.propose_close(&owner(), &c, &proposal, None, "p").unwrap();
    let d = open(&mut s, "t-d", "Closed one");
    close(&mut s, &d);

    // The clock started at 2026-10-01T10:00Z and advanced a minute per event.
    let start = unix_from_iso("2026-10-01T10:00:00+00:00").unwrap();
    let fresh = s.stats(start + 3600, STALE_AFTER).unwrap();
    assert_eq!(
        fresh,
        Stats {
            open: 2,
            blocked: 1,
            done: 1,
            stale: 0,
            without_handoff: 2,
            proposals_pending: 1,
        }
    );
    let later = s.stats(start + STALE_AFTER + 3600, STALE_AFTER).unwrap();
    assert_eq!(
        later.stale, 3,
        "every not-done ticket went quiet for a week"
    );
    assert_eq!(later.done, 1);
    // A new event makes that ticket fresh again.
    s.note(&owner(), &a, "still alive", None, "alive").unwrap();
    let now = s.stats(start + 60 * 20, STALE_AFTER).unwrap();
    assert_eq!(now.stale, 0);
}

// ── export ──────────────────────────────────────────────────────────────────

fn files(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().to_string(),
                fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

fn exportable(dir: &Dir) -> WorkStore {
    let mut s = store(dir);
    let a = open(&mut s, "t-a", "Fold DCGM into the docker exporter!");
    s.log(
        &owner(),
        &a,
        "decision",
        "# not a heading\nkeep it simple",
        &["ev-1".into()],
        None,
        "d1",
    )
    .unwrap();
    handoff(&mut s, &a);
    // After the handoff, so it lands in the context pack and forces a longer fence.
    s.note(&owner(), &a, "use ``` fences", None, "n1").unwrap();
    let b = open(&mut s, "t-b", "../../etc/passwd | sneaky");
    close(&mut s, &b);
    s
}

#[test]
fn export_is_deterministic_and_complete() {
    let dir = Dir::new();
    let s = exportable(&dir);
    let out = dir.0.join("out");
    let first = export::export(&s, &out).unwrap();
    assert_eq!((first.tickets, first.written, first.unchanged), (2, 3, 0));
    let snapshot = files(&out);
    let names: Vec<_> = snapshot.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "TKT-0001-fold-dcgm-into-the-docker-exporter.md",
            "TKT-0002-etc-passwd-sneaky.md",
            "index.md",
        ]
    );
    // A rerun writes nothing and leaves identical bytes.
    let second = export::export(&s, &out).unwrap();
    assert_eq!(
        (second.tickets, second.written, second.unchanged),
        (2, 0, 3)
    );
    assert_eq!(files(&out), snapshot);
    // A fresh directory gets byte-identical files.
    let again = dir.0.join("again");
    export::export(&s, &again).unwrap();
    assert_eq!(files(&again), snapshot);

    let ticket = String::from_utf8(snapshot[0].1.clone()).unwrap();
    assert!(ticket.starts_with("---\nid: \"TKT-0001\"\nstatus: \"open\"\n"));
    assert!(ticket.contains(export::MARKER));
    assert!(ticket.contains("# TKT-0001: Fold DCGM into the docker exporter!"));
    assert!(
        ticket.contains("## Current context\n\n````text\n"),
        "fence longer than ```"
    );
    assert!(ticket.contains("Last handoff"));
    assert!(ticket.contains("## History (4 events)"));
    assert!(ticket.contains("### #2 decision"));
    // Event text cannot forge headings.
    assert!(ticket.contains("\\# not a heading"));
    assert!(!ticket.contains("\n# not a heading"));
    assert!(ticket.contains("  - ev-1"));

    let index = String::from_utf8(snapshot[2].1.clone()).unwrap();
    assert!(index.starts_with(export::MARKER));
    let rows: Vec<_> = index.lines().filter(|l| l.starts_with("| [")).collect();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].starts_with(
        "| [TKT-0002](TKT-0002-etc-passwd-sneaky.md) | done | ../../etc/passwd \\| sneaky |"
    ));
    assert!(
        rows[1]
            .starts_with("| [TKT-0001](TKT-0001-fold-dcgm-into-the-docker-exporter.md) | open |")
    );
}

#[test]
fn export_never_writes_outside_its_directory() {
    assert_eq!(export::slug("../../etc/passwd"), "etc-passwd");
    assert_eq!(export::slug("///"), "ticket");
    assert_eq!(export::slug(&"a".repeat(80)).len(), 40);
    assert_eq!(export::file_name("../WI-0001", "x"), None);
    assert_eq!(
        export::file_name("tkt-0001", "x"),
        None,
        "only canonical refs"
    );
    assert_eq!(
        export::file_name("TKT-0001", "a/b"),
        Some("TKT-0001-a-b.md".into())
    );

    let dir = Dir::new();
    let s = exportable(&dir);
    let out = dir.0.join("out");
    fs::create_dir(&out).unwrap();
    // A symlink planted at a target path is replaced, never followed.
    let victim = dir.0.join("victim.txt");
    fs::write(&victim, "untouched").unwrap();
    let planted = out.join("TKT-0002-etc-passwd-sneaky.md");
    std::os::unix::fs::symlink(&victim, &planted).unwrap();
    let temp_trap = out.join(".index.md.tmp");
    std::os::unix::fs::symlink(&victim, &temp_trap).unwrap();
    export::export(&s, &out).unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
    assert!(
        fs::symlink_metadata(&planted)
            .unwrap()
            .file_type()
            .is_file()
    );
    assert!(
        fs::symlink_metadata(&temp_trap).is_err(),
        "stale temp link removed"
    );

    // The directory itself may not be a symlink.
    let link = dir.0.join("linked");
    std::os::unix::fs::symlink(&out, &link).unwrap();
    assert!(export::export(&s, &link).is_err());
}

#[test]
fn export_reads_a_store_opened_read_only() {
    let dir = Dir::new();
    let s = exportable(&dir);
    drop(s);
    let ro = WorkStore::open_read_only(&dir.db()).unwrap();
    let out = dir.0.join("ro");
    let report = export::export(&ro, &out).unwrap();
    assert_eq!(report.tickets, 2);
    assert!(WorkStore::open_read_only(&dir.0.join("missing.sqlite3")).is_err());
}
