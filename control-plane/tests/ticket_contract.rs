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
//! The ticket store's contract, as one script of operations whose every answer is
//! written down. The SQLite backend runs it in the image build. The PostgreSQL backend
//! must give the same answer at every step, end on the same chain head, and hold the same
//! tickets; those tests need a server and are ignored by default:
//!
//! `bash scripts/ticket-contract.sh` starts a scratch PostgreSQL, runs them and removes it.
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use titus_control_plane::ticket::{
    anchor::{Anchor, Anchors, anchor_now},
    backend::Backend,
    goal::Command,
    pg::{Pg, PgConfig, Refused, connect, migrate},
    pg_import,
    shadow::{self, Follower},
    sqlite::Sqlite,
    store::{
        Actor, CheckpointRequest, CloseRequest, OpenRequest, Outcome, PatchRequest,
        ProposalRequest, Scope, WorkError, WorkResult, WorkStore, unix_from_iso,
    },
};
use uuid::Uuid;

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ticket-contract-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn db(&self) -> PathBuf {
        self.0.join("work").join("work.sqlite3")
    }
    fn registry(&self) -> PathBuf {
        self.0.join("registry.sqlite3")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A clock that starts at `2026-10-01T10:01:00+00:00` and adds a minute per reading, so
/// two stores given the same script stamp the same times.
fn clock() -> impl Fn() -> String + Send + 'static {
    let n = Arc::new(AtomicUsize::new(0));
    move || {
        let n = n.fetch_add(1, Ordering::SeqCst) + 1;
        format!("2026-10-{:02}T10:{:02}:00+00:00", 1 + n / 60, n % 60)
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

fn answer(result: WorkResult<Outcome>) -> Value {
    match result {
        Ok(o) => json!({"status": o.status, "body": o.body, "events": o.events}),
        Err(e) => json!({"error": format!("{e:?}")}),
    }
}

fn read(result: WorkResult<Value>) -> Value {
    result.unwrap_or_else(|e| json!({"error": format!("{e:?}")}))
}

/// Every operation the store has, in an order that reaches each kind of event, the
/// refusals, idempotent replay, paging and a rebuild. Returns each step's label and answer.
fn script<B: Backend>(store: &mut WorkStore<B>) -> Vec<(String, Value)> {
    let mut out: Vec<(String, Value)> = Vec::new();
    let owner = who("owner@example.com", false);
    let other = who("other@example.com", false);
    let admin = who("admin@example.com", true);
    let open = |summary: &str, thread: &str| -> OpenRequest {
        serde_json::from_value(json!({
            "summary": summary, "exit_criteria": "the cause is written down",
            "constraints": ["read-only access"], "hints": {"zeta": 1, "alpha": [2.5, "b"]},
            "thread": thread,
        }))
        .unwrap()
    };
    macro_rules! step {
        ($label:expr, $value:expr) => {{
            let value = $value;
            out.push(($label.to_string(), value.clone()));
            value
        }};
    }
    // Steps the rest of the script depends on must succeed on every backend.
    macro_rules! must {
        ($label:expr, $result:expr) => {{
            let value = step!($label, answer($result));
            assert!(value.get("error").is_none(), "{}: {value}", $label);
            value
        }};
    }

    let a = must!(
        "open a",
        store.open_item(
            &owner,
            &open("Trace the packet loss on the uplink", "thread-a"),
            Some("k-open"),
            "d1"
        )
    )["body"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    step!(
        "open a again, same key",
        answer(store.open_item(
            &owner,
            &open("Trace the packet loss on the uplink", "thread-a"),
            Some("k-open"),
            "d1"
        ))
    );
    step!(
        "same key, another request",
        answer(store.open_item(
            &owner,
            &open("Something else", "thread-z"),
            Some("k-open"),
            "d2"
        ))
    );
    step!(
        "second open on the thread",
        answer(store.open_item(&owner, &open("A duplicate", "thread-a"), None, "d"))
    );
    let b = must!(
        "open b",
        store.open_item(
            &other,
            &open("Résumé parser drops accented names", "thread-b"),
            None,
            "d"
        )
    )["body"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    must!(
        "note",
        store.note(&owner, &a, "Loss starts at the second hop.", None, "d")
    );
    must!(
        "finding with evidence",
        store.log(
            &owner,
            &a,
            "finding",
            "The uplink drops 3% of packets under load.",
            &["mtr run 14".into()],
            None,
            "d"
        )
    );
    must!(
        "decision",
        store.log(
            &owner,
            &a,
            "decision",
            "Replace the transceiver first.",
            &[],
            None,
            "d"
        )
    );
    must!(
        "blocker",
        store.log(
            &owner,
            &a,
            "blocker",
            "Waiting for the spare part.",
            &[],
            None,
            "d"
        )
    );
    step!(
        "unknown log kind",
        answer(store.log(&owner, &a, "rumour", "x", &[], None, "d"))
    );
    step!(
        "unknown ticket",
        answer(store.note(&owner, "TKT-9999", "x", None, "d"))
    );
    let unblock: PatchRequest =
        serde_json::from_value(json!({"status": "open", "reason": "The part arrived."})).unwrap();
    must!("unblock", store.patch(&owner, &a, &unblock, None, "d"));
    let checkpoint: CheckpointRequest = serde_json::from_value(json!({
        "completed": "Swapped the transceiver", "current_state": "Loss is gone on the uplink",
        "next_step": "Watch for a day", "evidence": ["mtr run 15"],
        "open_questions": ["Was the old part faulty or dirty?"],
    }))
    .unwrap();
    must!(
        "checkpoint",
        store.checkpoint(&owner, &a, &checkpoint, Some("k-cp"), "d-cp")
    );
    step!(
        "checkpoint replayed",
        answer(store.checkpoint(&owner, &a, &checkpoint, Some("k-cp"), "d-cp"))
    );
    must!("attach", store.attach(&owner, &a, "session-1", None, "d"));
    step!(
        "attach again",
        answer(store.attach(&owner, &a, "session-1", None, "d"))
    );

    // The record: feedback of several kinds and targets, then some of it read.
    for (label, body) in [
        (
            "feedback on a claim",
            json!({"target": {"rid": "7c1e9a02", "claim": 4}, "category": "wrong_fact",
                   "text": "The loss is on the downlink, not the uplink."}),
        ),
        (
            "feedback on an event",
            json!({"target": {"seq": 3}, "category": "missing", "text": "No baseline run."}),
        ),
        (
            "feedback on a turn",
            json!({"target": {"rid": "7c1e9a02"}, "category": "good"}),
        ),
    ] {
        must!(
            label,
            store.record(&owner, &a, "feedback", &body, None, "d")
        );
    }
    step!(
        "feedback without a target",
        answer(store.record(
            &owner,
            &a,
            "feedback",
            &json!({"category": "good"}),
            None,
            "d"
        ))
    );
    must!(
        "feedback read",
        store.record(
            &owner,
            &a,
            "feedback_consumed",
            &json!({"ids": ["f1", "f3"], "rid": "9d2b00aa"}),
            None,
            "d"
        )
    );
    step!(
        "feedback read twice",
        answer(store.record(
            &owner,
            &a,
            "feedback_consumed",
            &json!({"ids": ["f1"], "rid": "9d2b00aa"}),
            None,
            "d"
        ))
    );
    step!(
        "comment",
        answer(store.record(
            &owner,
            &a,
            "comment",
            &json!({"text": "Good catch on the second hop."}),
            None,
            "d"
        ))
    );

    // A goal with a wakeup, on the ticket whose objective does not change.
    let goal = |value: Value| -> Command { serde_json::from_value(value).unwrap() };
    let ticket_revision = store.item(&a).unwrap().revision;
    must!(
        "goal create",
        store.goal_command(
            &owner,
            &a,
            goal(
                json!({"action": "create", "ticket_revision": ticket_revision, "max_calls": 4,
                "max_seconds": 60,
                "criteria": [{"kind": "human", "description": "Review the evidence"}]})
            ),
            Some("k-goal"),
            "d-goal"
        )
    );
    let due = unix_from_iso("2026-10-02T00:00:00+00:00").unwrap();
    let revision = store.goal_read(&owner, &a).unwrap()["goal"]["revision"]
        .as_u64()
        .unwrap();
    must!(
        "goal wake",
        store.goal_command(
            &owner,
            &a,
            goal(
                json!({"action": "wake", "revision": revision, "id": "wake-a",
                        "not_before": due})
            ),
            None,
            "d"
        )
    );
    step!(
        "goal command by a stranger",
        answer(store.goal_command(
            &other,
            &a,
            goal(json!({"action": "remove_budget", "revision": revision + 1})),
            None,
            "d"
        ))
    );
    step!("goal read", read(store.goal_read(&owner, &a)));
    step!(
        "wakeups before due",
        json!(store.due_goal_wakeups(due - 1).unwrap())
    );
    step!(
        "wakeups when due",
        json!(store.due_goal_wakeups(due).unwrap())
    );
    store.goal_wakeup_delivered(&a, "wake-a", due).unwrap();
    store.goal_wakeup_delivered(&a, "wake-a", due + 5).unwrap();
    step!(
        "wakeups once delivered",
        json!(store.due_goal_wakeups(due).unwrap())
    );

    // The other ticket: amended, proposed, closed, reopened.
    let amend: PatchRequest = serde_json::from_value(json!({
        "amend": {"summary": "Résumé parser drops names with diacritics",
                  "constraints": ["no schema change"]},
        "reason": "Narrowed after reproducing it.",
    }))
    .unwrap();
    must!("amend", store.patch(&other, &b, &amend, None, "d"));
    step!(
        "amend by a stranger",
        answer(store.patch(&owner, &b, &amend, None, "d"))
    );
    let proposal = ProposalRequest {
        outcome: "Fixed by normalising to NFC before matching.".into(),
        evidence: vec!["test_names_roundtrip".into()],
    };
    must!(
        "propose close",
        store.propose_close(&other, &b, &proposal, None, "d")
    );
    step!("list proposed", list(store, "proposed", 10, 0));
    let close = CloseRequest {
        commits: vec!["0123abc".into()],
        reason: "Merged.".into(),
    };
    step!(
        "close by a stranger",
        answer(store.close(&owner, &b, &close, None, "d"))
    );
    must!(
        "close by an admin",
        store.close(&admin, &b, &close, None, "d")
    );
    step!(
        "blocker on a closed ticket",
        answer(store.log(&other, &b, "blocker", "late", &[], None, "d"))
    );
    must!(
        "note on a closed ticket",
        store.note(&other, &b, "Post-mortem filed.", None, "d")
    );
    step!(
        "thread of a closed ticket",
        json!(store.for_thread("thread-b").unwrap())
    );
    must!(
        "reopen",
        store.reopen(
            &other,
            &b,
            "A name with a combining mark still fails.",
            None,
            "d"
        )
    );
    for n in 0..6 {
        must!(
            format!("note {n}"),
            store.note(
                &other,
                &b,
                &format!("Retry {n} of the combining-mark case."),
                None,
                "d"
            )
        );
    }

    // Reads.
    for id in [&a, &b] {
        step!(format!("get {id}"), read(store.get(id)));
        step!(format!("events {id}"), read(store.events(id, 0, 4)));
        step!(
            format!("events {id} newest"),
            read(store.events_before(id, i64::MAX, 3))
        );
    }
    let next = store.events(&a, 0, 4).unwrap()["next"].as_i64().unwrap();
    step!("events a, second page", read(store.events(&a, next, 4)));
    step!(
        "events of an unknown ticket",
        read(store.events("TKT-9999", 0, 4))
    );
    for thread in ["thread-a", "session-1", "thread-b", "nowhere", ""] {
        step!(
            format!("thread {thread:?}"),
            json!(store.for_thread(thread).unwrap())
        );
    }
    for (status, limit, offset) in [("open", 10, 0), ("all", 1, 0), ("all", 1, 1), ("bad", 1, 0)] {
        step!(
            format!("list {status} {limit} {offset}"),
            list(store, status, limit, offset)
        );
    }
    step!("feed", read(store.feed(0, 5)));
    step!("feed, second page", read(store.feed(5, 500)));
    step!("feed past the head", read(store.feed(10_000, 5)));
    let (events, head) = store.head().unwrap();
    step!("head", json!([events, head]));
    step!("hash of event 3", json!(store.hash_at(3).unwrap()));
    step!(
        "hash of no event",
        json!(store.hash_at(events + 1).unwrap())
    );
    step!("chain", read(store.verify_chain()));
    let now = unix_from_iso("2026-10-20T00:00:00+00:00").unwrap();
    step!(
        "stats",
        json!(format!("{:?}", store.stats(now, 7 * 86_400).unwrap()))
    );
    step!(
        "stats, nothing stale yet",
        json!(format!("{:?}", store.stats(now, 90 * 86_400).unwrap()))
    );
    for (query, status) in [("", "all"), ("uplink", "nope"), (&*"x".repeat(301), "all")] {
        step!(
            format!("search refused {status}"),
            read(store.search(query, status, 5))
        );
    }
    let tickets = |store: &WorkStore<B>| -> Value {
        json!(
            store
                .snapshot()
                .unwrap()
                .iter()
                .map(|i| i.to_json())
                .collect::<Vec<_>>()
        )
    };
    let before = step!("tickets", tickets(store));
    store.rebuild_projection().unwrap();
    assert_eq!(tickets(store), before, "a rebuild changed a ticket");
    step!(
        "thread after a rebuild",
        json!(store.for_thread("session-1").unwrap())
    );
    step!(
        "wakeups after a rebuild",
        json!(store.due_goal_wakeups(due).unwrap())
    );

    // Ownership scope. A ticket from before principals were recorded is owned by address.
    let early = Actor {
        principal: String::new(),
        ..who("  Early@Example.com ", false)
    };
    let legacy = must!(
        "open a ticket with no principal",
        store.open_item(
            &early,
            &open("Notes from before principals were recorded", "thread-early"),
            None,
            "d"
        )
    )["body"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let nobody = Actor {
        principal: String::new(),
        alias: String::new(),
        ..who("", false)
    };
    for (label, scope) in [
        ("everyone's", Scope::All),
        ("an admin", Scope::of(&admin)),
        ("owner", Scope::of(&owner)),
        ("other", Scope::of(&other)),
        ("early", Scope::of(&early)),
        ("a stranger", Scope::of(&who("stranger@example.com", false))),
        ("nobody", Scope::of(&nobody)),
    ] {
        // What the rule says, newest first: each backend's SQL filter must agree with it.
        let mut owned = store.snapshot().unwrap();
        owned.retain(|item| scope.admits(item));
        owned.sort_by_key(|item| std::cmp::Reverse(item.num));
        let owned: Vec<String> = owned.into_iter().map(|item| item.id).collect();
        let (total, listed) = store.list_in(&scope, "all", 50, 0).unwrap();
        let listed: Vec<&str> = listed.iter().map(|t| t["id"].as_str().unwrap()).collect();
        assert_eq!(listed, owned, "list as {label}");
        assert_eq!(total, owned.len(), "total as {label}");
        // The count and the page are scoped alike when the page is short.
        assert_eq!(store.list_in(&scope, "all", 1, 0).unwrap().0, owned.len());
        step!(format!("list as {label}"), json!(listed));
        let hits = store.search_in(&scope, "uplink", "all", 10).unwrap();
        let hits: Vec<&str> = hits["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["ref"].as_str().unwrap())
            .collect();
        assert!(
            hits.iter().all(|h| owned.iter().any(|o| o == h)),
            "search as {label}: {hits:?}"
        );
        step!(format!("search as {label}"), json!(hits));
        for (thread, id) in [("thread-a", &a), ("thread-early", &legacy)] {
            let seen = owned.contains(id);
            assert_eq!(
                store.for_thread_in(&scope, thread).unwrap().is_some(),
                seen,
                "{thread} as {label}"
            );
            match store.item_for(&scope, id) {
                Ok(item) => assert!(seen && item.id == *id, "{id} as {label}"),
                // Exactly what a missing ticket answers.
                Err(e) => assert!(
                    !seen
                        && format!("{e:?}")
                            == format!(
                                "{:?}",
                                store.item_for(&Scope::All, "TKT-9999").unwrap_err()
                            )
                            .replace("TKT-9999", id),
                    "{id} as {label}: {e:?}"
                ),
            }
        }
    }
    out
}

fn list<B: Backend>(store: &WorkStore<B>, status: &str, limit: usize, offset: usize) -> Value {
    match store.list(status, limit, offset) {
        Ok((total, items)) => json!({"total": total, "items": items}),
        Err(e) => json!({"error": format!("{e:?}")}),
    }
}

/// Which tickets a search finds, in order.
fn found<B: Backend>(store: &WorkStore<B>, query: &str, status: &str) -> Vec<String> {
    store.search(query, status, 10).unwrap()["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["ref"].as_str().unwrap().to_string())
        .collect()
}

fn sqlite(dir: &Dir) -> WorkStore<Sqlite> {
    WorkStore::open(&dir.db()).unwrap().with_clock(clock())
}

#[test]
fn sqlite_answers_the_script_the_same_way_every_time() {
    let (one, two) = (Dir::new(), Dir::new());
    let (mut first, mut second) = (sqlite(&one), sqlite(&two));
    let transcript = script(&mut first);
    assert_eq!(transcript, script(&mut second));
    assert_eq!(first.head().unwrap(), second.head().unwrap());
    let answer =
        |label: &str| -> &Value { &transcript.iter().find(|(l, _)| l == label).unwrap().1 };
    // The script reaches what it claims to: refusals, replay, the chain, the record.
    assert_eq!(
        answer("open a again, same key")["body"],
        answer("open a")["body"]
    );
    assert_eq!(answer("open a again, same key")["events"], json!([]));
    for refused in [
        "same key, another request",
        "second open on the thread",
        "close by a stranger",
        "goal command by a stranger",
        "feedback read twice",
        "events of an unknown ticket",
    ] {
        assert!(answer(refused).get("error").is_some(), "{refused}");
    }
    assert_eq!(answer("chain")["ok"], true);
    assert_eq!(answer("wakeups before due"), &json!([]));
    assert_eq!(answer("wakeups when due").as_array().unwrap().len(), 1);
    assert_eq!(answer("wakeups once delivered"), &json!([]));
    assert_eq!(answer("wakeups after a rebuild"), &json!([]));
    assert_eq!(answer("list proposed")["total"], 1);
    let unread = &answer("get TKT-0001")["record"]["feedback"];
    assert_eq!(unread.as_array().unwrap().len(), 1, "{unread}");
    assert_eq!(found(&first, "uplink transceiver", "all"), ["TKT-0001"]);
    assert_eq!(found(&first, "combining", "open"), ["TKT-0002"]);
    // Each person's list is their own tickets; an admin's is all of them.
    assert_eq!(answer("list as owner"), &json!(["TKT-0001"]));
    assert_eq!(answer("list as other"), &json!(["TKT-0002"]));
    assert_eq!(answer("list as a stranger"), &json!([]));
    assert_eq!(answer("list as nobody"), &json!([]));
    assert_eq!(answer("list as early").as_array().unwrap().len(), 1);
    assert_eq!(answer("list as an admin"), answer("list as everyone's"));
    assert_eq!(answer("search as owner"), &json!(["TKT-0001"]));
    assert_eq!(answer("search as other"), &json!([]));
    assert_eq!(answer("search as an admin"), &json!(["TKT-0001"]));
}

// ── PostgreSQL ────────────────────────────────────────────────────────────────

/// A schema of its own in the scratch server, dropped when the test ends.
#[test]
fn a_store_from_an_older_build_is_rebuilt_from_its_log_when_opened() {
    let dir = Dir::new();
    let mut lite = sqlite(&dir);
    script(&mut lite);
    let complete = lite.snapshot().unwrap();
    let head = lite.head().unwrap();
    // A ticket row as a build that knew nothing of threads left it, in a store still
    // marked with that build's version.
    let stale = "UPDATE work_items SET state=json_set(state,'$.threads',json('[]'))
                 WHERE id='TKT-0001'";
    lite.raw().execute(stale, []).unwrap();
    lite.raw()
        .execute(
            "UPDATE ticket_meta SET value='1' WHERE key='derived_version'",
            [],
        )
        .unwrap();
    assert_ne!(lite.snapshot().unwrap(), complete);
    drop(lite);

    let lite = sqlite(&dir);
    assert_eq!(lite.snapshot().unwrap(), complete);
    // The log is what it was: the rebuild writes tickets, not events.
    assert_eq!(lite.head().unwrap(), head);
    assert_eq!(lite.verify_chain().unwrap()["ok"], true);
    assert_eq!(found(&lite, "uplink transceiver", "all"), ["TKT-0001"]);

    // A store already at this build's version is opened as it is.
    lite.raw().execute(stale, []).unwrap();
    drop(lite);
    assert_ne!(sqlite(&dir).snapshot().unwrap(), complete);
}

struct Schema {
    name: String,
}

fn env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is not set; see scripts/ticket-contract.sh"))
}

/// `variable` names the environment variable that holds `user`'s password for the scratch
/// server (a throwaway one, made by scripts/ticket-contract.sh).
fn config(user: &str, variable: &str, schema: &str) -> PgConfig {
    PgConfig {
        host: env("TICKETS_TEST_HOST"),
        port: env("TICKETS_TEST_PORT").parse().unwrap(),
        user: user.into(),
        password: env(variable),
        schema: schema.into(),
        ca: env("TICKETS_TEST_CA").into(),
    }
}

impl Schema {
    fn new() -> Self {
        let name = format!("c_{}", &Uuid::new_v4().simple().to_string()[..16]);
        migrate(&config(
            "tickets_owner",
            "TICKETS_TEST_OWNER_PASSWORD",
            &name,
        ))
        .unwrap();
        // Migrating twice changes nothing and does not fail.
        migrate(&config(
            "tickets_owner",
            "TICKETS_TEST_OWNER_PASSWORD",
            &name,
        ))
        .unwrap();
        Self { name }
    }
    fn open(&self) -> Pg {
        Pg::open(&config(
            "tickets_app",
            "TICKETS_TEST_APP_PASSWORD",
            &self.name,
        ))
        .unwrap()
    }
    fn store(&self) -> WorkStore<Pg> {
        WorkStore::over(self.open()).with_clock(clock())
    }
    /// A plain connection as `user`, with this schema on the search path.
    fn sql(&self, user: &str, variable: &str) -> postgres::Client {
        connect(&config(user, variable, &self.name)).unwrap()
    }
    fn owner(&self) -> postgres::Client {
        self.sql("tickets_owner", "TICKETS_TEST_OWNER_PASSWORD")
    }
    fn app(&self) -> postgres::Client {
        self.sql("tickets_app", "TICKETS_TEST_APP_PASSWORD")
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        let _ = self
            .owner()
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.name));
    }
}

// The connection itself (docs/encryption.md). The scratch server is started as tickets-db is
// (scripts/scratch-postgres.sh), so these hold for the server the stack runs.

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn the_connection_is_tls_13_and_the_server_is_verified() {
    let schema = Schema::new();
    let row = schema
        .app()
        .query_one(
            "SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            &[],
        )
        .unwrap();
    assert!(row.get::<_, bool>(0));
    assert_eq!(row.get::<_, String>(1), "TLSv1.3");
}

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn the_server_refuses_a_connection_without_tls() {
    let error = postgres::Config::new()
        .host(&env("TICKETS_TEST_HOST"))
        .port(env("TICKETS_TEST_PORT").parse().unwrap())
        .dbname("tickets")
        .user("tickets_app")
        .password(env("TICKETS_TEST_APP_PASSWORD"))
        .ssl_mode(postgres::config::SslMode::Disable)
        .connect(postgres::NoTls)
        .err()
        .unwrap();
    let refusal = error.as_db_error().expect("the server's own refusal");
    assert_eq!(refusal.code().code(), "28000", "{refusal}");
    assert!(refusal.message().contains("no encryption"), "{refusal}");
}

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn a_server_another_ca_signed_is_refused() {
    let mut other = config("tickets_app", "TICKETS_TEST_APP_PASSWORD", "tickets");
    other.ca = env("TICKETS_TEST_OTHER_CA").into();
    assert!(matches!(connect(&other), Err(WorkError::Unavailable)));
    // A CA file that is missing or empty is never a reason to connect without one.
    let dir = Dir::new();
    other.ca = dir.0.join("absent.crt");
    assert!(matches!(connect(&other), Err(WorkError::Unavailable)));
    std::fs::write(dir.0.join("empty.crt"), "").unwrap();
    other.ca = dir.0.join("empty.crt");
    assert!(matches!(connect(&other), Err(WorkError::Unavailable)));
    // The control: the same settings with the right CA connect.
    other.ca = env("TICKETS_TEST_CA").into();
    assert!(connect(&other).is_ok());
}

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn a_server_dialled_by_a_name_its_certificate_lacks_is_refused() {
    // TICKETS_TEST_UNNAMED_HOST reaches the same server by a name its certificate does not
    // carry; TICKETS_TEST_HOST is one it does.
    let mut unnamed = config("tickets_app", "TICKETS_TEST_APP_PASSWORD", "tickets");
    assert!(connect(&unnamed).is_ok());
    unnamed.host = env("TICKETS_TEST_UNNAMED_HOST");
    assert!(matches!(connect(&unnamed), Err(WorkError::Unavailable)));
}

fn count(db: &mut postgres::Client, sql: &str) -> i64 {
    db.query_one(sql, &[]).unwrap().get(0)
}

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn postgres_answers_every_step_as_sqlite_does() {
    let dir = Dir::new();
    let schema = Schema::new();
    let (mut lite, mut pg) = (sqlite(&dir), schema.store());
    let (want, got) = (script(&mut lite), script(&mut pg));
    assert_eq!(want.len(), got.len());
    for ((label, want), (_, got)) in want.iter().zip(&got) {
        assert_eq!(got, want, "step {label:?}");
    }
    assert_eq!(pg.head().unwrap(), lite.head().unwrap());
    assert_eq!(pg.snapshot().unwrap(), lite.snapshot().unwrap());

    // Ranking differs between the two engines; which tickets match must not.
    for (query, status) in [
        ("uplink transceiver", "all"),
        ("combining", "open"),
        ("diacritics", "all"),
        ("packet loss", "open"),
        ("nothing-matches-this", "all"),
    ] {
        let mut want = found(&lite, query, status);
        let mut got = found(&pg, query, status);
        want.sort();
        got.sort();
        assert_eq!(got, want, "search {query:?}");
    }
    // One hit per ticket, the ticket with more matching events first.
    assert_eq!(found(&pg, "combining mark retry", "all"), ["TKT-0002"]);
    let hit = &pg.search("transceiver", "all", 5).unwrap()["hits"][0];
    assert!(
        hit["snippet"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("transceiver"),
        "{hit}"
    );

    // The feedback table holds every record, read or not, with what it was about.
    let mut db = schema.app();
    let rows = db
        .query(
            "SELECT fid, category, target_rid, target_claim, target_seq, body,
                    consumed_seq IS NOT NULL, consumed_rid
             FROM feedback ORDER BY seq",
            &[],
        )
        .unwrap();
    let seen: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!([
                r.get::<_, String>(0),
                r.get::<_, String>(1),
                r.get::<_, Option<String>>(2),
                r.get::<_, Option<i32>>(3),
                r.get::<_, Option<i64>>(4),
                r.get::<_, String>(5),
                r.get::<_, bool>(6),
                r.get::<_, Option<String>>(7)
            ])
        })
        .collect();
    assert_eq!(
        json!(seen),
        json!([
            [
                "f1",
                "wrong_fact",
                "7c1e9a02",
                4,
                null,
                "The loss is on the downlink, not the uplink.",
                true,
                "9d2b00aa"
            ],
            [
                "f2",
                "missing",
                null,
                null,
                3,
                "No baseline run.",
                false,
                null
            ],
            ["f3", "good", "7c1e9a02", null, null, "", true, "9d2b00aa"],
        ])
    );
    // The script ended with a rebuild: the projections it left are the rebuilt ones.
    let events = pg.head().unwrap().0;
    assert_eq!(count(&mut db, "SELECT count(*) FROM work_events"), events);
    // Two tickets from the script and the one its ownership steps open, each with a thread.
    assert_eq!(count(&mut db, "SELECT count(*) FROM work_items"), 3);
    assert_eq!(count(&mut db, "SELECT count(*) FROM ticket_threads"), 4);
    assert!(count(&mut db, "SELECT count(*) FROM ticket_search") > 10);
    assert_eq!(
        count(
            &mut db,
            "SELECT count(*) FROM work_events WHERE payload->>'thread' = 'thread-a'"
        ),
        1,
        "the JSONB copy of a payload is queryable"
    );
    // A store opened again serves the same tickets.
    drop(pg);
    assert_eq!(schema.store().snapshot().unwrap(), lite.snapshot().unwrap());
}

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn postgres_refuses_every_change_to_the_log() {
    let schema = Schema::new();
    let mut pg = schema.store();
    script(&mut pg);
    let head = pg.head().unwrap();
    let insert = "INSERT INTO work_events(seq,item,kind,at,at_ts,actor,actor_principal,workload,
                    task_id,payload_text,imported,prev_hash,hash)
                  SELECT $1,item,kind,at,at_ts,actor,actor_principal,workload,task_id,
                    payload_text,imported,$2,$3 FROM work_events WHERE seq=1";
    // The application role cannot change or remove an event, and can add one only at the head.
    let mut app = schema.app();
    for sql in [
        "UPDATE work_events SET actor='x' WHERE seq=1",
        "DELETE FROM work_events WHERE seq=1",
        "TRUNCATE work_events",
        "DROP TABLE work_events",
        "ALTER TABLE work_events DISABLE TRIGGER ALL",
        "UPDATE ticket_operations SET action='x'",
        "DELETE FROM ticket_operations",
        "TRUNCATE ticket_operations",
    ] {
        let error = app.batch_execute(sql).unwrap_err();
        let code = error.as_db_error().unwrap().code().code().to_string();
        assert_eq!(code, "42501", "{sql}: {error}");
    }
    for (seq, prev, why) in [
        (head.0 + 2, head.1.as_str(), "skips a number"),
        (
            head.0 + 1,
            "0".repeat(64).as_str(),
            "points at another event",
        ),
        (3, head.1.as_str(), "reuses a number"),
    ] {
        let error = app
            .execute(insert, &[&seq, &prev, &format!("forged-{seq}-{why}")])
            .unwrap_err();
        assert_eq!(
            error.as_db_error().unwrap().code().code(),
            "23000",
            "{why}: {error}"
        );
    }
    // A temporary table of the same name does not stand in for the log: the guard reads the
    // head from the table it fired on, not from whatever the session's search path finds.
    let forged = "f".repeat(64);
    app.execute(
        "CREATE TEMP TABLE work_events AS SELECT $1::bigint AS seq, $2::text AS hash",
        &[&(head.0 + 1), &forged],
    )
    .unwrap();
    let error = app
        .execute(
            &insert.replace("work_events", &format!("{}.work_events", schema.name)),
            &[&(head.0 + 2), &forged, &"forged-behind-a-temporary-table"],
        )
        .unwrap_err();
    assert_eq!(
        error.as_db_error().unwrap().code().code(),
        "23000",
        "temporary table: {error}"
    );
    app.batch_execute("DROP TABLE pg_temp.work_events").unwrap();
    // The owner has every privilege; the triggers still refuse.
    let mut owner = schema.owner();
    for sql in [
        "UPDATE work_events SET actor='x' WHERE seq=1",
        "DELETE FROM work_events WHERE seq=1",
        "TRUNCATE work_events",
        "UPDATE ticket_operations SET action='x'",
        "DELETE FROM ticket_operations",
        "TRUNCATE ticket_operations",
    ] {
        let error = owner.batch_execute(sql).unwrap_err();
        assert_eq!(
            error.as_db_error().unwrap().code().code(),
            "23000",
            "{sql}: {error}"
        );
    }
    assert_eq!(pg.head().unwrap(), head);
    assert_eq!(pg.verify_chain().unwrap()["ok"], true);

    // The server says when a row arrived and which role sent it; the sender does not.
    assert_eq!(
        count(
            &mut owner,
            "SELECT count(*) FROM work_events WHERE recorded_by='tickets_app'
               AND recorded_at > now() - interval '1 hour'"
        ),
        head.0
    );
    app.batch_execute(
        "INSERT INTO ticket_operations(recorded_at, recorded_by, action, detail)
         VALUES ('2000-01-01', 'someone-else', 'claimed', '{}')",
    )
    .unwrap();
    assert_eq!(
        count(
            &mut owner,
            "SELECT count(*) FROM ticket_operations WHERE action='claimed'
               AND recorded_by='tickets_app' AND recorded_at > now() - interval '1 hour'"
        ),
        1
    );
    // Both migrations of this schema are on record, with the digest of the schema file.
    assert_eq!(
        count(
            &mut owner,
            "SELECT count(*) FROM ticket_operations WHERE action='migrate'
               AND recorded_by='tickets_owner'
               AND detail::jsonb->>'schema_sha256' ~ '^[0-9a-f]{64}$'"
        ),
        2
    );

    // A row changed by someone who removed the trigger is what verification is for.
    owner
        .batch_execute(
            "ALTER TABLE work_events DISABLE TRIGGER work_events_no_change;
             UPDATE work_events SET actor='mallory' WHERE seq=4;",
        )
        .unwrap();
    let report = pg.verify_chain().unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["first_bad_seq"], 4);
}

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn postgres_refuses_text_it_cannot_store() {
    let schema = Schema::new();
    let mut pg = schema.store();
    let owner = who("owner@example.com", false);
    let request: OpenRequest = serde_json::from_value(json!({
        "summary": "A ticket", "exit_criteria": "done", "thread": "t"
    }))
    .unwrap();
    let id = pg.open_item(&owner, &request, None, "d").unwrap().body["id"]
        .as_str()
        .unwrap()
        .to_string();
    let head = pg.head().unwrap();
    let refused = pg.note(&owner, &id, "before\0after", None, "d");
    assert!(
        matches!(&refused, Err(e) if format!("{e:?}").contains("NUL")),
        "{:?}",
        refused.map(|o| o.body)
    );
    // Nothing of the refused write was kept, and the store still works.
    assert_eq!(pg.head().unwrap(), head);
    pg.note(&owner, &id, "after", Some("k"), "d").unwrap();
    assert_eq!(pg.head().unwrap().0, head.0 + 1);
}

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn an_import_reproduces_the_sqlite_store_and_resumes() {
    let dir = Dir::new();
    let schema = Schema::new();
    let mut lite = sqlite(&dir);
    script(&mut lite);
    let anchors = Anchors::open(&dir.registry()).unwrap();
    assert!(
        anchor_now(&lite, &anchors, 1_790_000_000)
            .unwrap()
            .is_some()
    );
    let owner = who("owner@example.com", false);
    lite.note(&owner, "TKT-0001", "After the first anchor.", None, "d")
        .unwrap();
    assert!(
        anchor_now(&lite, &anchors, 1_790_003_600)
            .unwrap()
            .is_some()
    );

    let source = Sqlite::open_read_only(&dir.db()).unwrap();
    let mut target = schema.open();
    let report = pg_import::run(&source, &mut target, Some(&dir.registry()));
    assert_eq!(report["ok"], true, "{report:#}");
    let (events, head) = lite.head().unwrap();
    assert_eq!(report["events_copied"], events);
    assert_eq!(report["head"], json!({"events": events, "hash": head}));
    assert_eq!(report["anchors"], json!({"checked": 2, "not_matching": []}));
    assert_eq!(report["tickets_identical"], true);
    assert_eq!(report["source_rows_behind_log"], json!([]));
    assert_eq!(report["goal_deliveries_copied"], 1);
    assert_eq!(report["idempotency_keys_copied"], 3);
    assert_eq!(target.verify_chain().unwrap()["ok"], true);

    // The run is on record in the database it changed, with its report.
    let runs = "SELECT count(*) FROM ticket_operations WHERE action='import'
                  AND recorded_by='tickets_app' AND (detail::jsonb->>'ok')::boolean";
    assert_eq!(count(&mut schema.owner(), runs), 1);

    // Again with nothing new: nothing is copied and nothing is duplicated.
    let again = pg_import::run(&source, &mut target, Some(&dir.registry()));
    assert_eq!(again["ok"], true, "{again:#}");
    assert_eq!(again["events_copied"], 0);
    assert_eq!(again["idempotency_keys_copied"], 0);
    assert_eq!(again["goal_deliveries_copied"], 0);

    // The source moves on; the next run copies only what is new.
    for n in 0..3 {
        lite.note(
            &owner,
            "TKT-0002",
            &format!("later {n}"),
            Some(&format!("k-later-{n}")),
            "d",
        )
        .unwrap();
    }
    let more = pg_import::run(&source, &mut target, Some(&dir.registry()));
    assert_eq!(more["ok"], true, "{more:#}");
    assert_eq!(more["events_copied"], 3);
    assert_eq!(more["idempotency_keys_copied"], 3);
    assert_eq!(target.head().unwrap(), lite.head().unwrap());

    // An anchor recorded past the end of the source log means the log lost events: the run
    // fails and names it. (A second catalog, so the one above stays as it was.)
    let other = Dir::new();
    let lost = lite.head().unwrap().0 + 5;
    Anchors::open(&other.registry())
        .unwrap()
        .record(
            &Anchor {
                head: "f".repeat(64),
                events: lost,
                at: "2026-09-22T00:00:00Z".into(),
            },
            1_790_007_200,
        )
        .unwrap();
    let short = pg_import::run(&source, &mut target, Some(&other.registry()));
    assert_eq!(short["ok"], false, "{short:#}");
    assert_eq!(
        short["anchors"],
        json!({"checked": 1, "not_matching": [lost]})
    );

    // The copy is a working store: an idempotency key used in SQLite replays here, and
    // the due wakeup that was delivered there stays delivered.
    let mut pg = WorkStore::over(target).with_clock(clock());
    let replayed = pg
        .note(&owner, "TKT-0002", "later 0", Some("k-later-0"), "d")
        .unwrap();
    assert!(replayed.events.is_empty());
    assert_eq!(pg.head().unwrap(), lite.head().unwrap());
    let due = unix_from_iso("2026-10-02T00:00:00+00:00").unwrap();
    assert!(pg.due_goal_wakeups(due).unwrap().is_empty());
    assert_eq!(found(&pg, "transceiver", "all"), ["TKT-0001"]);

    // Once the two stores disagree, the import refuses rather than appending to either.
    pg.note(&owner, "TKT-0001", "Written to PostgreSQL only.", None, "d")
        .unwrap();
    lite.note(&owner, "TKT-0001", "Written to SQLite only.", None, "d")
        .unwrap();
    drop(pg);
    let mut target = schema.open();
    let head = target.head().unwrap();
    let diverged = pg_import::run(&source, &mut target, Some(&dir.registry()));
    assert_eq!(diverged["ok"], false);
    assert!(
        diverged["error"].as_str().unwrap().contains("diverged"),
        "{diverged:#}"
    );
    assert_eq!(target.head().unwrap(), head);
}

/// Found on the production file: rows SQLite wrote before a field existed never gained
/// it, because nothing rebuilt them. The import builds tickets from the log, so it must
/// succeed there, serve the complete ticket, and say which source rows were behind.
#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn an_import_follows_the_log_where_a_sqlite_row_is_behind_it() {
    let dir = Dir::new();
    let schema = Schema::new();
    let mut lite = sqlite(&dir);
    script(&mut lite);
    let complete = lite.snapshot().unwrap();
    lite.raw()
        .execute(
            "UPDATE work_items SET state=json_set(state,'$.threads',json('[]')) WHERE id='TKT-0001'",
            [],
        )
        .unwrap();
    assert_ne!(lite.snapshot().unwrap(), complete);
    let source = Sqlite::open_read_only(&dir.db()).unwrap();
    let mut target = schema.open();
    let report = pg_import::run(&source, &mut target, None);
    assert_eq!(report["ok"], true, "{report:#}");
    assert_eq!(report["source_rows_behind_log"], json!(["TKT-0001"]));
    assert_eq!(report["anchors"], Value::Null);
    assert_eq!(target.snapshot().unwrap(), complete);
}

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn an_import_keeps_nothing_of_a_batch_with_a_wrong_hash() {
    let dir = Dir::new();
    let schema = Schema::new();
    let mut lite = sqlite(&dir);
    script(&mut lite);
    let source = Sqlite::open_read_only(&dir.db()).unwrap();
    let mut events = source.events_after(0, 100).unwrap();
    events[5].actor = "mallory".into();
    let mut target = schema.open();
    let error = target.import_batch(&events).unwrap_err();
    assert!(
        matches!(&error, Refused::Diverged(why) if why.starts_with("event 6:")),
        "{error}"
    );
    assert_eq!(target.head().unwrap().0, 0);
    assert!(target.snapshot().unwrap().is_empty());
}

/// Poll until `done`, for at most ten seconds.
fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "timed out waiting until {what}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
#[ignore = "needs a PostgreSQL server: bash scripts/ticket-contract.sh"]
fn the_follower_keeps_postgres_at_the_sqlite_head_and_stops_when_they_differ() {
    use titus_control_plane::metrics::ticket_shadow;
    let dir = Dir::new();
    let schema = Schema::new();
    let mut lite = sqlite(&dir);
    script(&mut lite);
    let owner = who("owner@example.com", false);

    // While tickets-db cannot be reached it says so, and says how far behind that leaves
    // it; nothing is counted as a mismatch.
    let name = schema.name.clone();
    let reachable = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let up = reachable.clone();
    let follower = Follower::new(dir.db())
        .with_config(move || {
            if up.load(Ordering::SeqCst) {
                Ok(config("tickets_app", "TICKETS_TEST_APP_PASSWORD", &name))
            } else {
                Err(WorkError::Unavailable)
            }
        })
        .with_idle(std::time::Duration::from_secs(2))
        .spawn()
        .unwrap();
    let pg = schema.open();
    eventually("it reports unavailable", || {
        ticket_shadow().0 == "unavailable"
    });
    assert_eq!(ticket_shadow().1, lite.head().unwrap().0 as u64);
    assert_eq!(pg.head().unwrap().0, 0);

    // Once it can connect, it copies what SQLite already holds.
    reachable.store(true, Ordering::SeqCst);
    shadow::wake();
    eventually("the first copy is done", || {
        pg.head().unwrap() == lite.head().unwrap()
    });
    eventually("it reports following", || ticket_shadow().0 == "following");
    assert_eq!(pg.snapshot().unwrap(), lite.snapshot().unwrap());
    let keys = "SELECT count(*) FROM work_idempotency";
    let copied = count(&mut schema.owner(), keys);
    assert!(copied > 0);

    // A write that wakes it is in tickets-db well inside its idle sleep.
    lite.note(&owner, "TKT-0001", "Followed.", Some("k-followed"), "d")
        .unwrap();
    let woken = std::time::Instant::now();
    shadow::wake();
    eventually("the write is followed", || {
        pg.head().unwrap() == lite.head().unwrap()
    });
    assert!(woken.elapsed() < std::time::Duration::from_secs(1));
    // A write nothing announced is found on the next look, with its idempotency key.
    lite.note(&owner, "TKT-0002", "Unannounced.", Some("k-quiet"), "d")
        .unwrap();
    eventually("the quiet write is followed", || {
        pg.head().unwrap() == lite.head().unwrap() && count(&mut schema.owner(), keys) == copied + 2
    });
    assert_eq!(pg.verify_chain().unwrap()["ok"], true);
    assert_eq!(pg.snapshot().unwrap(), lite.snapshot().unwrap());
    eventually("it is level", || ticket_shadow().1 == 0);
    assert_eq!(ticket_shadow().2, 0);
    assert!(!follower.is_finished());

    // tickets-db gets an event SQLite never had, and SQLite a different one at the same
    // number. The follower counts the mismatch, stops, and leaves tickets-db as it found it.
    let mut other = WorkStore::over(schema.open()).with_clock(clock());
    other
        .note(&owner, "TKT-0001", "Only in tickets-db.", None, "d")
        .unwrap();
    let theirs = pg.head().unwrap();
    lite.note(&owner, "TKT-0001", "Only in SQLite.", None, "d")
        .unwrap();
    shadow::wake();
    eventually("the follower stops", || follower.is_finished());
    assert_eq!(ticket_shadow().0, "halted");
    assert_eq!(ticket_shadow().2, 1);
    assert_eq!(pg.head().unwrap(), theirs);
    assert_ne!(pg.head().unwrap(), lite.head().unwrap());
}
