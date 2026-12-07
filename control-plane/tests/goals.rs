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
//! Disposable-store and loopback HTTP checks for manual goal coordination.
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use titus_control_plane::ticket::{
    api::{Caller, WorkApi, WorkAuthenticator},
    goal::{Command, Criterion, Goal, apply},
    store::{Actor, OpenRequest, WorkStore},
};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("titus-goal-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn db(&self) -> PathBuf {
        self.0.join("work.sqlite3")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn owner() -> Actor {
    Actor {
        alias: "owner@example.com".into(),
        principal: "principal-owner".into(),
        workload: "fixture".into(),
        task_id: "fixture-task".into(),
        admin: false,
    }
}
fn command(value: Value) -> Command {
    serde_json::from_value(value).unwrap()
}
fn create() -> Value {
    json!({"action":"create", "ticket_revision":1, "max_calls":4, "max_seconds":60,
        "criteria":[{"kind":"human", "description":"Review the provider evidence"}]})
}
fn acquire(revision: u64, run: &str) -> Value {
    json!({"action":"acquire", "revision":revision,"run_id":run,"calls":2,"seconds":30})
}
fn new_goal() -> Goal {
    apply(None, command(create()), 1, 100).unwrap()
}
fn open(store: &mut WorkStore) -> String {
    let request: OpenRequest = serde_json::from_value(json!({"summary":"Fixture research",
        "exit_criteria":"Human reviewed", "thread":"fixture-thread"}))
    .unwrap();
    store
        .open_item(&owner(), &request, None, "open")
        .unwrap()
        .body["id"]
        .as_str()
        .unwrap()
        .into()
}

#[test]
fn unmetered_goal_preserves_history_and_execution_guards() {
    let mut g = new_goal();
    g.reserved_calls = g.max_calls;
    g.reserved_seconds = g.max_seconds;
    g = apply(
        Some(g),
        command(json!({"action":"remove_budget","revision":1})),
        2,
        100,
    )
    .unwrap();
    assert!(!g.budgeted);
    let req = |revision| {
        command(json!({"action":"acquire","revision":revision,
        "run_id":"unmetered","calls":0,"seconds":86400}))
    };
    g = apply(Some(g), req(2), 3, 100).unwrap();
    assert!(apply(Some(g.clone()), req(3), 4, 101).is_err());
    assert!(
        apply(
            Some(g.clone()),
            command(json!({"action":"remove_budget","revision":3})),
            4,
            101
        )
        .is_err()
    );
    for i in 0..20 {
        let rev = g.revision;
        g = apply(
            Some(g),
            command(json!({"action":"prepare_call","revision":rev,
            "run_id":"unmetered","fence":3,"call_id":format!("call-{i}"),
            "tool":"fixture","input_sha256":"a".repeat(64)})),
            4,
            101,
        )
        .unwrap();
        let mut receipt = serde_json::to_value(g.receipts.last().unwrap()).unwrap();
        receipt["output_sha256"] = json!("b".repeat(64));
        receipt["outcome"] = json!("ok");
        let rev = g.revision;
        g = apply(
            Some(g),
            command(json!({"action":"record_receipt","revision":rev,"receipt":receipt})),
            4,
            102,
        )
        .unwrap();
    }
    assert_eq!((g.reserved_calls, g.reserved_seconds), (4, 60));
    assert_eq!(g.receipts.len(), 20);
    let rev = g.revision;
    g = apply(
        Some(g),
        command(json!({"action":"release","revision":rev,"run_id":"unmetered","fence":3})),
        4,
        103,
    )
    .unwrap();
    let rev = g.revision;
    g = apply(Some(g), req(rev), 4, 104).unwrap();
    assert!(g.receipts.is_empty());
    assert_eq!((g.reserved_calls, g.reserved_seconds), (4, 60));
}

#[test]
fn blocked_ticket_reopens_without_resetting_goal_and_budget_change_requires_owner() {
    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    store
        .goal_command(&owner(), &id, command(create()), None, "create")
        .unwrap();
    let before = store.goal_read(&owner(), &id).unwrap()["goal"].clone();
    store
        .log(
            &owner(),
            &id,
            "blocker",
            "Missed approval",
            &[],
            None,
            "blocked",
        )
        .unwrap();
    let mut other = owner();
    other.alias = "other@example.com".into();
    other.principal = "other".into();
    assert!(
        store
            .reopen(&other, &id, "Use alternate source", None, "deny")
            .is_err()
    );
    assert!(
        store
            .goal_command(
                &other,
                &id,
                command(json!({"action":"remove_budget","revision":1})),
                None,
                "deny-budget"
            )
            .is_err()
    );
    let out = store
        .reopen(&owner(), &id, "Use alternate source", None, "resume")
        .unwrap();
    assert_eq!(out.body["status"], "open");
    assert_eq!(out.events, vec!["unblocked"]);
    assert_eq!(store.goal_read(&owner(), &id).unwrap()["goal"], before);
    store
        .goal_command(
            &owner(),
            &id,
            command(json!({"action":"remove_budget","revision":1})),
            None,
            "unmetered",
        )
        .unwrap();
    store.rebuild_projection().unwrap();
    assert_eq!(
        store.goal_read(&owner(), &id).unwrap()["goal"]["budgeted"],
        false
    );
}

#[test]
fn run_duration_is_bounded_by_explicit_goal_budget_not_fixed_slice() {
    let mut input = create();
    input["max_seconds"] = json!(1200);
    let g = apply(None, command(input), 1, 100).unwrap();
    for seconds in [0, 1201] {
        let mut req = acquire(1, "a");
        req["seconds"] = json!(seconds);
        assert!(apply(Some(g.clone()), command(req), 2, 100).is_err());
    }
    let mut req = acquire(1, "a");
    req["seconds"] = json!(1200);
    let g = apply(Some(g), command(req), 2, 100).unwrap();
    assert_eq!(g.reserved_seconds, 1200);
    assert_eq!(g.lease.unwrap().expires_at, 1300);
}

#[test]
fn budgets_survive_expiry_and_cancellation_fences_old_runs() {
    let g = apply(Some(new_goal()), command(acquire(1, "a")), 2, 100).unwrap();
    assert!(apply(Some(g.clone()), command(acquire(2, "b")), 3, 101).is_err());
    let g = apply(Some(g), command(acquire(2, "b")), 3, 130).unwrap();
    assert_eq!((g.reserved_calls, g.reserved_seconds), (4, 60));
    assert!(
        apply(
            Some(g.clone()),
            command(json!({"action":"charge","revision":3,
        "run_id":"a","fence":2})),
            4,
            131
        )
        .is_err()
    );
    assert!(apply(Some(g.clone()), command(acquire(3, "c")), 4, 160).is_err());
    let g = apply(
        Some(g),
        command(json!({"action":"cancel","revision":3})),
        4,
        131,
    )
    .unwrap();
    assert!(apply(Some(g), command(acquire(4, "c")), 5, 132).is_err());
}

#[test]
fn per_run_charge_is_bounded_and_stale_revision_rejected() {
    let g = apply(Some(new_goal()), command(acquire(1, "a")), 2, 100).unwrap();
    let charge = |rev| command(json!({"action":"charge","revision":rev,"run_id":"a","fence":2}));
    let g = apply(Some(g), charge(2), 3, 101).unwrap();
    assert!(apply(Some(g.clone()), charge(2), 3, 101).is_err());
    let g = apply(Some(g), charge(3), 4, 102).unwrap();
    assert!(apply(Some(g), charge(4), 5, 103).is_err());
}

#[test]
fn wakeups_are_deduplicated_due_and_lease_bound() {
    let g = apply(
        Some(new_goal()),
        command(json!({"action":"wake","revision":1,
        "id":"event-a","not_before":110})),
        2,
        100,
    )
    .unwrap();
    assert!(
        apply(
            Some(g.clone()),
            command(json!({"action":"wake","revision":2,
        "id":"event-a","not_before":110})),
            3,
            100
        )
        .is_err()
    );
    let g = apply(Some(g), command(acquire(2, "a")), 3, 100).unwrap();
    let ack = |rev| {
        command(json!({"action":"acknowledge","revision":rev,
        "run_id":"a","fence":3,"id":"event-a"}))
    };
    assert!(apply(Some(g.clone()), ack(3), 4, 109).is_err());
    let g = apply(Some(g), ack(3), 4, 110).unwrap();
    assert!(g.wakeups[0].acknowledged);
    assert!(apply(Some(g), ack(4), 5, 111).is_err());
}

#[test]
fn evidence_candidates_never_complete_a_goal_and_expire() {
    let hash = "a".repeat(64);
    let mut request = create();
    request["criteria"] = json!([{"kind":"observation","provider":"nvd","predicate":"cvss",
        "subject":"CVE-2024-1234","arguments":["CVE-2024-1234",9.0],
        "contract_sha256":hash,"max_age_seconds":10}]);
    let g = apply(None, command(request), 1, 100).unwrap();
    let g = apply(Some(g), command(acquire(1, "a")), 2, 100).unwrap();
    let observation = json!({"observation_id":"receipt-a", "provider":"nvd",
        "predicate":"cvss","subject":"CVE-2024-1234","arguments":["CVE-2024-1234",9.0],
        "contract_sha256":hash, "input_sha256":hash, "output_sha256":hash,"observed_at":100});
    let observe = |e: Value, rev| {
        command(json!({"action":"observe","revision":rev,
        "run_id":"a","fence":2,"evidence":e}))
    };
    let mut bad = observation.clone();
    bad["arguments"][0] = json!("CVE-2024-9999");
    assert!(apply(Some(g.clone()), observe(bad, 2), 3, 101).is_err());
    let mut bad = observation.clone();
    bad["observed_at"] = json!(102);
    assert!(apply(Some(g.clone()), observe(bad, 2), 3, 101).is_err());
    let g = apply(Some(g), observe(observation.clone(), 2), 3, 101).unwrap();
    assert_eq!(g.candidates(110), vec![vec!["receipt-a".to_string()]]);
    assert_eq!(g.candidates(111), vec![Vec::<String>::new()]);
    assert!(g.review_required);
    assert_ne!(g.state, "completed");
    assert!(apply(Some(g), observe(observation, 3), 4, 102).is_err());
}

#[test]
fn a_published_report_settles_its_observation_criterion_through_the_receipt() {
    let hash = "c".repeat(64);
    let mut request = create();
    request["criteria"] = json!([
        {"kind":"human", "description":"Produce a final report with visualizations"},
        {"kind":"observation","provider":"harness","predicate":"report_published",
         "subject":"TKT-0020","arguments":["TKT-0020","pdf"],
         "contract_sha256":hash,"max_age_seconds":604800}]);
    let g = apply(None, command(request), 1, 100).unwrap();
    let g = apply(Some(g), command(acquire(1, "a")), 2, 100).unwrap();
    let prepared = json!({"action":"prepare_call","revision":2,"call_id":"d".repeat(64),
        "run_id":"a","fence":2,"tool":"report_publish","input_sha256":"e".repeat(64)});
    let g = apply(Some(g), command(prepared), 3, 100).unwrap();
    let evidence = json!({"observation_id":"obs-1:report_published","provider":"harness",
        "predicate":"report_published","subject":"TKT-0020","arguments":["TKT-0020","pdf"],
        "contract_sha256":hash,"input_sha256":hash,"output_sha256":hash,"observed_at":100});
    let receipt = |e: Value| {
        json!({"action":"record_receipt","revision":3,"receipt":{"call_id":"d".repeat(64),
            "run_id":"a","fence":2,"tool":"report_publish","input_sha256":"e".repeat(64),
            "output_sha256":"f".repeat(64),"outcome":"ok","observation_count":1,"evidence":[e]}})
    };
    // The wrong artifact, or a provider the store does not know, is refused.
    let mut wrong = evidence.clone();
    wrong["arguments"][1] = json!("docx");
    assert!(
        apply(Some(g.clone()), command(receipt(wrong)), 4, 101)
            .is_ok_and(|g| g.candidates(101)[1].is_empty())
    );
    let mut unknown = evidence.clone();
    unknown["provider"] = json!("model");
    assert!(apply(Some(g.clone()), command(receipt(unknown)), 4, 101).is_err());
    let g = apply(Some(g), command(receipt(evidence)), 4, 101).unwrap();
    assert_eq!(
        g.candidates(101)[1],
        vec!["obs-1:report_published".to_string()]
    );
    assert!(
        g.candidates(101)[0].is_empty(),
        "a human milestone is never settled by evidence"
    );
    assert!(
        g.candidates(100 + 604801)[1].is_empty(),
        "past the ceiling the report is stale"
    );
}

#[test]
fn invalid_criteria_and_unbounded_inputs_are_refused() {
    for (pred, args) in [
        ("cvss", json!(["CVE-2024-1234", true])),
        ("cvss", json!(["CVE-2024-1234", 11])),
        ("published", json!(["CVE-2024-1234", "2025-02-30"])),
        ("cvss", json!(["CVE-2024-1234"])),
        ("severity", json!(["CVE-2024-1234", "safe"])),
    ] {
        let mut request = create();
        request["criteria"] = json!([{"kind":"observation","provider":"nvd","predicate":pred,
            "subject":"CVE-2024-1234","arguments":args,"contract_sha256":"a".repeat(64),
            "max_age_seconds":10}]);
        assert!(apply(None, command(request), 1, 100).is_err());
    }
    let mut request = create();
    request["max_calls"] = json!(1001);
    assert!(apply(None, command(request), 1, 100).is_err());
    assert!(serde_json::from_value::<Command>(json!({"action":"complete","revision":1})).is_err());
}

#[test]
fn store_persists_replays_and_rebuilds_without_budget_reset() {
    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    store
        .goal_command(&owner(), &id, command(create()), Some("create"), "d-create")
        .unwrap();
    let lease = store
        .goal_command(
            &owner(),
            &id,
            command(acquire(1, "a")),
            Some("acquire"),
            "d-acquire",
        )
        .unwrap();
    let replay = store
        .goal_command(
            &owner(),
            &id,
            command(acquire(1, "a")),
            Some("acquire"),
            "d-acquire",
        )
        .unwrap();
    assert_eq!(lease.body, replay.body);
    let mut impostor = owner();
    impostor.principal = "another-principal".into();
    assert!(store.goal_read(&impostor, &id).is_err());
    assert!(
        store
            .goal_command(
                &impostor,
                &id,
                command(acquire(1, "a")),
                Some("acquire"),
                "d-acquire"
            )
            .is_err()
    );
    let before = store.goal_read(&owner(), &id).unwrap();
    drop(store);
    let mut store = WorkStore::open(&dir.db()).unwrap();
    store.rebuild_projection().unwrap();
    assert_eq!(store.goal_read(&owner(), &id).unwrap(), before);
    assert_eq!(store.verify_chain().unwrap()["ok"], true);
}

struct TestAuth(Arc<AtomicBool>);

#[test]
fn prepared_calls_are_bound_and_ambiguous_calls_block_resume() {
    let g = apply(Some(new_goal()), command(acquire(1, "a")), 2, 100).unwrap();
    let prepare = json!({"action":"prepare_call","revision":2,"run_id":"a","fence":2,
        "call_id":"call-a","tool":"cve_lookup","input_sha256":"a".repeat(64)});
    let g = apply(Some(g), command(prepare.clone()), 3, 101).unwrap();
    assert_eq!(g.lease.as_ref().unwrap().calls_left, 1);
    assert_eq!(g.receipts[0].outcome, "pending");
    let mut duplicate = prepare;
    duplicate["revision"] = json!(3);
    assert!(apply(Some(g.clone()), command(duplicate), 4, 102).is_err());
    assert!(apply(Some(g.clone()), command(acquire(3, "b")), 4, 131).is_err());
    let mut receipt = serde_json::to_value(&g.receipts[0]).unwrap();
    receipt["output_sha256"] = json!("b".repeat(64));
    receipt["outcome"] = json!("ok");
    let mut wrong = receipt.clone();
    wrong["tool"] = json!("another_tool");
    assert!(
        apply(
            Some(g.clone()),
            command(json!({"action":"record_receipt","revision":3,"receipt":wrong})),
            4,
            102
        )
        .is_err()
    );
    let g = apply(
        Some(g),
        command(json!({"action":"record_receipt","revision":3,"receipt":receipt})),
        4,
        102,
    )
    .unwrap();
    assert_eq!(g.receipts[0].outcome, "ok");
    assert!(apply(Some(g), command(acquire(4, "b")), 5, 131).is_ok());
}

#[test]
fn wakeup_delivery_survives_rebuild_and_does_not_acknowledge_execution() {
    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    store
        .goal_command(&owner(), &id, command(create()), None, "create")
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    store
        .goal_command(
            &owner(),
            &id,
            command(json!({"action":"wake","revision":1,"id":"wake-a","not_before":now+10})),
            None,
            "wake",
        )
        .unwrap();
    assert!(store.due_goal_wakeups(now).unwrap().is_empty());
    assert_eq!(store.due_goal_wakeups(now + 11).unwrap().len(), 1);
    drop(store);
    let mut store = WorkStore::open(&dir.db()).unwrap();
    store.rebuild_projection().unwrap();
    assert_eq!(store.due_goal_wakeups(now + 11).unwrap().len(), 1);
    store
        .goal_wakeup_delivered(&id, "wake-a", now + 11)
        .unwrap();
    store.rebuild_projection().unwrap();
    assert!(store.due_goal_wakeups(now + 11).unwrap().is_empty());
    assert_eq!(
        store.goal_read(&owner(), &id).unwrap()["goal"]["wakeups"][0]["acknowledged"],
        false
    );
}

#[test]
fn only_bot_workload_can_prepare_execution_receipts() {
    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    store
        .goal_command(&owner(), &id, command(create()), None, "create")
        .unwrap();
    store
        .goal_command(&owner(), &id, command(acquire(1, "a")), None, "acquire")
        .unwrap();
    let prepare = json!({"action":"prepare_call","revision":2,"run_id":"a","fence":2,
        "call_id":"call-a","tool":"cve_lookup","input_sha256":"a".repeat(64)});
    assert!(
        store
            .goal_command(&owner(), &id, command(prepare.clone()), None, "prepare")
            .is_err()
    );
    let mut bot = owner();
    bot.workload = "discord-bot".into();
    store
        .goal_command(&bot, &id, command(prepare), None, "prepare")
        .unwrap();
    drop(store);
    let mut store = WorkStore::open(&dir.db()).unwrap();
    store.rebuild_projection().unwrap();
    assert_eq!(
        store.goal_read(&bot, &id).unwrap()["goal"]["receipts"][0]["outcome"],
        "pending"
    );
}
#[test]
fn concurrent_connections_cannot_double_lease() {
    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    store
        .goal_command(&owner(), &id, command(create()), None, "create")
        .unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|n| {
            let path = dir.db();
            let id = id.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut store = WorkStore::open(&path).unwrap();
                barrier.wait();
                store
                    .goal_command(
                        &owner(),
                        &id,
                        command(acquire(1, &format!("run-{n}"))),
                        None,
                        "acquire",
                    )
                    .is_ok()
            })
        })
        .collect();
    let successes = handles
        .into_iter()
        .map(|h| usize::from(h.join().unwrap()))
        .sum::<usize>();
    assert_eq!(successes, 1);
    assert_eq!(
        store.goal_read(&owner(), &id).unwrap()["goal"]["reserved_calls"],
        2
    );
}

#[test]
fn blocked_ticket_settles_prepared_receipt_and_still_runs() {
    use titus_control_plane::ticket::store::PatchRequest;
    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    let mut bot = owner();
    bot.workload = "discord-bot".into();
    for (name, value) in [
        ("create", create()),
        ("acquire", acquire(1, "a")),
        (
            "prepare",
            json!({"action":"prepare_call","revision":2,"run_id":"a",
            "fence":2,"call_id":"log-a","tool":"ticket_log","input_sha256":"a".repeat(64)}),
        ),
    ] {
        store
            .goal_command(&bot, &id, command(value), None, name)
            .unwrap();
    }
    let patch: PatchRequest =
        serde_json::from_value(json!({"status":"blocked","reason":"approval"})).unwrap();
    store.patch(&bot, &id, &patch, None, "block").unwrap();
    let receipt = json!({"call_id":"log-a","run_id":"a","fence":2,"tool":"ticket_log",
        "input_sha256":"a".repeat(64),"output_sha256":"b".repeat(64),"outcome":"ok",
        "observation_count":0,"evidence":[]});
    let settle = json!({"action":"record_receipt","revision":3,"receipt":receipt});
    assert!(
        store
            .goal_command(
                &owner(),
                &id,
                command(settle.clone()),
                None,
                "wrong-workload"
            )
            .is_err()
    );
    let mut stranger = bot.clone();
    stranger.principal = "unrelated".into();
    assert!(
        store
            .goal_command(&stranger, &id, command(settle.clone()), None, "wrong-owner")
            .is_err()
    );
    // A model-written blocker never strands the run: settlement, release and the next
    // run all proceed on a blocked ticket (the owner's next message is the resumption).
    assert!(
        store
            .goal_command(&bot, &id, command(acquire(3, "b")), None, "new-work")
            .is_err(),
        "the first run is still leased"
    );
    store
        .goal_command(&bot, &id, command(settle), None, "settle")
        .unwrap();
    store
        .goal_command(
            &bot,
            &id,
            command(json!({"action":"release","revision":4,"run_id":"a","fence":2})),
            None,
            "release",
        )
        .unwrap();
    let read = store.goal_read(&bot, &id).unwrap();
    assert_eq!(read["ticket_status"], "blocked");
    assert_eq!(read["goal"]["receipts"][0]["outcome"], "ok");
    assert_eq!(read["goal"]["reserved_calls"], 2);
    store
        .goal_command(&bot, &id, command(acquire(5, "b")), None, "next-run")
        .unwrap();
    assert_eq!(
        store.goal_read(&bot, &id).unwrap()["goal"]["state"],
        "running"
    );
    let close: titus_control_plane::ticket::store::CloseRequest =
        serde_json::from_value(json!({"commits":[],"reason":"done"})).unwrap();
    store.close(&bot, &id, &close, None, "close").unwrap();
    assert!(
        store
            .goal_command(
                &bot,
                &id,
                command(json!({"action":"release","revision":6,"run_id":"b","fence":6})),
                None,
                "closed"
            )
            .is_err(),
        "a closed ticket refuses everything but cancellation"
    );
}

#[test]
fn expired_receipt_settlement_preserves_fences_cancellation_and_budgets() {
    let g = apply(Some(new_goal()), command(acquire(1, "a")), 2, 100).unwrap();
    let prepare = json!({"action":"prepare_call","revision":2,"run_id":"a","fence":2,
        "call_id":"call-a","tool":"fixture","input_sha256":"a".repeat(64)});
    let g = apply(Some(g), command(prepare), 3, 101).unwrap();
    let receipt = json!({"call_id":"call-a","run_id":"a","fence":2,"tool":"fixture",
        "input_sha256":"a".repeat(64),"output_sha256":"b".repeat(64),"outcome":"ok",
        "observation_count":0,"evidence":[]});
    let settle = |rev, r| command(json!({"action":"record_receipt","revision":rev,"receipt":r}));
    for field in ["run_id", "call_id", "tool", "input_sha256", "fence"] {
        let mut wrong = receipt.clone();
        wrong[field] = if field == "fence" {
            json!(3)
        } else {
            json!("wrong")
        };
        assert!(apply(Some(g.clone()), settle(3, wrong), 4, 200).is_err());
    }
    assert!(apply(Some(g.clone()), command(acquire(3, "b")), 4, 200).is_err());
    assert!(
        apply(
            Some(g.clone()),
            command(json!({"action":"release","revision":3,"run_id":"a","fence":2})),
            4,
            200
        )
        .is_err()
    );
    let cancelled = apply(
        Some(g.clone()),
        command(json!({"action":"cancel","revision":3})),
        4,
        200,
    )
    .unwrap();
    assert!(apply(Some(cancelled), settle(4, receipt.clone()), 5, 201).is_err());
    let g = apply(Some(g), settle(3, receipt.clone()), 4, 200).unwrap();
    assert!(apply(Some(g.clone()), settle(4, receipt), 5, 201).is_err());
    let g = apply(
        Some(g),
        command(json!({"action":"release","revision":4,"run_id":"a","fence":2})),
        5,
        201,
    )
    .unwrap();
    assert_eq!((g.reserved_calls, g.reserved_seconds), (2, 30));
    assert!(g.lease.is_none());
}

#[test]
fn amended_objectives_cannot_resume_but_blocked_tickets_can() {
    use titus_control_plane::ticket::store::PatchRequest;
    for (patch, resumes) in [
        (
            json!({"status":"blocked","reason":"awaiting approval"}),
            true,
        ),
        (
            json!({"amend":{"exit_criteria":"Changed objective"},"reason":"new scope"}),
            false,
        ),
    ] {
        let dir = Scratch::new();
        let mut store = WorkStore::open(&dir.db()).unwrap();
        let id = open(&mut store);
        store
            .goal_command(&owner(), &id, command(create()), None, "create")
            .unwrap();
        let request: PatchRequest = serde_json::from_value(patch).unwrap();
        store.patch(&owner(), &id, &request, None, "patch").unwrap();
        let acquired = store.goal_command(&owner(), &id, command(acquire(1, "a")), None, "acquire");
        assert_eq!(acquired.is_ok(), resumes);
        if resumes {
            store
                .goal_command(
                    &owner(),
                    &id,
                    command(json!({"action":"release","revision":2,"run_id":"a","fence":2})),
                    None,
                    "release",
                )
                .unwrap();
        }
        let revision = if resumes { 3 } else { 1 };
        store
            .goal_command(
                &owner(),
                &id,
                command(json!({"action":"cancel","revision":revision})),
                None,
                "cancel",
            )
            .unwrap();
    }
}

fn plan() -> Value {
    json!({"action":"plan", "ticket_revision":1,
        "criteria":[
            {"kind":"human", "description":"Source the trade datasets"},
            {"kind":"human", "description":"Build the provenance graph"}],
        "questions":["Is UN Comtrade acceptable as the only source?"]})
}

#[test]
fn revising_an_adopted_plan_needs_the_owner_to_approve_it_again() {
    let g = apply(None, command(plan()), 1, 100).unwrap();
    let g = apply(
        Some(g),
        command(json!({"action":"adopt","revision":1})),
        1,
        100,
    )
    .unwrap();
    assert_eq!(g.state, "ready");
    assert!(g.unattended);
    let revised = apply(
        Some(g.clone()),
        command(json!({"action":"replan","revision":g.revision,
            "criteria":[{"kind":"human","description":"A different milestone"}],
            "questions":[]})),
        1,
        100,
    )
    .unwrap();
    assert_eq!(
        revised.state, "planning",
        "a revised adopted plan is a draft again"
    );
    assert!(
        !revised.unattended,
        "unattended runs stop until it is approved"
    );
    assert!(
        apply(
            Some(revised.clone()),
            command(acquire(revised.revision, "a")),
            1,
            100
        )
        .is_err(),
        "a draft cannot run"
    );
    let adopted = apply(
        Some(revised.clone()),
        command(json!({"action":"adopt","revision":revised.revision})),
        1,
        100,
    )
    .unwrap();
    assert_eq!(
        (adopted.state.as_str(), adopted.unattended),
        ("ready", true)
    );
}

#[test]
fn drafted_plan_is_discussed_adopted_and_tracked_milestone_by_milestone() {
    let g = apply(None, command(plan()), 1, 100).unwrap();
    assert_eq!(g.state, "planning");
    assert!(!g.budgeted, "a drafted plan is unmetered");
    assert_eq!(g.questions.len(), 1);
    assert_eq!(
        serde_json::to_value(&g.criteria[0]).unwrap()["status"],
        "pending"
    );
    // Not runnable until adopted.
    assert!(apply(Some(g.clone()), command(acquire(1, "a")), 1, 100).is_err());
    // Revised while discussing: milestones and questions replaced, nothing else.
    let g = apply(
        Some(g),
        command(json!({"action":"replan","revision":1,
            "criteria":[{"kind":"human","description":"Source datasets via Comtrade"}],
            "questions":[]})),
        1,
        100,
    )
    .unwrap();
    assert_eq!(g.criteria.len(), 1);
    assert!(g.questions.is_empty());
    assert_eq!(g.state, "planning");
    // Adopted: ready to run, unattended by default; adopting twice is a conflict.
    assert!(!g.unattended);
    assert!(
        apply(
            Some(g.clone()),
            command(json!({"action":"unattended","revision":1,"enabled":true})),
            1,
            100
        )
        .is_err()
    );
    let g = apply(
        Some(g),
        command(json!({"action":"adopt","revision":2})),
        1,
        100,
    )
    .unwrap();
    assert_eq!(g.state, "ready");
    assert!(g.unattended);
    let paused = apply(
        Some(g.clone()),
        command(json!({"action":"unattended","revision":3,"enabled":false})),
        1,
        100,
    )
    .unwrap();
    assert!(!paused.unattended);
    let proposed = apply(
        Some(g.clone()),
        command(json!({"action":"propose_completion","revision":3})),
        1,
        100,
    )
    .unwrap();
    assert!(!proposed.unattended, "a settled plan never runs on its own");
    assert!(
        apply(
            Some(g.clone()),
            command(json!({"action":"adopt","revision":3})),
            1,
            100
        )
        .is_err()
    );
    let g = apply(Some(g), command(acquire(3, "a")), 1, 100).unwrap();
    assert_eq!(g.state, "running");
    // Milestone bookkeeping during the run; the goal itself never completes from it.
    let g = apply(
        Some(g),
        command(
            json!({"action":"milestone","revision":4,"index":0,"status":"done",
            "note":"HS0201 and HS0202 separated, 2019-2024"}),
        ),
        1,
        100,
    )
    .unwrap();
    let first = serde_json::to_value(&g.criteria[0]).unwrap();
    assert_eq!(first["status"], "done");
    assert!(first["note"].as_str().unwrap().starts_with("HS0201"));
    assert_eq!(g.state, "running");
    assert!(g.candidates(100)[0].is_empty());
    // The note is bounded in characters, as every other field: 500 multibyte ones pass.
    let wide = "…".repeat(500);
    assert!(
        apply(
            Some(g.clone()),
            command(
                json!({"action":"milestone","revision":5,"index":0,"status":"done","note":wide})
            ),
            1,
            100
        )
        .is_ok()
    );
    let over = "…".repeat(501);
    for bad in [
        json!({"action":"milestone","revision":5,"index":0,"status":"done","note":over}),
        json!({"action":"milestone","revision":5,"index":7,"status":"done"}),
        json!({"action":"milestone","revision":5,"index":0,"status":"finished"}),
        json!({"action":"replan","revision":5,"criteria":[{"kind":"human","description":"x"}]}),
    ] {
        assert!(apply(Some(g.clone()), command(bad), 1, 100).is_err());
    }
    // Over-long plans and questions are refused; legacy goals load with pending milestones.
    let mut big = plan();
    big["criteria"] = json!(vec![json!({"kind":"human","description":"m"}); 17]);
    assert!(apply(None, command(big), 1, 100).is_err());
    let mut noisy = plan();
    noisy["questions"] = json!(vec!["q"; 9]);
    assert!(apply(None, command(noisy), 1, 100).is_err());
    let legacy: Goal = serde_json::from_value(json!({
        "revision":1,"objective_revision":1,"objective_sha256":"","state":"ready",
        "criteria":[{"kind":"human","description":"Review"}],"max_calls":4,"max_seconds":60,
        "reserved_calls":0,"reserved_seconds":0,"lease":null,"evidence":[],"wakeups":[],
        "review_required":true}))
    .unwrap();
    assert!(legacy.questions.is_empty());
    assert_eq!(
        serde_json::to_value(&legacy.criteria[0]).unwrap()["status"],
        "pending"
    );
}

#[test]
fn plan_shows_in_the_ticket_context_pack_and_survives_rebuild() {
    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    store
        .goal_command(&owner(), &id, command(plan()), None, "plan")
        .unwrap();
    let item = store.get(&id).unwrap();
    assert_eq!(item["goal_state"], "planning");
    let context = item["context"].as_str().unwrap();
    assert!(context.contains("Plan (goal planning):"), "{context}");
    assert!(
        context.contains("1. [pending] Source the trade datasets"),
        "{context}"
    );
    assert!(
        context.contains("Open questions for the owner: Is UN Comtrade"),
        "{context}"
    );
    store.rebuild_projection().unwrap();
    let again = store.get(&id).unwrap();
    assert_eq!(again["context"], item["context"]);
}

impl WorkAuthenticator for TestAuth {
    fn authenticate<'a>(
        &'a self,
        headers: &'a axum::http::HeaderMap,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = titus_control_plane::Result<Caller>> + Send + 'a>,
    > {
        Box::pin(async move {
            let who = headers
                .get("x-test-caller")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if self.0.load(Ordering::SeqCst) || !["owner", "other", "reader"].contains(&who) {
                return Err(titus_control_plane::Error::Denied);
            }
            Ok(Caller {
                principal: format!("principal-{who}"),
                alias: "owner@example.com".into(),
                tier: if who == "reader" {
                    "reader"
                } else {
                    "operator"
                }
                .into(),
                task_id: "test-task".into(),
                workload: "fixture".into(),
                operations: vec!["ticket.read".into(), "ticket.write".into()],
                approval: None,
            })
        })
    }
}

#[tokio::test]
async fn loopback_auth_revocation_ownership_and_feature_gate() {
    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    let revoked = Arc::new(AtomicBool::new(false));
    let app = WorkApi::new(store, Arc::new(TestAuth(revoked.clone())))
        .with_goals(true)
        .router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/tickets/{id}/goal",
        listener.local_addr().unwrap()
    );
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::new();
    // Another person's ticket answers as a missing one (the ownership scope), before the
    // goal rules are reached.
    for (who, status) in [("", 403), ("other", 404), ("reader", 403), ("owner", 200)] {
        let response = client
            .post(&url)
            .header("x-test-caller", who)
            .json(&create())
            .send()
            .await
            .unwrap();
        let actual = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response.text().await.unwrap();
        println!(
            "POST {url}\nx-test-caller: {who}\n{}\nRESPONSE {actual}\n{headers:?}\n{body}",
            create()
        );
        assert_eq!(actual, status);
    }
    revoked.store(true, Ordering::SeqCst);
    let response = client
        .post(&url)
        .header("x-test-caller", "owner")
        .json(&acquire(1, "a"))
        .send()
        .await
        .unwrap();
    let status = response.status();
    println!(
        "POST {url} (owner revoked)\n{}\nRESPONSE {status}\n{}",
        acquire(1, "a"),
        response.text().await.unwrap()
    );
    assert_eq!(status, 403);
    task.abort();
    let store = WorkStore::open(&dir.db()).unwrap();
    let app = WorkApi::new(store, Arc::new(TestAuth(Arc::new(AtomicBool::new(false))))).router();
    use tower::ServiceExt;
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/v1/tickets/{id}/goal"))
                .header("x-test-caller", "owner")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
}

struct BotAuth;
impl WorkAuthenticator for BotAuth {
    fn authenticate<'a>(
        &'a self,
        headers: &'a axum::http::HeaderMap,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = titus_control_plane::Result<Caller>> + Send + 'a>,
    > {
        Box::pin(async move {
            let auth = TestAuth(Arc::new(AtomicBool::new(false)));
            let mut caller = auth.authenticate(headers).await?;
            caller.workload = "discord-bot".into();
            Ok(caller)
        })
    }
}

#[tokio::test]
async fn loopback_execution_receipt_roundtrip() {
    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    let app = WorkApi::new(store, Arc::new(BotAuth))
        .with_goals(true)
        .router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/tickets/{id}/goal",
        listener.local_addr().unwrap()
    );
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::new();
    let receipt = json!({"call_id":"call-a","run_id":"run-a","fence":2,"tool":"cve_lookup",
        "input_sha256":"a".repeat(64),"output_sha256":"b".repeat(64),"outcome":"ok","observation_count":0,"evidence":[]});
    let commands = vec![
        create(),
        acquire(1, "run-a"),
        json!({"action":"prepare_call","revision":2,
        "run_id":"run-a","fence":2,"tool":"cve_lookup","call_id":"call-a","input_sha256":"a".repeat(64)}),
        json!({"action":"record_receipt","revision":3,"receipt":receipt}),
        json!({"action":"release","revision":4,"run_id":"run-a","fence":2}),
    ];
    for body in commands {
        let response = client
            .post(&url)
            .header("x-test-caller", "owner")
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let output: Value = response.json().await.unwrap();
        println!(
            "POST loopback goal {} -> {status}: {output}",
            body["action"]
        );
        assert_eq!(status, 200);
    }
    task.abort();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    store.rebuild_projection().unwrap();
    let read = store.goal_read(&owner(), &id).unwrap();
    assert_eq!(read["goal"]["receipts"][0]["outcome"], "ok");
    assert_eq!(read["goal"]["reserved_calls"], 2);
}

#[test]
fn goal_status_names_what_the_goal_is_doing() {
    let mut goal = new_goal();
    // Approved, and nothing lets the bot start a run on its own.
    assert_eq!((goal.state.as_str(), goal.unattended), ("ready", false));
    assert_eq!(goal.status("open"), "stopped");
    goal.unattended = true;
    assert_eq!(goal.status("open"), "working");
    // A blocked ticket or a blocked milestone is stuck, unattended or not.
    assert_eq!(goal.status("blocked"), "stuck");
    let Criterion::Human { status, .. } = &mut goal.criteria[0] else {
        panic!("fixture milestone is a human one")
    };
    *status = "blocked".into();
    assert_eq!(goal.status("open"), "stuck");
    // A run that holds the lease is working even with a milestone blocked.
    goal.state = "running".into();
    assert_eq!(goal.status("open"), "working");
    for (state, word) in [("planning", "draft"), ("completion_proposed", "review")] {
        goal.state = state.into();
        assert_eq!(goal.status("open"), word);
    }
    // A closed ticket's goal is done, whatever state it stopped in; cancelled stays cancelled.
    assert_eq!(goal.status("done"), "done");
    goal.state = "cancelled".into();
    assert_eq!(goal.status("done"), "cancelled");
    assert_eq!(goal.status("open"), "cancelled");

    let dir = Scratch::new();
    let mut store = WorkStore::open(&dir.db()).unwrap();
    let id = open(&mut store);
    assert_eq!(store.get(&id).unwrap()["goal_status"], Value::Null);
    store
        .goal_command(&owner(), &id, command(plan()), None, "plan")
        .unwrap();
    assert_eq!(store.get(&id).unwrap()["goal_status"], "draft");
}
