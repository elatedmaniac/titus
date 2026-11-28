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
//! Milestone-1 closure: observable cancellation, tier-bounded grants, tombstones,
//! protected resources and legacy collection adoption.
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
use titus_control_plane::{Command, Error, Kind, Outcome, Principal, Provision, Role, Store};
use uuid::Uuid;
struct Fixture {
    directory: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let directory =
            std::env::temp_dir().join(format!("titus-foundation-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        Self { directory }
    }
    fn open(&self) -> Store {
        Store::open(&self.directory.join("registry.sqlite3")).unwrap()
    }
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.directory.join("registry.sqlite3")).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).unwrap();
    }
}
fn principal(tier: &str) -> Principal {
    Principal {
        id: Uuid::new_v4(),
        actor: "test-workload".into(),
        tier: tier.into(),
    }
}
fn spec() -> Provision {
    Provision {
        kind: Kind::Graph,
        name: "test graph".into(),
    }
}
fn ready(store: &mut Store, p: &Principal) -> Uuid {
    let (resource, operation) = store.provision(p, Uuid::new_v4(), spec()).unwrap();
    let operation = store
        .claim(p, Uuid::parse_str(&operation.id).unwrap())
        .unwrap();
    store
        .finish(
            Uuid::parse_str(&operation.id).unwrap(),
            operation.revision,
            Outcome::Succeeded,
        )
        .unwrap();
    Uuid::parse_str(&resource.id).unwrap()
}

#[test]
fn cancel_request_is_observed_at_checkpoints_and_ends_cancelled() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("admin");
    let (resource, op) = s.provision(&p, Uuid::new_v4(), spec()).unwrap();
    let id = Uuid::parse_str(&op.id).unwrap();
    let claimed = s.claim(&p, id).unwrap();
    assert!(s.recheck_dispatch(&p, id, claimed.revision).is_ok());
    assert_eq!(s.cancel(&p, id).unwrap().state, "cancel_requested");
    // The adapter's next checkpoint sees the request and stops before further effects.
    assert!(matches!(
        s.recheck_dispatch(&p, id, claimed.revision),
        Err(Error::Cancelled)
    ));
    s.finish(id, claimed.revision, Outcome::Cancelled).unwrap();
    assert_eq!(s.operation(&p, id).unwrap().state, "cancelled");
    assert_eq!(
        f.db()
            .query_row(
                "SELECT state FROM resources WHERE id=?",
                [resource.id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "cancelled"
    );
}

#[test]
fn notification_outbox_commits_with_completion_and_survives_restart() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("admin");
    let (_, op) = s.provision(&p, Uuid::new_v4(), spec()).unwrap();
    let id = Uuid::parse_str(&op.id).unwrap();
    let claimed = s.claim(&p, id).unwrap();
    assert!(s.pending_notifications().unwrap().is_empty());
    assert!(
        s.finish(id, claimed.revision + 99, Outcome::Succeeded)
            .is_err()
    );
    assert!(s.pending_notifications().unwrap().is_empty());
    s.finish(id, claimed.revision, Outcome::Succeeded).unwrap();
    drop(s);
    let s = f.open();
    let pending = s.pending_notifications().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].1["outcome"], "succeeded");
    s.notification_delivered(&op.id).unwrap();
    drop(s);
    assert!(f.open().pending_notifications().unwrap().is_empty());
}

#[test]
fn grants_are_bounded_by_the_target_global_tier() {
    let f = Fixture::new();
    let mut s = f.open();
    let owner = principal("operator");
    let target = principal("reader");
    let id = ready(&mut s, &owner);
    let revision = s.get(&owner, id).unwrap().revision;
    assert!(matches!(
        s.grant(&owner, id, target.id, Role::Writer, revision, "reader"),
        Err(Error::Denied)
    ));
    assert!(s.permissions(&owner, id).unwrap().is_empty());
    assert_eq!(
        s.grant(&owner, id, target.id, Role::Reader, revision, "reader")
            .unwrap()
            .revision,
        revision + 1
    );
    let promoted = s
        .grant(
            &owner,
            id,
            target.id,
            Role::Writer,
            revision + 1,
            "operator",
        )
        .unwrap();
    assert_eq!(promoted.revision, revision + 2);
    assert_eq!(s.permissions(&owner, id).unwrap()[0]["role"], "writer");
    assert!(Role::Reader.within_tier("reader"));
    assert!(!Role::Writer.within_tier("reader"));
}

#[test]
fn confirmed_delete_leaves_tombstone_revokes_grants_and_failed_cleanup_is_retryable() {
    let f = Fixture::new();
    let mut s = f.open();
    let owner = principal("operator");
    let reader = principal("reader");
    let id = ready(&mut s, &owner);
    let revision = s.get(&owner, id).unwrap().revision;
    let shared = s
        .permission(&owner, id, reader.id, Some(Role::Reader), revision)
        .unwrap();
    assert_eq!(s.list(&reader, None, 10).unwrap().len(), 1);
    let queued = s
        .submit(
            &owner,
            id,
            Uuid::new_v4(),
            Command::GraphMutate {
                cypher: "CREATE (:Later)".into(),
                parameters: serde_json::json!({}),
            },
        )
        .unwrap();
    let delete = s
        .submit(
            &owner,
            id,
            Uuid::new_v4(),
            Command::Delete {
                revision: shared.revision,
            },
        )
        .unwrap();
    let op = Uuid::parse_str(&delete.id).unwrap();
    let claimed = s.claim(&owner, op).unwrap();
    // Backend cleanup interrupted: visible, not silently deleted, retryable.
    s.finish(op, claimed.revision, Outcome::Unknown).unwrap();
    let failed = s.get(&owner, id).unwrap();
    assert_eq!(failed.state, "delete_failed");
    assert!(failed.deleted_at.is_none());
    let retry = s
        .submit(
            &owner,
            id,
            Uuid::new_v4(),
            Command::Delete {
                revision: failed.revision,
            },
        )
        .unwrap();
    let op = Uuid::parse_str(&retry.id).unwrap();
    let claimed = s.claim(&owner, op).unwrap();
    s.finish(op, claimed.revision, Outcome::Succeeded).unwrap();
    let gone = s.get(&owner, id).unwrap();
    assert_eq!(gone.state, "deleted");
    assert!(gone.deleted_at.is_some());
    assert_eq!(
        gone.deleted_by.as_deref(),
        Some(owner.id.to_string().as_str())
    );
    assert!(s.permissions(&owner, id).unwrap().is_empty());
    assert!(s.list(&reader, None, 10).unwrap().is_empty());
    assert!(matches!(s.get(&reader, id), Err(Error::Missing)));
    assert_eq!(
        s.operation(&owner, Uuid::parse_str(&queued.id).unwrap())
            .unwrap()
            .state,
        "cancelled"
    );
}

#[test]
fn protected_resources_are_inspectable_but_never_mutated_or_purged() {
    let f = Fixture::new();
    let mut s = f.open();
    let owner = principal("admin");
    let id = ready(&mut s, &owner);
    f.db()
        .execute(
            "UPDATE resources SET kind='\"collection\"',protected=1 WHERE id=?",
            [id.to_string()],
        )
        .unwrap();
    assert!(s.get(&owner, id).unwrap().protected);
    assert!(matches!(
        s.submit(&owner, id, Uuid::new_v4(), Command::Delete { revision: 2 }),
        Err(Error::Denied)
    ));
    assert!(matches!(
        s.submit(
            &owner,
            id,
            Uuid::new_v4(),
            Command::CollectionDeletePoints {
                ids: vec![Uuid::new_v4().to_string()]
            }
        ),
        Err(Error::Denied)
    ));
    assert!(
        s.submit(&owner, id, Uuid::new_v4(), Command::CollectionInspect)
            .is_ok()
    );
}

#[test]
fn upsert_and_delete_point_commands_are_validated_and_bounded() {
    let f = Fixture::new();
    let mut s = f.open();
    let owner = principal("operator");
    let id = ready(&mut s, &owner);
    f.db()
        .execute(
            "UPDATE resources SET kind='\"collection\"' WHERE id=?",
            [id.to_string()],
        )
        .unwrap();
    let point = |id: String| titus_control_plane::Point {
        id,
        vector: vec![0.1, 0.2],
        payload: serde_json::json!({"k":"v"}),
    };
    assert!(matches!(
        s.submit(
            &owner,
            id,
            Uuid::new_v4(),
            Command::CollectionUpsert {
                points: vec![point("not-a-uuid".into())]
            }
        ),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        s.submit(
            &owner,
            id,
            Uuid::new_v4(),
            Command::CollectionUpsert {
                points: (0..=titus_control_plane::UPSERT_BATCH)
                    .map(|_| point(Uuid::new_v4().to_string()))
                    .collect()
            }
        ),
        Err(Error::Invalid)
    ));
    let accepted = s
        .submit(
            &owner,
            id,
            Uuid::new_v4(),
            Command::CollectionUpsert {
                points: vec![point(Uuid::new_v4().to_string())],
            },
        )
        .unwrap();
    assert_eq!(accepted.action, "write");
    assert!(matches!(
        s.submit(
            &owner,
            id,
            Uuid::new_v4(),
            Command::CollectionDeletePoints { ids: vec![] }
        ),
        Err(Error::Invalid)
    ));
    // A reader-tier shared principal cannot write even with the writer role recorded.
    let reader = principal("reader");
    let revision = s.get(&owner, id).unwrap().revision;
    s.permission(&owner, id, reader.id, Some(Role::Writer), revision)
        .unwrap();
    assert!(matches!(
        s.submit(
            &reader,
            id,
            Uuid::new_v4(),
            Command::CollectionDeletePoints {
                ids: vec![Uuid::new_v4().to_string()]
            }
        ),
        Err(Error::Denied)
    ));
}

#[test]
fn legacy_collections_adopt_as_protected_resources_once() {
    let f = Fixture::new();
    let mut store = f.open();
    let owner = principal("operator");
    let tenant = principal("reader");
    let graph = Uuid::new_v4();
    let db = f.db();
    db.execute_batch("CREATE TABLE graphs(id TEXT PRIMARY KEY,owner TEXT NOT NULL,name TEXT NOT NULL,request_id TEXT NOT NULL,state TEXT NOT NULL,volume_known INTEGER NOT NULL DEFAULT 0,runtime_known INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,UNIQUE(owner,request_id));").unwrap();
    db.execute(
        "INSERT INTO graphs VALUES(?,?,'existing','r','ready',1,1,123)",
        rusqlite::params![graph.to_string(), owner.id.to_string()],
    )
    .unwrap();
    store.adopt_graphs(|_| Ok(true)).unwrap();
    store.require_catalog().unwrap();
    assert!(!store.collections_adopted().unwrap());
    let mut legacy = rusqlite::Connection::open(f.directory.join("tenants.sqlite3")).unwrap();
    legacy.execute_batch("CREATE TABLE tenants(principal TEXT PRIMARY KEY,uid TEXT NOT NULL,state TEXT NOT NULL);CREATE TABLE managed_collections(name TEXT PRIMARY KEY);INSERT INTO tenants VALUES('Tenant@Example.com','abc123','ready');INSERT INTO managed_collections VALUES('research-docs'),('work-items'),('private_abc123');").unwrap();
    let resolve = |alias: &str| {
        Ok(if alias == "tenant@example.com" {
            Some(tenant.id)
        } else {
            None
        })
    };
    // Unresolved owners abort the plan rather than assigning the collection elsewhere.
    assert!(matches!(
        store.plan_collections(&legacy, None, &["research-docs"], 768, resolve),
        Err(Error::Denied)
    ));
    let plan = store
        .plan_collections(&legacy, Some(owner.id), &["research-docs"], 768, resolve)
        .unwrap();
    assert_eq!(plan.len(), 3);
    assert_eq!(
        plan.iter()
            .find(|a| a.name == "private_abc123")
            .unwrap()
            .owner,
        tenant.id.to_string()
    );
    assert_eq!(
        plan.iter().find(|a| a.name == "work-items").unwrap().scope,
        "service"
    );
    assert_eq!(store.adopt_collections(&mut legacy, &plan, 768).unwrap(), 3);
    assert!(store.collections_adopted().unwrap());
    let mine = store.list(&tenant, None, 10).unwrap();
    assert_eq!(mine.len(), 1);
    assert!(mine[0].protected);
    assert_eq!(mine[0].name, "private_abc123");
    assert_eq!(store.list(&owner, None, 10).unwrap().len(), 3);
    assert_eq!(
        legacy
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name IN ('tenants','managed_collections')",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM managed_collections", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        3
    );
    // Re-planning against the moved registry is idempotent.
    let again = f.db();
    assert!(
        store
            .plan_collections(&again, Some(owner.id), &["research-docs"], 768, resolve)
            .unwrap()
            .is_empty()
    );
    // Protected adopted collections cannot be purged by their owner.
    let private = Uuid::parse_str(&mine[0].id).unwrap();
    assert!(matches!(
        store.submit(
            &tenant,
            private,
            Uuid::new_v4(),
            Command::Delete { revision: 1 }
        ),
        Err(Error::Denied)
    ));
}

#[test]
fn delete_cancels_queued_work_and_asks_running_work_to_stop() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("operator");
    let id = ready(&mut s, &p);
    let mutate = Command::GraphMutate {
        cypher: "CREATE (n:T)".into(),
        parameters: serde_json::json!({}),
    };
    let running = s.submit(&p, id, Uuid::new_v4(), mutate.clone()).unwrap();
    let running_id = Uuid::parse_str(&running.id).unwrap();
    s.claim(&p, running_id).unwrap();
    let queued = s.submit(&p, id, Uuid::new_v4(), mutate).unwrap();
    let queued_id = Uuid::parse_str(&queued.id).unwrap();
    let revision = s.get(&p, id).unwrap().revision;
    let delete = s
        .submit(&p, id, Uuid::new_v4(), Command::Delete { revision })
        .unwrap();
    assert_eq!(
        s.operation(&p, running_id).unwrap().state,
        "cancel_requested"
    );
    assert_eq!(s.operation(&p, queued_id).unwrap().state, "cancelled");
    assert_eq!(delete.state, "requested");
    assert_eq!(
        s.in_flight(id, Uuid::parse_str(&delete.id).unwrap())
            .unwrap(),
        1
    );
}
