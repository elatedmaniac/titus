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
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
use titus_control_plane::{Command, Error, Kind, Outcome, Principal, Provision, Role, Store};
use uuid::Uuid;
struct Fixture {
    directory: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!("titus-control-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        Self { directory }
    }
    fn open(&self) -> Store {
        Store::open(&self.directory.join("registry.sqlite3")).unwrap()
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
fn owner_scope_applies_to_other_admins() {
    let f = Fixture::new();
    let mut s = f.open();
    let owner = principal("admin");
    let other = principal("admin");
    let id = ready(&mut s, &owner);
    assert!(matches!(s.get(&other, id), Err(Error::Missing)));
    assert!(s.list(&other, None, 100).unwrap().is_empty());
    assert!(matches!(
        s.submit(&other, id, Uuid::new_v4(), Command::GraphSchema),
        Err(Error::Missing)
    ));
    assert!(matches!(s.permissions(&other, id), Err(Error::Missing)));
    assert!(matches!(
        s.permission(&other, id, other.id, Some(Role::Writer), 2),
        Err(Error::Missing)
    ));
}
#[test]
fn role_and_tier_are_both_required_and_revocation_blocks_dispatch() {
    let f = Fixture::new();
    let mut s = f.open();
    let owner = principal("admin");
    let mut member = principal("reader");
    let id = ready(&mut s, &owner);
    let r = s.get(&owner, id).unwrap();
    let r = s
        .permission(&owner, id, member.id, Some(Role::Writer), r.revision)
        .unwrap();
    assert!(
        s.submit(&member, id, Uuid::new_v4(), Command::GraphSchema)
            .is_ok()
    );
    let mutate = Command::GraphMutate {
        cypher: "CREATE (:Example)".into(),
        parameters: serde_json::json!({}),
    };
    assert!(matches!(
        s.submit(&member, id, Uuid::new_v4(), mutate.clone()),
        Err(Error::Denied)
    ));
    member.tier = "operator".into();
    let op = s.submit(&member, id, Uuid::new_v4(), mutate).unwrap();
    s.permission(&owner, id, member.id, None, r.revision)
        .unwrap();
    assert!(s.claim(&member, Uuid::parse_str(&op.id).unwrap()).is_err());
}
#[test]
fn writer_cannot_delegate_and_revision_conflicts_preserve_permissions() {
    let f = Fixture::new();
    let mut s = f.open();
    let owner = principal("admin");
    let member = principal("admin");
    let id = ready(&mut s, &owner);
    let r = s.get(&owner, id).unwrap();
    s.permission(&owner, id, member.id, Some(Role::Writer), r.revision)
        .unwrap();
    assert!(matches!(
        s.permission(
            &member,
            id,
            Uuid::new_v4(),
            Some(Role::Reader),
            r.revision + 1
        ),
        Err(Error::Denied)
    ));
    assert!(matches!(
        s.permission(&owner, id, member.id, None, r.revision),
        Err(Error::Conflict)
    ));
    assert_eq!(s.permissions(&owner, id).unwrap().len(), 1);
}
#[test]
fn durable_idempotency_and_payload_conflicts() {
    let f = Fixture::new();
    let p = principal("admin");
    let key = Uuid::new_v4();
    let (r, o) = f.open().provision(&p, key, spec()).unwrap();
    let mut s = f.open();
    let (again, replayed) = s.provision(&p, key, spec()).unwrap();
    assert_eq!(r.id, again.id);
    assert_eq!(o.id, replayed.id);
    assert!(matches!(
        s.provision(
            &p,
            key,
            Provision {
                kind: Kind::Graph,
                name: "different".into()
            }
        ),
        Err(Error::Conflict)
    ));
    assert_eq!(s.list(&p, None, 100).unwrap().len(), 1);
}
#[test]
fn concurrent_idempotent_provision_has_one_resource() {
    let f = Fixture::new();
    let p = principal("admin");
    let key = Uuid::new_v4();
    let a = f.open();
    let b = f.open();
    let p2 = p.clone();
    let thread = std::thread::spawn(move || {
        let mut a = a;
        a.provision(&p2, key, spec()).unwrap().0.id
    });
    let mut b = b;
    let id = b.provision(&p, key, spec()).unwrap().0.id;
    assert_eq!(thread.join().unwrap(), id);
    assert_eq!(b.list(&p, None, 100).unwrap().len(), 1);
}
#[test]
fn restart_marks_unknown_outcomes_and_stale_completions_fail() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("admin");
    let (_, op) = s.provision(&p, Uuid::new_v4(), spec()).unwrap();
    let id = Uuid::parse_str(&op.id).unwrap();
    let running = s.claim(&p, id).unwrap();
    drop(s);
    let mut s = f.open();
    assert_eq!(s.recover_interrupted().unwrap(), 1);
    assert_eq!(
        s.operation(&p, id).unwrap().state,
        "reconciliation_required"
    );
    assert!(matches!(
        s.finish(id, running.revision, Outcome::Succeeded),
        Err(Error::Conflict)
    ));
    assert_eq!(s.recover_interrupted().unwrap(), 0);
}
#[test]
fn cancel_is_request_until_executor_reports_actual_outcome() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("admin");
    let (_, op) = s.provision(&p, Uuid::new_v4(), spec()).unwrap();
    let id = Uuid::parse_str(&op.id).unwrap();
    let running = s.claim(&p, id).unwrap();
    assert_eq!(s.cancel(&p, id).unwrap().state, "cancel_requested");
    assert_eq!(s.cancel(&p, id).unwrap().state, "cancel_requested");
    s.finish(id, running.revision, Outcome::Succeeded).unwrap();
    assert_eq!(s.operation(&p, id).unwrap().state, "succeeded");
    assert!(matches!(
        s.finish(id, running.revision, Outcome::Failed),
        Err(Error::Conflict)
    ));
}
#[test]
fn queued_cancellation_prevents_execution() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("admin");
    let (_, op) = s.provision(&p, Uuid::new_v4(), spec()).unwrap();
    let id = Uuid::parse_str(&op.id).unwrap();
    assert_eq!(s.cancel(&p, id).unwrap().state, "cancelled");
    assert!(matches!(s.claim(&p, id), Err(Error::Conflict)));
}
#[test]
fn invalid_input_and_wrong_kind_are_rejected() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("admin");
    assert!(matches!(
        s.provision(
            &p,
            Uuid::new_v4(),
            Provision {
                kind: Kind::Graph,
                name: "../../escape".into()
            }
        ),
        Err(Error::Invalid)
    ));
    assert!(
        serde_json::from_value::<Provision>(
            serde_json::json!({"kind":"graph","name":"x","owner":"attacker"})
        )
        .is_err()
    );
    let id = ready(&mut s, &p);
    assert!(matches!(
        s.submit(
            &p,
            id,
            Uuid::new_v4(),
            Command::SessionExecute {
                code: "print(1)".into()
            }
        ),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        s.submit(
            &p,
            id,
            Uuid::new_v4(),
            Command::GraphQuery {
                cypher: "RETURN 1".into(),
                parameters: serde_json::json!([])
            }
        ),
        Err(Error::Invalid)
    ));
}
#[test]
fn private_database_and_no_symlinks() {
    let f = Fixture::new();
    let s = f.open();
    drop(s);
    let path = f.directory.join("registry.sqlite3");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let link = f.directory.join("link.sqlite3");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(Store::open(&link).is_err());
    let hardlink = f.directory.join("hardlink.sqlite3");
    fs::hard_link(&path, &hardlink).unwrap();
    assert!(Store::open(&path).is_err());
    assert!(Store::open(&hardlink).is_err());
    fs::remove_file(hardlink).unwrap();
    assert!(Store::open(&path).is_ok());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Store::open(&path).is_err());
}

#[test]
fn audit_failure_rolls_back_resource_and_operation() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("admin");
    let db = rusqlite::Connection::open(f.directory.join("registry.sqlite3")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test audit unavailable'); END;").unwrap();
    assert!(matches!(
        s.provision(&p, Uuid::new_v4(), spec()),
        Err(Error::Unavailable)
    ));
    for table in ["resources", "operations", "audit"] {
        let count: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
}
#[test]
fn cancellation_interrupted_by_restart_requires_reconciliation() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("admin");
    let (r, op) = s.provision(&p, Uuid::new_v4(), spec()).unwrap();
    let id = Uuid::parse_str(&op.id).unwrap();
    s.claim(&p, id).unwrap();
    s.cancel(&p, id).unwrap();
    drop(s);
    let mut s = f.open();
    assert_eq!(s.recover_interrupted().unwrap(), 1);
    assert_eq!(
        s.operation(&p, id).unwrap().state,
        "reconciliation_required"
    );
    assert_eq!(
        s.get(&p, Uuid::parse_str(&r.id).unwrap()).unwrap().state,
        "reconciliation_required"
    );
}
#[test]
fn unprovisioned_resource_cannot_receive_commands() {
    let f = Fixture::new();
    let mut s = f.open();
    let p = principal("admin");
    let (r, _) = s.provision(&p, Uuid::new_v4(), spec()).unwrap();
    assert!(matches!(
        s.submit(
            &p,
            Uuid::parse_str(&r.id).unwrap(),
            Uuid::new_v4(),
            Command::GraphSchema
        ),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        s.provision(&principal("reader"), Uuid::new_v4(), spec()),
        Err(Error::Denied)
    ));
}

#[test]
fn operator_owns_resources_but_shared_writer_cannot_delete_or_delegate() {
    let f = Fixture::new();
    let mut s = f.open();
    let owner = principal("operator");
    let member = principal("operator");
    let id = ready(&mut s, &owner);
    let resource = s.get(&owner, id).unwrap();
    let resource = s
        .permission(&owner, id, member.id, Some(Role::Writer), resource.revision)
        .unwrap();
    assert!(matches!(
        s.submit(
            &member,
            id,
            Uuid::new_v4(),
            Command::Delete {
                revision: resource.revision
            }
        ),
        Err(Error::Denied)
    ));
    assert!(matches!(
        s.permission(
            &member,
            id,
            Uuid::new_v4(),
            Some(Role::Writer),
            resource.revision
        ),
        Err(Error::Denied)
    ));
    let op = s
        .submit(
            &owner,
            id,
            Uuid::new_v4(),
            Command::Delete {
                revision: resource.revision,
            },
        )
        .unwrap();
    s.permission(&owner, id, member.id, None, resource.revision)
        .unwrap();
    assert!(matches!(
        s.claim(&owner, Uuid::parse_str(&op.id).unwrap()),
        Err(Error::Conflict)
    ));
    assert!(serde_json::from_str::<Role>("\"manager\"").is_err());
    assert!(serde_json::from_str::<Command>(r#"{"operation":"delete"}"#).is_err());
}

#[test]
fn catalog_adoption_preserves_graph_ids_and_compatibility_has_one_owner_authority() {
    let f = Fixture::new();
    let mut store = f.open();
    let owner = principal("operator");
    let graph = Uuid::new_v4();
    let db = rusqlite::Connection::open(f.directory.join("registry.sqlite3")).unwrap();
    db.execute_batch("CREATE TABLE graphs(id TEXT PRIMARY KEY,owner TEXT NOT NULL,name TEXT NOT NULL,request_id TEXT NOT NULL,state TEXT NOT NULL,volume_known INTEGER NOT NULL DEFAULT 0,runtime_known INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,UNIQUE(owner,request_id));").unwrap();
    db.execute(
        "INSERT INTO graphs VALUES(?,?,'existing','original-request','ready',1,1,123)",
        rusqlite::params![graph.to_string(), owner.id.to_string()],
    )
    .unwrap();
    assert!(matches!(
        store.adopt_graphs(|_| Ok(false)),
        Err(Error::Denied)
    ));
    assert_eq!(
        db.query_row(
            "SELECT type FROM sqlite_master WHERE name='graphs'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "table"
    );
    assert_eq!(store.adopt_graphs(|id| Ok(id == owner.id)).unwrap(), 1);
    assert_eq!(store.get(&owner, graph).unwrap().name, "existing");
    assert_eq!(
        db.query_row(
            "SELECT volume_known FROM graphs WHERE id=?",
            [graph.to_string()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    db.execute(
        "UPDATE graphs SET state='recovery_required' WHERE id=?",
        [graph.to_string()],
    )
    .unwrap();
    assert_eq!(store.get(&owner, graph).unwrap().state, "recovery_required");
    assert_eq!(store.get(&owner, graph).unwrap().revision, 2);
    assert!(
        db.execute(
            "UPDATE graphs SET owner=? WHERE id=?",
            rusqlite::params![Uuid::new_v4().to_string(), graph.to_string()]
        )
        .is_err()
    );
    let second = Uuid::new_v4();
    db.execute("INSERT INTO graphs(id,owner,name,request_id,state,created) VALUES(?,?,'next','second-request','pending',124)", rusqlite::params![second.to_string(), owner.id.to_string()]).unwrap();
    assert_eq!(store.get(&owner, second).unwrap().state, "pending");
    assert!(db.execute("INSERT INTO graphs(id,owner,name,request_id,state,created) VALUES(?,?,'duplicate','second-request','pending',124)", rusqlite::params![Uuid::new_v4().to_string(), owner.id.to_string()]).is_err());
    db.execute("DELETE FROM graphs WHERE id=?", [second.to_string()])
        .unwrap();
    assert_eq!(store.get(&owner, second).unwrap().state, "deleted");
    assert!(matches!(
        store.adopt_graphs(|_| Ok(true)),
        Err(Error::Conflict)
    ));
}

#[test]
fn quotas_reserve_pending_capacity_but_allow_idempotent_retries() {
    let f = Fixture::new();
    let mut s = f
        .open()
        .with_limits(titus_control_plane::Limits {
            total_per_kind: 2,
            per_owner_per_kind: 1,
        })
        .unwrap();
    let p = principal("operator");
    let key = Uuid::new_v4();
    let (_, op) = s.provision(&p, key, spec()).unwrap();
    assert!(s.provision(&p, key, spec()).is_ok());
    assert!(matches!(
        s.provision(&p, Uuid::new_v4(), spec()),
        Err(Error::Conflict)
    ));
    assert!(
        s.provision(&principal("operator"), Uuid::new_v4(), spec())
            .is_ok()
    );
    assert!(matches!(
        s.provision(&principal("admin"), Uuid::new_v4(), spec()),
        Err(Error::Conflict)
    ));
    s.cancel(&p, Uuid::parse_str(&op.id).unwrap()).unwrap();
    assert!(s.provision(&p, Uuid::new_v4(), spec()).is_ok());
}

#[test]
fn thirty_per_owner_remains_bounded_by_shared_capacity() {
    let f = Fixture::new();
    let mut s = f
        .open()
        .with_limits(titus_control_plane::Limits {
            total_per_kind: 32,
            per_owner_per_kind: 30,
        })
        .unwrap();
    let first = principal("operator");
    let second = principal("operator");
    let mut last = Uuid::nil();
    for _ in 0..30 {
        last = Uuid::new_v4();
        s.provision(&first, last, spec()).unwrap();
    }
    assert!(s.provision(&first, last, spec()).is_ok());
    assert!(matches!(
        s.provision(&first, Uuid::new_v4(), spec()),
        Err(Error::Conflict)
    ));
    for _ in 0..2 {
        s.provision(&second, Uuid::new_v4(), spec()).unwrap();
    }
    assert!(matches!(
        s.provision(&second, Uuid::new_v4(), spec()),
        Err(Error::Conflict)
    ));
}

#[test]
fn durable_dispatch_keeps_original_task_and_result_is_fenced() {
    use titus_control_plane::api::Authorization;
    let f = Fixture::new();
    let p = principal("operator");
    let task = Uuid::new_v4();
    let mut grant = Authorization {
        approval: None,
        principal: p.clone(),
        task_id: task,
        resource: format!("resources:{}", p.id),
        operations: vec!["resources.create".into()],
    };
    let key = Uuid::new_v4();
    let (_, operation) = f.open().provision_authorized(&grant, key, spec()).unwrap();
    grant.task_id = Uuid::new_v4();
    let mut store = f.open();
    assert_eq!(
        store
            .provision_authorized(&grant, key, spec())
            .unwrap()
            .1
            .id,
        operation.id
    );
    let work = store.next_dispatch().unwrap().unwrap();
    assert_eq!(work.task_id, task);
    let id = Uuid::parse_str(&operation.id).unwrap();
    let claimed = store.claim(&p, id).unwrap();
    assert!(store.recheck_dispatch(&p, id, claimed.revision).is_ok());
    store
        .finish_with_result(
            id,
            claimed.revision,
            Outcome::Succeeded,
            Some(serde_json::json!({"created":true})),
        )
        .unwrap();
    assert_eq!(
        store.operation(&p, id).unwrap().result,
        Some(serde_json::json!({"created":true}))
    );
    assert!(matches!(
        store.finish_with_result(
            id,
            claimed.revision,
            Outcome::Succeeded,
            Some(serde_json::json!({"created":false}))
        ),
        Err(Error::Conflict)
    ));
    assert!(store.next_dispatch().unwrap().is_none());
}

#[test]
fn ambiguous_mutation_requires_resource_reconciliation() {
    let f = Fixture::new();
    let mut store = f.open();
    let p = principal("operator");
    let resource = ready(&mut store, &p);
    let op = store
        .submit(
            &p,
            resource,
            Uuid::new_v4(),
            Command::GraphMutate {
                cypher: "CREATE (:Example)".into(),
                parameters: serde_json::json!({}),
            },
        )
        .unwrap();
    let id = Uuid::parse_str(&op.id).unwrap();
    let claimed = store.claim(&p, id).unwrap();
    store
        .finish(id, claimed.revision, Outcome::Unknown)
        .unwrap();
    assert_eq!(
        store.get(&p, resource).unwrap().state,
        "reconciliation_required"
    );
    assert!(matches!(
        store.submit(
            &p,
            resource,
            Uuid::new_v4(),
            Command::GraphQuery {
                cypher: "RETURN 1".into(),
                parameters: serde_json::json!({})
            }
        ),
        Err(Error::Conflict)
    ));
    assert!(
        store
            .submit(&p, resource, Uuid::new_v4(), Command::Recover)
            .is_ok()
    );
}

#[test]
fn retries_return_completed_delete_and_unknown_write_without_replaying() {
    let f = Fixture::new();
    let mut store = f.open();
    let p = principal("operator");
    let resource = ready(&mut store, &p);
    let key = Uuid::new_v4();
    let command = Command::GraphMutate {
        cypher: "CREATE (:Example)".into(),
        parameters: serde_json::json!({}),
    };
    let op = store.submit(&p, resource, key, command.clone()).unwrap();
    let id = Uuid::parse_str(&op.id).unwrap();
    let claimed = store.claim(&p, id).unwrap();
    store
        .finish(id, claimed.revision, Outcome::Unknown)
        .unwrap();
    assert_eq!(store.submit(&p, resource, key, command).unwrap().id, op.id);
    let deletion_key = Uuid::new_v4();
    let command = Command::Delete {
        revision: store.get(&p, resource).unwrap().revision,
    };
    let deletion = store
        .submit(&p, resource, deletion_key, command.clone())
        .unwrap();
    let deletion_id = Uuid::parse_str(&deletion.id).unwrap();
    let claimed = store.claim(&p, deletion_id).unwrap();
    let db = rusqlite::Connection::open(f.directory.join("registry.sqlite3")).unwrap();
    db.execute(
        "UPDATE resources SET state='deleted',revision=revision+1 WHERE id=?",
        [resource.to_string()],
    )
    .unwrap();
    store
        .finish(deletion_id, claimed.revision, Outcome::Succeeded)
        .unwrap();
    assert_eq!(
        store
            .submit(&p, resource, deletion_key, command)
            .unwrap()
            .id,
        deletion.id
    );
}

#[test]
fn late_provision_completion_preserves_newer_terminal_or_recovery_state() {
    for state in [
        "deleted",
        "cancelled",
        "reconciliation_required",
        "missing_storage",
        "recovery_required",
    ] {
        for outcome in [Outcome::Succeeded, Outcome::Failed, Outcome::Unknown] {
            let f = Fixture::new();
            let mut store = f.open();
            let p = principal("operator");
            let (resource, op) = store.provision(&p, Uuid::new_v4(), spec()).unwrap();
            let id = Uuid::parse_str(&op.id).unwrap();
            let claimed = store.claim(&p, id).unwrap();
            let db = rusqlite::Connection::open(f.directory.join("registry.sqlite3")).unwrap();
            db.execute(
                "UPDATE resources SET state=?,revision=revision+1 WHERE id=?",
                rusqlite::params![state, resource.id],
            )
            .unwrap();
            store.finish(id, claimed.revision, outcome).unwrap();
            assert_eq!(
                store
                    .get(&p, Uuid::parse_str(&resource.id).unwrap())
                    .unwrap()
                    .state,
                state
            );
        }
    }
}

#[test]
fn direct_reads_never_admit_mutations_and_keep_current_ownership_checks() {
    let f = Fixture::new();
    let mut s = f.open();
    let owner = principal("operator");
    let id = ready(&mut s, &owner);
    assert_eq!(
        s.check_read(&owner, id, &Command::GraphSchema).unwrap(),
        Kind::Graph
    );
    for command in [
        Command::GraphMutate {
            cypher: "CREATE ()".into(),
            parameters: serde_json::json!({}),
        },
        Command::Recover,
        Command::Delete {
            revision: s.get(&owner, id).unwrap().revision,
        },
    ] {
        assert!(matches!(
            s.check_read(&owner, id, &command),
            Err(Error::Denied)
        ));
    }
    assert!(matches!(
        s.check_read(&principal("admin"), id, &Command::GraphSchema),
        Err(Error::Missing)
    ));
    let revision = s.get(&owner, id).unwrap().revision;
    let mut db = rusqlite::Connection::open(f.directory.join("registry.sqlite3")).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute(
        "UPDATE resources SET state='deleted',revision=revision+1 WHERE id=?",
        [id.to_string()],
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        s.check_read(&owner, id, &Command::GraphSchema),
        Err(Error::Conflict)
    ));
    assert!(s.get(&owner, id).unwrap().revision > revision);
    assert!(s.list(&owner, None, 100).unwrap().is_empty());
}

#[test]
fn database_resources_accept_recovery() {
    let f = Fixture::new();
    let mut store = f.open();
    let p = principal("operator");
    let (resource, operation) = store
        .provision(
            &p,
            Uuid::new_v4(),
            Provision {
                kind: Kind::Database,
                name: "test database".into(),
            },
        )
        .unwrap();
    let operation = store
        .claim(&p, Uuid::parse_str(&operation.id).unwrap())
        .unwrap();
    store
        .finish(
            Uuid::parse_str(&operation.id).unwrap(),
            operation.revision,
            Outcome::Succeeded,
        )
        .unwrap();
    let resource = Uuid::parse_str(&resource.id).unwrap();
    assert!(
        store
            .submit(&p, resource, Uuid::new_v4(), Command::Recover)
            .is_ok()
    );
}
