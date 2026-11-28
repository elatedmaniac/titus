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
//! Live provisioning check for owned PostgreSQL databases.
//!
//! Run from inside the control-plane's Docker network (the database host name
//! `managed-db-<id>` only resolves there), with `CONTROL_DOCKER_SOCKET`,
//! `INGEST_DB_NETWORK` (an internal network), `INGEST_DB_EXCHANGE_VOLUME`
//! (the volume that holds `INGEST_DATA_DIR`) and `INGEST_DATA_DIR` set:
//!
//! `cargo test --test postgres -- --ignored`
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use titus_control_plane::{
    Command, Kind, Principal, Provision, Store,
    execution::ResourceAdapter,
    postgres_provisioner::{Databases, compile_plan, gate},
};
use uuid::Uuid;

#[test]
fn gate_and_compiler_are_pure() {
    assert!(gate("SELECT 1", &["select"], &[]).is_ok());
    assert!(gate("SELECT 1; DROP TABLE t", &["select"], &[]).is_err());
    assert!(compile_plan(&serde_json::json!({"steps":[{"drop_table":{"name":"t"}}]})).is_ok());
}

#[tokio::test]
#[ignore = "needs Docker, an internal network and in-network name resolution"]
async fn provisions_queries_backs_up_and_deletes() {
    let root = PathBuf::from(std::env::var("INGEST_DATA_DIR").expect("INGEST_DATA_DIR"));
    let graphs = root.join("graphs");
    std::fs::create_dir_all(&graphs).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&graphs, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(&graphs.join("registry.sqlite3")).unwrap();
    let store = Arc::new(Mutex::new(store));
    let databases = Databases::open(store.clone()).unwrap();
    let owner = Principal {
        id: Uuid::new_v4(),
        actor: "test".into(),
        tier: "operator".into(),
    };
    let (resource, operation) = store
        .lock()
        .unwrap()
        .provision(
            &owner,
            Uuid::new_v4(),
            Provision {
                kind: Kind::Database,
                name: "live-check".into(),
            },
        )
        .unwrap();
    let id = Uuid::parse_str(&resource.id).unwrap();
    let op = Uuid::parse_str(&operation.id).unwrap();
    let check = || Ok(());
    databases.execute(id, op, None, &check).await.unwrap();
    let plan = Command::DatabaseSchemaPlan {
        plan: serde_json::json!({"steps":[{"create_table":{"name":"people","columns":[
            {"name":"id","type":"bigint","primary_key":true},{"name":"email","type":"text","nullable":false}]}}]}),
    };
    databases.execute(id, op, Some(plan), &check).await.unwrap();
    let mutate = Command::DatabaseMutate {
        sql: "INSERT INTO people VALUES ($1, $2)".into(),
        parameters: serde_json::json!([1, "a@b.c"]),
    };
    let affected = databases
        .execute(id, op, Some(mutate), &check)
        .await
        .unwrap();
    assert_eq!(affected["rows_affected"], 1);
    let query = Command::DatabaseQuery {
        sql: "SELECT id, email FROM people WHERE id = $1".into(),
        parameters: serde_json::json!([1]),
    };
    let rows = databases
        .execute(id, op, Some(query), &check)
        .await
        .unwrap();
    assert_eq!(rows["rows"][0]["email"], "a@b.c");
    let schema = databases
        .execute(id, op, Some(Command::DatabaseSchema), &check)
        .await
        .unwrap();
    assert_eq!(schema["tables"][0]["table_name"], "people");
    let backup = databases
        .execute(id, op, Some(Command::DatabaseBackup), &check)
        .await
        .unwrap();
    assert!(backup["backup_id"].is_string());
    let denied = Command::DatabaseQuery {
        sql: "SELECT pg_read_file('/etc/passwd')".into(),
        parameters: serde_json::json!([]),
    };
    assert!(
        databases
            .execute(id, op, Some(denied), &check)
            .await
            .is_err()
    );
    let revision = store.lock().unwrap().get(&owner, id).unwrap().revision;
    databases
        .execute(id, op, Some(Command::Delete { revision }), &check)
        .await
        .unwrap();
}
