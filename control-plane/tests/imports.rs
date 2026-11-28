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
//! Approved dataset imports: plan digests, approval binding, checkpointed resumption and
//! cancellation, exercised with a fake source directory and a recording sink.
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use titus_control_plane::{
    Command, Error, Kind, Outcome, Principal, Provision, Store,
    api::Authorization,
    execution::{AdapterFuture, Recheck},
    imports::{
        ColumnMap, DatabaseTarget, Format, Imports, PlanRequest, Sink, SourceRef, Sources, Target,
        Validation, batch_size, compile_batch, record_id, records,
    },
};
use uuid::Uuid;

struct Fixture {
    directory: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!("titus-imports-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(directory.join("sources")).unwrap();
        Self { directory }
    }
    fn store(&self) -> Arc<Mutex<Store>> {
        Arc::new(Mutex::new(
            Store::open(&self.directory.join("registry.sqlite3")).unwrap(),
        ))
    }
    fn write(&self, name: &str, content: &str) {
        fs::write(self.directory.join("sources").join(name), content).unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).unwrap();
    }
}
/// Test resolver: a flat directory stands in for the session workspace; membership is
/// modelled by refusing any session id other than `s-test`.
struct DirectorySources(PathBuf);
impl Sources for DirectorySources {
    fn open(&self, _: &Principal, source: &SourceRef) -> titus_control_plane::Result<fs::File> {
        if source.session != "s-test" || source.name.contains('/') {
            return Err(Error::Denied);
        }
        fs::File::open(self.0.join(&source.name)).map_err(|_| Error::Missing)
    }
}
/// Recording sink: optionally fails the N-th write to model an interrupted backend.
#[derive(Default)]
struct RecordingSink {
    writes: Mutex<Vec<Command>>,
    fail_at: Mutex<Option<usize>>,
    cancel_at: Mutex<Option<usize>>,
}
struct SharedSink(Arc<RecordingSink>);
impl Sink for SharedSink {
    fn write<'a>(
        &'a self,
        _: Uuid,
        _: Uuid,
        command: Command,
        check: Recheck<'a>,
    ) -> AdapterFuture<'a> {
        Box::pin(async move {
            check()?;
            let count = self.0.writes.lock().unwrap().len();
            if *self.0.cancel_at.lock().unwrap() == Some(count) {
                return Err(Error::Cancelled);
            }
            if *self.0.fail_at.lock().unwrap() == Some(count) {
                return Err(Error::Unavailable);
            }
            let result = match &command {
                Command::CollectionUpsert { points } => json!({"upserted":points.len()}),
                Command::DatabaseSchema => json!({"tables":[]}),
                Command::DatabaseSchemaPlan { .. } => json!({"applied":1}),
                Command::DatabaseMutate { parameters, .. } => {
                    json!({"rows_affected":parameters.as_array().unwrap().len()/3})
                }
                Command::GraphMutate { parameters, .. } => {
                    json!({"rows":[{"merged":parameters["rows"].as_array().unwrap().len()}]})
                }
                _ => json!({}),
            };
            self.0.writes.lock().unwrap().push(command);
            Ok(result)
        })
    }
}
fn principal() -> Principal {
    Principal {
        id: Uuid::from_u128(7),
        actor: "discord-bot".into(),
        tier: "operator".into(),
    }
}
fn ready(store: &Arc<Mutex<Store>>, p: &Principal, kind: Kind) -> Uuid {
    let mut s = store.lock().unwrap();
    let (resource, operation) = s
        .provision(
            p,
            Uuid::new_v4(),
            Provision {
                kind,
                name: "destination".into(),
            },
        )
        .unwrap();
    let operation = s.claim(p, Uuid::parse_str(&operation.id).unwrap()).unwrap();
    s.finish(
        Uuid::parse_str(&operation.id).unwrap(),
        operation.revision,
        Outcome::Succeeded,
    )
    .unwrap();
    Uuid::parse_str(&resource.id).unwrap()
}
fn engine(f: &Fixture, store: &Arc<Mutex<Store>>, kind: Kind) -> (Imports, Arc<RecordingSink>) {
    let sink = Arc::new(RecordingSink::default());
    let sinks: HashMap<Kind, Arc<dyn Sink>> = HashMap::from([(kind, {
        let boxed: Arc<dyn Sink> = Arc::new(SharedSink(sink.clone()));
        boxed
    })]);
    let imports = Imports::new(
        store.clone(),
        &HashMap::new(),
        Some(Arc::new(DirectorySources(f.directory.join("sources")))),
    )
    .unwrap()
    .with_sinks(sinks);
    (imports, sink)
}
fn collection_request(destination: Uuid, names: &[&str]) -> PlanRequest {
    serde_json::from_value(json!({
        "destination": destination.to_string(),
        "sources": names.iter().map(|n| json!({"session":"s-test","name":n})).collect::<Vec<_>>(),
        "target": {"collection": {"vector": "embedding", "payload": {"title": "title"}}},
        "validation": {"required": ["title"]}
    }))
    .unwrap()
}
/// Submit and claim the execute operation the way the dispatcher would.
fn claimed(store: &Arc<Mutex<Store>>, p: &Principal, destination: Uuid, plan: Uuid) -> (Uuid, i64) {
    let authorization = Authorization {
        approval: None,
        principal: p.clone(),
        task_id: Uuid::new_v4(),
        resource: format!("resource:{destination}"),
        operations: vec!["import.execute".into()],
    };
    let mut s = store.lock().unwrap();
    let operation = s
        .import_plan_execute(&authorization, plan, Uuid::new_v4())
        .unwrap();
    let id = Uuid::parse_str(&operation.id).unwrap();
    let claimed = s.claim(p, id).unwrap();
    (id, claimed.revision)
}

#[test]
fn csv_and_jsonl_sources_parse_with_bounded_fields_and_vectors() {
    let f = Fixture::new();
    f.write(
        "a.csv",
        "title,embedding\nfirst,\"[0.1, 0.2]\"\nsecond,\"[0.3, 0.4]\"\n",
    );
    f.write(
        "b.jsonl",
        "{\"title\":\"third\",\"embedding\":[0.5,0.6]}\n\n{\"title\":\"fourth\",\"embedding\":[0.7,0.8]}\n",
    );
    let csv: Vec<_> = records(
        Format::Csv,
        fs::File::open(f.directory.join("sources/a.csv")).unwrap(),
    )
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();
    assert_eq!(csv.len(), 2);
    assert_eq!(csv[0]["title"], "first");
    let jsonl: Vec<_> = records(
        Format::Jsonl,
        fs::File::open(f.directory.join("sources/b.jsonl")).unwrap(),
    )
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();
    assert_eq!(jsonl.len(), 2);
    assert_eq!(jsonl[1]["embedding"], json!([0.7, 0.8]));
    // Non-object JSON lines are refused, never coerced.
    f.write("c.jsonl", "[1,2]\n");
    let bad: Result<Vec<_>, _> = records(
        Format::Jsonl,
        fs::File::open(f.directory.join("sources/c.jsonl")).unwrap(),
    )
    .unwrap()
    .collect();
    assert_eq!(bad.unwrap_err(), Error::Invalid);
    assert_eq!(Format::from_name("X.NDJSON"), Some(Format::Jsonl));
    assert_eq!(Format::from_name("x.txt"), None);
}

#[test]
fn plans_are_immutable_digests_bound_to_sources_and_destination_revision() {
    let f = Fixture::new();
    f.write("a.csv", "title,embedding\nfirst,\"[0.1, 0.2]\"\n");
    let store = f.store();
    let p = principal();
    let destination = ready(&store, &p, Kind::Collection);
    let (imports, _) = engine(&f, &store, Kind::Collection);
    let (plan, digest) = imports
        .plan(&p, collection_request(destination, &["a.csv"]))
        .unwrap();
    let status = store.lock().unwrap().import_status(&p, plan).unwrap();
    assert_eq!(status["state"], "planned");
    assert_eq!(status["plan"]["sources"][0]["records"], 1);
    // The destination lists its plans the same way, newest first, for whoever may inspect it.
    let listed = store.lock().unwrap().import_plans(&p, destination).unwrap();
    // The resource's operations list the same way, scoped to what the principal may see.
    let ops = store.lock().unwrap().operations(&p, destination).unwrap();
    assert!(ops.iter().all(|o| o.resource_id == destination.to_string()));
    assert!(
        listed
            .iter()
            .any(|s| s["id"] == plan.to_string() && s["state"] == "planned")
    );

    assert_eq!(status["plan"]["expected"]["batches"], 1);
    assert_eq!(status["digest"], digest);
    assert_eq!(
        digest,
        titus_control_plane::imports::digest(&titus_control_plane::imports::canonical(
            &status["plan"]
        ))
    );
    // A missing required column, an unknown session and a wrong kind are refused at plan time.
    f.write("b.csv", "embedding\n\"[0.1]\"\n");
    assert_eq!(
        imports
            .plan(&p, collection_request(destination, &["b.csv"]))
            .unwrap_err(),
        Error::Invalid
    );
    let mut foreign = collection_request(destination, &["a.csv"]);
    foreign.sources[0].session = "s-other".into();
    assert_eq!(imports.plan(&p, foreign).unwrap_err(), Error::Denied);
    let graph = ready(&store, &p, Kind::Graph);
    assert_eq!(
        imports
            .plan(&p, collection_request(graph, &["a.csv"]))
            .unwrap_err(),
        Error::Conflict
    );
    // Approval must quote the exact digest and the destination's current revision.
    let revision = store.lock().unwrap().get(&p, destination).unwrap().revision;
    assert_eq!(
        store
            .lock()
            .unwrap()
            .import_plan_approve(&p, plan, &"0".repeat(64), revision)
            .unwrap_err(),
        Error::Conflict
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .import_plan_approve(&p, plan, &digest, revision + 1)
            .unwrap_err(),
        Error::Conflict
    );
    let approved = store
        .lock()
        .unwrap()
        .import_plan_approve(&p, plan, &digest, revision)
        .unwrap();
    assert_eq!(approved["state"], "approved");
    // A reader-tier caller cannot approve a write.
    let reader = Principal {
        tier: "reader".into(),
        ..principal()
    };
    assert!(matches!(
        store
            .lock()
            .unwrap()
            .import_plan_approve(&reader, plan, &digest, revision),
        Err(Error::Denied | Error::Missing)
    ));
}

#[tokio::test]
async fn execution_checkpoints_resumes_without_duplicates_and_refuses_changed_sources() {
    let f = Fixture::new();
    let rows: String = (0..300)
        .map(|i| format!("t{i},\"[0.{i}, 1.0]\"\n"))
        .collect();
    f.write("a.csv", &format!("title,embedding\n{rows}"));
    let store = f.store();
    let p = principal();
    let destination = ready(&store, &p, Kind::Collection);
    let (imports, sink) = engine(&f, &store, Kind::Collection);
    let (plan, digest) = imports
        .plan(&p, collection_request(destination, &["a.csv"]))
        .unwrap();
    let revision = store.lock().unwrap().get(&p, destination).unwrap().revision;
    // Unapproved execution is refused before anything runs.
    let authorization = Authorization {
        approval: None,
        principal: p.clone(),
        task_id: Uuid::new_v4(),
        resource: format!("resource:{destination}"),
        operations: vec!["import.execute".into()],
    };
    assert_eq!(
        store
            .lock()
            .unwrap()
            .import_plan_execute(&authorization, plan, Uuid::new_v4())
            .unwrap_err(),
        Error::Conflict
    );
    store
        .lock()
        .unwrap()
        .import_plan_approve(&p, plan, &digest, revision)
        .unwrap();
    // First run: the second batch's sink write fails after the first was confirmed.
    *sink.fail_at.lock().unwrap() = Some(1);
    let (operation, fence) = claimed(&store, &p, destination, plan);
    let check = {
        let store = store.clone();
        let p = p.clone();
        move || store.lock().unwrap().recheck_dispatch(&p, operation, fence)
    };
    let outcome = imports
        .execute(&p, destination, operation, plan, &check)
        .await;
    assert_eq!(outcome.unwrap_err(), Error::Unavailable);
    store
        .lock()
        .unwrap()
        .finish(operation, fence, Outcome::Unknown)
        .unwrap();
    let status = store.lock().unwrap().import_status(&p, plan).unwrap();
    assert_eq!(status["state"], "interrupted");
    assert_eq!(status["checkpoint"]["records_done"], 128);
    assert_eq!(status["checkpoint"]["counts"]["points"], 128);
    assert_eq!(sink.writes.lock().unwrap().len(), 1);
    // The destination needs reconciliation before anything else runs on it.
    let r = store.lock().unwrap().get(&p, destination).unwrap();
    assert_eq!(r.state, "reconciliation_required");
    // An operator reconciles the backend out of band; model that outcome directly.
    rusqlite::Connection::open(f.directory.join("registry.sqlite3"))
        .unwrap()
        .execute(
            "UPDATE resources SET state='ready' WHERE id=?",
            [destination.to_string()],
        )
        .unwrap();
    // Reconciliation bumped the destination revision: the same plan (same digest, same
    // record identifiers) must be approved again before it can resume.
    let revision = store.lock().unwrap().get(&p, destination).unwrap().revision;
    assert_eq!(
        store
            .lock()
            .unwrap()
            .import_plan_execute(&authorization, plan, Uuid::new_v4())
            .unwrap_err(),
        Error::Conflict
    );
    store
        .lock()
        .unwrap()
        .import_plan_approve(&p, plan, &digest, revision)
        .unwrap();
    // Second run resumes from the checkpoint: records 128.. are written, none repeated.
    *sink.fail_at.lock().unwrap() = None;
    let (operation, fence) = claimed(&store, &p, destination, plan);
    let check = {
        let store = store.clone();
        let p = p.clone();
        move || store.lock().unwrap().recheck_dispatch(&p, operation, fence)
    };
    let result = imports
        .execute(&p, destination, operation, plan, &check)
        .await
        .unwrap();
    assert_eq!(result["state"], "completed");
    assert_eq!(result["counts"]["points"], 300);
    assert_eq!(result["provenance"]["resumed_from"], 128);
    {
        let writes = sink.writes.lock().unwrap();
        assert_eq!(writes.len(), 3);
        let mut ids = std::collections::HashSet::new();
        for command in writes.iter() {
            let Command::CollectionUpsert { points } = command else {
                panic!("unexpected command")
            };
            for point in points {
                assert!(ids.insert(point.id.clone()), "duplicate record id");
                assert_eq!(point.payload["_provenance_plan"], plan.to_string());
            }
        }
        assert_eq!(ids.len(), 300);
        assert!(ids.contains(&record_id(&digest, 0).to_string()));
        assert!(ids.contains(&record_id(&digest, 299).to_string()));
    }
    store
        .lock()
        .unwrap()
        .finish(operation, fence, Outcome::Succeeded)
        .unwrap();
    // Completed plans are not re-executed, and changed sources invalidate a fresh plan.
    assert_eq!(
        store
            .lock()
            .unwrap()
            .import_plan_execute(&authorization, plan, Uuid::new_v4())
            .unwrap_err(),
        Error::Conflict
    );
    f.write("b.csv", "title,embedding\nx,\"[0.1, 1.0]\"\n");
    let (plan2, digest2) = imports
        .plan(&p, collection_request(destination, &["b.csv"]))
        .unwrap();
    let revision = store.lock().unwrap().get(&p, destination).unwrap().revision;
    store
        .lock()
        .unwrap()
        .import_plan_approve(&p, plan2, &digest2, revision)
        .unwrap();
    f.write("b.csv", "title,embedding\ny,\"[0.1, 1.0]\"\n");
    let (operation, fence) = claimed(&store, &p, destination, plan2);
    let check = move || store.lock().unwrap().recheck_dispatch(&p, operation, fence);
    assert_eq!(
        imports
            .execute(&principal(), destination, operation, plan2, &check)
            .await
            .unwrap_err(),
        Error::Conflict
    );
    assert_eq!(
        sink.writes.lock().unwrap().len(),
        3,
        "nothing written for a changed source"
    );
}

#[tokio::test]
async fn cancellation_between_batches_records_partial_progress() {
    let f = Fixture::new();
    let rows: String = (0..200).map(|i| format!("t{i},\"[0.5]\"\n")).collect();
    f.write("a.csv", &format!("title,embedding\n{rows}"));
    let store = f.store();
    let p = principal();
    let destination = ready(&store, &p, Kind::Collection);
    let (imports, sink) = engine(&f, &store, Kind::Collection);
    let (plan, digest) = imports
        .plan(&p, collection_request(destination, &["a.csv"]))
        .unwrap();
    let revision = store.lock().unwrap().get(&p, destination).unwrap().revision;
    store
        .lock()
        .unwrap()
        .import_plan_approve(&p, plan, &digest, revision)
        .unwrap();
    let (operation, fence) = claimed(&store, &p, destination, plan);
    let cancelled = Arc::new(Mutex::new(false));
    let check = {
        let store = store.clone();
        let p = p.clone();
        let cancelled = cancelled.clone();
        move || {
            // Request cancellation once the first batch has been confirmed.
            if store
                .lock()
                .unwrap()
                .import_checkpoint(plan)
                .unwrap()
                .is_some()
                && !std::mem::replace(&mut *cancelled.lock().unwrap(), true)
            {
                store.lock().unwrap().cancel(&p, operation).unwrap();
            }
            store.lock().unwrap().recheck_dispatch(&p, operation, fence)
        }
    };
    let outcome = imports
        .execute(&p, destination, operation, plan, &check)
        .await;
    assert_eq!(outcome.unwrap_err(), Error::Cancelled);
    assert_eq!(sink.writes.lock().unwrap().len(), 1);
    let status = store.lock().unwrap().import_status(&p, plan).unwrap();
    assert_eq!(status["state"], "cancelled");
    assert_eq!(status["result"]["counts"]["points"], 128);
    assert_eq!(status["checkpoint"]["records_done"], 128);
}

#[test]
fn database_and_graph_batches_compile_to_bounded_adapter_commands() {
    let digest = "ab".repeat(32);
    let plan_id = Uuid::new_v4().to_string();
    let database = titus_control_plane::imports::Plan {
        plan_version: 1,
        parser_version: 1,
        destination: titus_control_plane::imports::Destination {
            id: Uuid::new_v4().to_string(),
            kind: Kind::Database,
            revision: 1,
        },
        sources: vec![],
        target: Target::Database(DatabaseTarget {
            table: "events".into(),
            columns: vec![
                ColumnMap {
                    name: "amount".into(),
                    kind: "integer".into(),
                    source: "Amount".into(),
                    nullable: false,
                },
                ColumnMap {
                    name: "note".into(),
                    kind: "text".into(),
                    source: "Note".into(),
                    nullable: true,
                },
            ],
        }),
        validation: Validation::default(),
        expected: titus_control_plane::imports::Expected {
            records: 3,
            batch_size: 3,
            batches: 1,
        },
        created_by: "test".into(),
    };
    assert_eq!(batch_size(&database.target), 200);
    let batch: Vec<(u64, _)> = vec![
        (
            0,
            json!({"Amount":"12","Note":"ok"})
                .as_object()
                .unwrap()
                .clone(),
        ),
        (
            1,
            json!({"Amount":"x","Note":null})
                .as_object()
                .unwrap()
                .clone(),
        ),
        (2, json!({"Amount":"7"}).as_object().unwrap().clone()),
    ];
    let (commands, rejected) = compile_batch(&database, &plan_id, &digest, &batch).unwrap();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].index, 1);
    assert_eq!(rejected[0].reason, "type_coercion_failed");
    let Command::DatabaseMutate { sql, parameters } = &commands[0] else {
        panic!("expected one insert")
    };
    assert!(sql.starts_with("INSERT INTO \"events\" (\"record_id\",\"provenance_plan\",\"amount\",\"note\") VALUES ($1,$2,$3,$4),($5,$6,$7,$8) ON CONFLICT"));
    let values = parameters.as_array().unwrap();
    assert_eq!(values.len(), 8);
    assert_eq!(values[0], json!(record_id(&digest, 0).to_string()));
    assert_eq!(values[2], json!(12));
    assert_eq!(values[7], Value::Null);
    let graph = titus_control_plane::imports::Plan {
        destination: titus_control_plane::imports::Destination {
            id: Uuid::new_v4().to_string(),
            kind: Kind::Graph,
            revision: 1,
        },
        target: serde_json::from_value(json!({"graph":{
            "nodes":[{"label":"Person","key":"name","properties":{"age":"age"}},{"label":"City","key":"city"}],
            "relationships":[{"type":"LIVES_IN","from":{"label":"Person","source":"name"},"to":{"label":"City","source":"city"}}]
        }}))
        .unwrap(),
        ..database
    };
    let batch: Vec<(u64, _)> = vec![
        (
            0,
            json!({"name":"ann","age":"30","city":"Oslo"})
                .as_object()
                .unwrap()
                .clone(),
        ),
        (
            1,
            json!({"name":"","age":"31","city":"Rome"})
                .as_object()
                .unwrap()
                .clone(),
        ),
    ];
    let (commands, rejected) = compile_batch(&graph, &plan_id, &digest, &batch).unwrap();
    assert!(rejected.is_empty(), "empty strings are keys, not nulls");
    assert_eq!(commands.len(), 3);
    let Command::GraphMutate { cypher, parameters } = &commands[0] else {
        panic!("expected cypher")
    };
    assert!(cypher.starts_with("UNWIND $rows AS row MERGE (n:Person {key: row.key})"));
    assert_eq!(parameters["rows"][0]["props"]["age"], "30");
    assert_eq!(parameters["plan"], plan_id);
    let Command::GraphMutate { cypher, .. } = &commands[2] else {
        panic!("expected cypher")
    };
    assert!(cypher.contains("MERGE (a)-[r:LIVES_IN]->(b)"));
    // Identifiers are validated before a plan is ever stored.
    let bad: Target =
        serde_json::from_value(json!({"graph":{"nodes":[{"label":"Bad Label","key":"name"}]}}))
            .unwrap();
    let request: PlanRequest = serde_json::from_value(json!({
        "destination": Uuid::new_v4().to_string(),
        "sources": [{"session":"s-test","name":"a.csv"}],
        "target": serde_json::to_value(bad).unwrap()
    }))
    .unwrap();
    let f = Fixture::new();
    let store = f.store();
    let (imports, _) = engine(&f, &store, Kind::Graph);
    assert_eq!(
        imports.plan(&principal(), request).unwrap_err(),
        Error::Invalid
    );
}

/// Requires the compose network: a ready owned collection and a session with `a.csv` staged.
#[tokio::test]
#[ignore]
async fn live_import_into_owned_collection() {
    let base = std::env::var("CONTROL_PLANE_URL").expect("CONTROL_PLANE_URL");
    let token = std::env::var("CONTROL_PLANE_TASK_TOKEN").expect("task token");
    let service = std::env::var("CONTROL_PLANE_SERVICE_TOKEN").expect("service token");
    let destination = std::env::var("IMPORT_DESTINATION").expect("destination resource id");
    let session = std::env::var("IMPORT_SESSION").expect("session id");
    let client = reqwest::Client::new();
    let plan: Value = client
        .post(format!("{base}/v1/imports/plans"))
        .bearer_auth(&token)
        .header("x-service-token", &service)
        .json(&json!({"destination":destination,"sources":[{"session":session,"name":"a.csv"}],"target":{"collection":{"vector":"embedding"}}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(plan["id"].is_string());
}

/// A sink that reports cancellation before its batch takes effect leaves the run
/// `cancelled` with every confirmed batch checkpointed; a later run resumes to completion.
#[tokio::test]
async fn sink_cancellation_after_confirmed_batches_is_cancelled_and_resumable() {
    let f = Fixture::new();
    let rows: String = (0..300).map(|i| format!("t{i},\"[0.5]\"\n")).collect();
    f.write("a.csv", &format!("title,embedding\n{rows}"));
    let store = f.store();
    let p = principal();
    let destination = ready(&store, &p, Kind::Collection);
    let (imports, sink) = engine(&f, &store, Kind::Collection);
    let (plan, digest) = imports
        .plan(&p, collection_request(destination, &["a.csv"]))
        .unwrap();
    let revision = store.lock().unwrap().get(&p, destination).unwrap().revision;
    store
        .lock()
        .unwrap()
        .import_plan_approve(&p, plan, &digest, revision)
        .unwrap();
    *sink.cancel_at.lock().unwrap() = Some(1);
    let (operation, fence) = claimed(&store, &p, destination, plan);
    let check = {
        let store = store.clone();
        let p = p.clone();
        move || store.lock().unwrap().recheck_dispatch(&p, operation, fence)
    };
    let outcome = imports
        .execute(&p, destination, operation, plan, &check)
        .await;
    assert_eq!(outcome.unwrap_err(), Error::Cancelled);
    assert_eq!(sink.writes.lock().unwrap().len(), 1);
    let status = store.lock().unwrap().import_status(&p, plan).unwrap();
    assert_eq!(status["state"], "cancelled");
    assert_eq!(status["checkpoint"]["records_done"], 128);
    store
        .lock()
        .unwrap()
        .finish(operation, fence, Outcome::Cancelled)
        .unwrap();
    assert_eq!(
        store.lock().unwrap().get(&p, destination).unwrap().state,
        "ready"
    );
    *sink.cancel_at.lock().unwrap() = None;
    let (operation, fence) = claimed(&store, &p, destination, plan);
    let check = {
        let store = store.clone();
        let p = p.clone();
        move || store.lock().unwrap().recheck_dispatch(&p, operation, fence)
    };
    imports
        .execute(&p, destination, operation, plan, &check)
        .await
        .unwrap();
    let status = store.lock().unwrap().import_status(&p, plan).unwrap();
    assert_eq!(status["state"], "completed");
    assert_eq!(status["checkpoint"]["records_done"], 300);
    // 128 + 128 + 44 points; the first batch is not written twice.
    assert_eq!(sink.writes.lock().unwrap().len(), 3);
}
