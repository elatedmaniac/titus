// A test file: a failed assumption here is a failed test, so unwrap, expect and panic are the
// right tools, and a fixture's numbers and slices are written by hand.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::string_slice,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
//! Ticket search quality on a fixed corpus (`tests/fixtures/search/golden.json`).
//!
//! This is the baseline the storage roadmap is measured against: every search backend is
//! run over the same tickets and queries, and its recall and mean reciprocal rank must not
//! fall below the floors here. The floors are what the keyword search scored when they were
//! last set; `cargo test --test ticket_search_quality -- --nocapture` prints the live figures
//! and the queries that miss. Raise a floor when a backend improves on it; never lower one
//! without saying why in the commit.
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
use titus_control_plane::ticket::store::{Actor, OpenRequest, WorkStore};
use uuid::Uuid;

const GOLDEN: &str = include_str!("fixtures/search/golden.json");

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("search-quality-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn owner() -> Actor {
    Actor {
        alias: "owner@example.com".into(),
        principal: "principal-owner".into(),
        workload: "discord-bot".into(),
        task_id: "task".into(),
        admin: false,
    }
}

/// The corpus loaded into a fresh store; returns the ticket ids in fixture order.
fn corpus(store: &mut WorkStore, golden: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    for (index, ticket) in golden["tickets"].as_array().unwrap().iter().enumerate() {
        let request: OpenRequest = serde_json::from_value(json!({
            "summary": ticket["summary"], "exit_criteria": "it is done",
            "thread": format!("thread-{index}"),
        }))
        .unwrap();
        let id = store.open_item(&owner(), &request, None, "d").unwrap().body["id"]
            .as_str()
            .unwrap()
            .to_string();
        for entry in ticket["log"].as_array().unwrap() {
            let (kind, text) = (entry[0].as_str().unwrap(), entry[1].as_str().unwrap());
            store
                .log(&owner(), &id, kind, text, &[], None, "d")
                .unwrap();
        }
        if let Some(repeat) = ticket.get("repeat") {
            let (kind, text) = (repeat[0].as_str().unwrap(), repeat[1].as_str().unwrap());
            for n in 0..repeat[2].as_u64().unwrap() {
                let line = format!("{text} {n}");
                store
                    .log(&owner(), &id, kind, &line, &[], None, "d")
                    .unwrap();
            }
        }
        ids.push(id);
    }
    ids
}

struct Score {
    recall_at_3: f64,
    recall_at_10: f64,
    mrr: f64,
    misses: Vec<String>,
}

/// Recall is averaged per query over that query's relevant tickets; the reciprocal rank is
/// of the first relevant hit in the top ten.
fn score(search: impl Fn(&str, usize) -> Vec<String>, golden: &Value, ids: &[String]) -> Score {
    let queries = golden["queries"].as_array().unwrap();
    let (mut r3, mut r10, mut rr) = (0.0, 0.0, 0.0);
    let mut misses = Vec::new();
    for query in queries {
        let text = query["q"].as_str().unwrap();
        let relevant: Vec<&String> = query["relevant"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| &ids[i.as_u64().unwrap() as usize])
            .collect();
        let found = |hits: &[String]| {
            relevant.iter().filter(|id| hits.contains(id)).count() as f64 / relevant.len() as f64
        };
        let (top3, top10) = (search(text, 3), search(text, 10));
        r3 += found(&top3);
        r10 += found(&top10);
        match top10.iter().position(|hit| relevant.contains(&hit)) {
            Some(rank) => rr += 1.0 / (rank as f64 + 1.0),
            None => misses.push(text.to_string()),
        }
        if found(&top3) < 1.0 && !misses.contains(&text.to_string()) {
            misses.push(format!("{text} (incomplete in top 3)"));
        }
    }
    let n = queries.len() as f64;
    Score {
        recall_at_3: r3 / n,
        recall_at_10: r10 / n,
        mrr: rr / n,
        misses,
    }
}

#[test]
fn keyword_search_meets_its_recorded_baseline() {
    let golden: Value = serde_json::from_str(GOLDEN).unwrap();
    let dir = Dir::new();
    let mut store = WorkStore::open(&dir.0.join("work").join("work.sqlite3")).unwrap();
    let ids = corpus(&mut store, &golden);
    let search = |query: &str, limit: usize| -> Vec<String> {
        store.search(query, "all", limit).unwrap()["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|hit| hit["ref"].as_str().unwrap().to_string())
            .collect()
    };
    let got = score(search, &golden, &ids);
    println!(
        "search-quality backend=sqlite-fts5 recall@3={:.3} recall@10={:.3} mrr={:.3}",
        got.recall_at_3, got.recall_at_10, got.mrr
    );
    for miss in &got.misses {
        println!("search-quality miss: {miss}");
    }
    // Floors: see the module comment.
    assert!(
        got.recall_at_3 >= FLOOR_RECALL_AT_3,
        "recall@3 {}",
        got.recall_at_3
    );
    assert!(
        got.recall_at_10 >= FLOOR_RECALL_AT_10,
        "recall@10 {}",
        got.recall_at_10
    );
    assert!(got.mrr >= FLOOR_MRR, "mrr {}", got.mrr);
}

// Set 2026-11-15 from SQLite FTS5: 0.833, 0.938, 0.896. Known misses at that point: the
// `neo4j` queries (one ticket's events crowd the others out of the top three) and
// `delinquencies` (no stemming).
const FLOOR_RECALL_AT_3: f64 = 0.83;
const FLOOR_RECALL_AT_10: f64 = 0.93;
const FLOOR_MRR: f64 = 0.89;
