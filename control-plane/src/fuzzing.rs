//! Entry points for the coverage-guided fuzz targets in `control-plane/fuzz`, built only
//! with the `fuzzing` feature. Each takes the fuzzer's bytes, drives one piece of code that
//! reads untrusted input, and panics when a stated property does not hold; a panic is what
//! the fuzzer reports. The property tests beside each module state the same properties for
//! generated inputs (docs/linting.md); these let the fuzzer search for inputs by coverage.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use crate::{approvals, imports, ticket::text, upload_scan};
use serde_json::{Map, Value};
use std::{
    collections::BTreeSet,
    io::{Seek, SeekFrom, Write},
    sync::LazyLock,
};

/// A whole upload: one verdict, the same on a second read.
pub fn upload(bytes: &[u8]) {
    let path = std::env::temp_dir().join(format!("fuzz-upload-{}", uuid::Uuid::new_v4()));
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(path).unwrap();
    file.write_all(bytes).unwrap();
    let first = upload_scan::inspect(&mut file);
    file.seek(SeekFrom::Start(0)).unwrap();
    assert_eq!(first, upload_scan::inspect(&mut file));
}

/// A Parquet footer's bytes, walked to an end.
pub fn parquet_footer(bytes: &[u8]) {
    let _ = upload_scan::footer_has_brotli(bytes);
}

/// JSON text: its canonical form reads back to the same canonical form.
pub fn canonical_json(bytes: &[u8]) {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return;
    };
    let canonical = imports::canonical(&value);
    let read: Value = serde_json::from_str(&canonical).expect("canonical JSON is JSON");
    assert_eq!(imports::canonical(&read), canonical);
    let arguments = approvals::canonical_for_fuzzing(&value);
    let read: Value = serde_json::from_str(&arguments).expect("canonical arguments are JSON");
    assert_eq!(approvals::canonical_for_fuzzing(&read), arguments);
}

static GATED: LazyLock<Vec<Value>> = LazyLock::new(|| {
    let manifest: Value =
        serde_json::from_str(include_str!("../tools/datastore.json")).expect("manifest");
    manifest["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter(|tool| tool["gate"].is_object())
        .cloned()
        .collect()
});

/// One byte choosing a gated tool and the curator flag, then `{"args": {..}, "bind": {..}}`.
/// A pinned call binds exactly the fields its gate names, each equal to its argument.
pub fn approval_pin(bytes: &[u8]) {
    let Some((&choice, rest)) = bytes.split_first() else {
        return;
    };
    let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(rest) else {
        return;
    };
    let object = |name: &str| -> Map<String, Value> {
        body.get(name)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    };
    let (args, bind) = (object("args"), object("bind"));
    let curator = choice & 0x80 != 0;
    let Some(tool) = GATED.get(usize::from(choice & 0x7f) % GATED.len().max(1)) else {
        return;
    };
    if approvals::pin(tool, &args, &bind, curator).is_err() {
        return;
    }
    let entries = tool["gate"]["bind"].as_array().expect("bind");
    let fields: BTreeSet<&str> = entries.iter().filter_map(|e| e["field"].as_str()).collect();
    assert_eq!(
        bind.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        fields
    );
    for entry in entries {
        if let (Some(arg), Some(field)) = (entry["arg"].as_str(), entry["field"].as_str()) {
            assert_eq!(bind.get(field), args.get(arg).or(entry.get("default")));
        }
    }
    if tool["curated"] == true {
        let scope = args.get("scope").and_then(Value::as_str);
        assert!(scope == Some("private") || (scope == Some("shared") && curator));
    }
}

/// Text as a ticket body, a note and a checkpoint field: every read ends, and neither a
/// note nor a checkpoint field starts a section of its own.
pub fn ticket_text(bytes: &[u8]) {
    let Ok(said) = std::str::from_utf8(bytes) else {
        return;
    };
    let header = text::Header {
        id: "TKT-0001",
        status: "open",
        close_proposed_at: "x",
        summary: said,
        exit_criteria: said,
        constraints: &[],
        success_definition: said,
    };
    let _ = text::digest(&header, said, 1800);
    let _ = (text::recent_notes(said), text::close_proposal(said, "x"));
    assert!(text::chars_of(&text::trim(said, 300)) <= 300);

    let headings = |body: &str| -> Vec<String> {
        text::sections(body)
            .into_iter()
            .map(|s| s.heading)
            .collect()
    };
    let note = format!(
        "{}\n- 2026-11-28 someone: {}",
        text::NOTE,
        text::escape_note(said)
    );
    let body = text::append(&text::initial_body(), &note);
    assert_eq!(
        headings(&body),
        [text::AGENT_LOG, text::CHECKPOINT, text::NOTE]
    );
    assert_eq!(text::current_checkpoint(&body), "");

    if let Some(rendered) = text::render_handoff(said, said, said, &[said.to_string()], &[]) {
        let block = format!("{}\n_2026-11-28 someone_\n{rendered}", text::CHECKPOINT);
        let body = text::append(&text::initial_body(), &block);
        assert_eq!(
            headings(&body),
            [text::AGENT_LOG, text::CHECKPOINT, text::CHECKPOINT]
        );
        // A checkpoint whose Completed field begins "(auto" is read as an automatic trace
        // from an older build and never becomes current (`is_legacy_auto`).
        if !text::is_legacy_auto(&rendered) {
            assert_eq!(text::current_checkpoint(&body), rendered);
        }
    }
}
