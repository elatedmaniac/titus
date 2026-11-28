//! What happened on a ticket beyond its notes: agent turns, questions and their answers,
//! files, approvals and feedback (docs/ticket-workspace.md, step 1).
//!
//! Each is an event on the ticket's hash chain. The projection keeps only what is still
//! open (unanswered questions, unread feedback), the ticket's files, and counters; the
//! full history is the event log. None of these kinds touches the ticket's markdown
//! body, so the digest, the context pack and the export's "current context" are
//! unchanged by them.
//!
//! `prepare` validates one request against the current projection and returns the
//! payload to chain. `apply` folds a chained payload into the projection; it is pure and
//! cannot fail, so replaying the log always reproduces the projection.
use super::store::{WorkError, WorkResult};
use super::text;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const KINDS: [&str; 8] = [
    "turn",
    "question",
    "answer",
    "file",
    "approval",
    "feedback",
    "feedback_consumed",
    "comment",
];
pub const SURFACES: [&str; 4] = ["discord", "api", "mcp", "goal"];
pub const ANSWER_TYPES: [&str; 5] = ["choice", "yes_no", "number", "text", "file"];
/// A file's triage and lifetime. `analyzing` and `analyzed` are accepted because events
/// written before code analysis had its own field carry them; new events put code analysis
/// in `analysis` (ANALYSIS_STATES) so the two never overwrite each other.
pub const FILE_STATES: [&str; 6] = [
    "registered",
    "triaged",
    "analyzing",
    "analyzed",
    "failed",
    "expired",
];
pub const ANALYSIS_STATES: [&str; 4] = ["analyzing", "analyzed", "failed", "replaced"];
pub const DECISIONS: [&str; 3] = ["approved", "declined", "expired"];
pub const CATEGORIES: [&str; 5] = ["wrong_fact", "missing", "wrong_approach", "unclear", "good"];

pub const MAX_OPEN_QUESTIONS: usize = 16;
pub const MAX_OPEN_FEEDBACK: usize = 100;
/// Answers kept until a turn reads them; past this the oldest is dropped.
pub const MAX_UNREAD_ANSWERS: usize = 16;
/// Comments kept until a turn reads them; past this the oldest is dropped (it stays in
/// the event log).
pub const MAX_UNREAD_COMMENTS: usize = 50;
pub const MAX_FILES: usize = 200;
/// The largest file a ticket may name: 16 GiB, above the 15 GB upload ceiling.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// The part of the projection these kinds maintain.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    /// Unanswered questions, oldest first.
    pub questions: Vec<Value>,
    /// Feedback no turn has read yet, oldest first.
    pub feedback: Vec<Value>,
    /// Answers no turn has read yet, oldest first: `{question, text, value, note,
    /// milestone, by, at}`, where `text` is what was asked.
    pub answers: Vec<Value>,
    /// Every file named on the ticket, by first appearance; one entry per sha256.
    pub files: Vec<Value>,
    pub turns: u64,
    /// `{rid, at, actor}` of the newest turn, or null.
    pub last_turn: Value,
    pub answered: u64,
    pub consumed: u64,
    /// The highest question and feedback numbers issued (`q3` -> 3).
    pub next_question: u64,
    pub next_feedback: u64,
    /// Comments made, and the highest comment number issued (`c3` -> 3).
    pub comments: u64,
    pub next_comment: u64,
    /// Comments no turn has read yet, oldest first: `{id, target?, text, by, at}`. A
    /// comment is free text from a person; unlike feedback it has no category and may be
    /// about the whole ticket.
    pub unread_comments: Vec<Value>,
}

impl Record {
    pub fn to_json(&self) -> Value {
        json!({
            "questions": self.questions,
            "feedback": self.feedback,
            "answers": self.answers,
            "files": self.files,
            "turns": self.turns,
            "last_turn": self.last_turn,
            "answered": self.answered,
            "consumed": self.consumed,
            "comments": self.comments,
            "unread_comments": self.unread_comments,
        })
    }

    pub fn question(&self, id: &str) -> Option<&Value> {
        self.questions.iter().find(|q| q["id"] == json!(id))
    }
}

/// The static name of a record kind, or None.
pub fn kind(name: &str) -> Option<&'static str> {
    KINDS.iter().find(|k| **k == name).copied()
}

/// Whether `alias` is one of the people a question is addressed to.
pub fn addressed(question: &Value, alias: &str) -> bool {
    let alias = alias.trim().to_lowercase();
    !alias.is_empty()
        && question["to"]
            .as_array()
            .is_some_and(|to| to.iter().any(|t| t.as_str() == Some(alias.as_str())))
}

// ── field readers ─────────────────────────────────────────────────────────────

fn invalid(detail: impl Into<String>) -> WorkError {
    WorkError::Invalid(detail.into())
}

fn conflict(detail: impl Into<String>) -> WorkError {
    WorkError::Conflict {
        detail: detail.into(),
        existing: None,
    }
}

fn fields<'a>(body: &'a Value, allowed: &[&str]) -> WorkResult<&'a Map<String, Value>> {
    let map = body
        .as_object()
        .ok_or_else(|| invalid("body: a JSON object"))?;
    if let Some(extra) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(invalid(format!("{extra}: unknown field")));
    }
    Ok(map)
}

/// A string field of `min..=max` characters; absent or null reads as empty.
fn words(map: &Map<String, Value>, key: &str, min: usize, max: usize) -> WorkResult<String> {
    let value = match map.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(_) => return Err(invalid(format!("{key}: a string"))),
    };
    let n = text::chars_of(&value);
    if n < min || n > max {
        return Err(invalid(format!(
            "{key}: must be {min}-{max} characters (got {n})"
        )));
    }
    Ok(value)
}

fn is_ident(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
}

/// An identifier: letters, digits and `_-.:`. Absent reads as empty unless `required`.
fn ident(map: &Map<String, Value>, key: &str, max: usize, required: bool) -> WorkResult<String> {
    let value = words(map, key, 0, max)?;
    if value.is_empty() && !required {
        return Ok(value);
    }
    if !is_ident(&value, max) {
        return Err(invalid(format!(
            "{key}: 1-{max} letters, digits or _ - . :"
        )));
    }
    Ok(value)
}

/// A turn id as the bot issues them.
pub fn rid_ok(value: &str) -> bool {
    value.len() >= 4 && is_ident(value, 64)
}

fn rid(map: &Map<String, Value>, required: bool) -> WorkResult<String> {
    let value = ident(map, "rid", 64, required)?;
    if !value.is_empty() && !rid_ok(&value) {
        return Err(invalid("rid: 4-64 letters, digits or _ - . :"));
    }
    Ok(value)
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256(map: &Map<String, Value>, key: &str, required: bool) -> WorkResult<String> {
    let value = words(map, key, 0, 64)?;
    if value.is_empty() && !required {
        return Ok(value);
    }
    if !is_sha256(&value) {
        return Err(invalid(format!("{key}: 64 lowercase hex characters")));
    }
    Ok(value)
}

fn one_of(
    map: &Map<String, Value>,
    key: &str,
    allowed: &[&str],
    default: &str,
) -> WorkResult<String> {
    let value = words(map, key, 0, 40)?;
    if value.is_empty() && !default.is_empty() {
        return Ok(default.to_string());
    }
    if !allowed.contains(&value.as_str()) {
        return Err(invalid(format!("{key}: one of {}", allowed.join(", "))));
    }
    Ok(value)
}

fn count(map: &Map<String, Value>, key: &str, max: u64) -> WorkResult<Option<u64>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .filter(|n| *n <= max)
            .map(Some)
            .ok_or_else(|| invalid(format!("{key}: a whole number from 0 to {max}"))),
    }
}

fn list(
    map: &Map<String, Value>,
    key: &str,
    max_items: usize,
    max_chars: usize,
) -> WorkResult<Vec<String>> {
    let items = match map.get(key) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(invalid(format!("{key}: a list of strings"))),
    };
    if items.len() > max_items {
        return Err(invalid(format!("{key}: at most {max_items} items")));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let value = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && text::chars_of(s) <= max_chars)
            .ok_or_else(|| invalid(format!("{key}[{i}]: 1-{max_chars} characters")))?;
        out.push(value.to_string());
    }
    Ok(out)
}

/// Insert `value` under `key` unless it is empty, so payloads carry no blank fields.
fn put(payload: &mut Map<String, Value>, key: &str, value: String) {
    if !value.is_empty() {
        payload.insert(key.into(), json!(value));
    }
}

// ── requests ──────────────────────────────────────────────────────────────────

/// Validate one request and return the payload to chain.
pub fn prepare(kind: &str, body: &Value, record: &Record) -> WorkResult<Value> {
    match kind {
        "turn" => turn(body),
        "question" => question(body, record),
        "answer" => answer(body, record),
        "file" => file(body, record),
        "approval" => approval(body),
        "feedback" => feedback(body, record),
        "feedback_consumed" => consumed(body, record),
        "comment" => comment(body, record),
        other => Err(invalid(format!("kind: unknown record kind {other}"))),
    }
}

fn turn(body: &Value) -> WorkResult<Value> {
    let map = fields(
        body,
        &[
            "rid",
            "surface",
            "stop",
            "tokens_in",
            "tokens_out",
            "tools",
            "claims",
            "variants",
            "digest",
            "milestone",
        ],
    )?;
    let mut p = Map::new();
    p.insert("rid".into(), json!(rid(map, true)?));
    p.insert(
        "surface".into(),
        json!(one_of(map, "surface", &SURFACES, "")?),
    );
    put(&mut p, "stop", words(map, "stop", 0, 40)?);
    for key in ["tokens_in", "tokens_out"] {
        if let Some(n) = count(map, key, 1_000_000_000)? {
            p.insert(key.into(), json!(n));
        }
    }
    let mut tools = Vec::new();
    match map.get("tools") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) if items.len() <= 200 => {
            for (i, item) in items.iter().enumerate() {
                let at = format!("tools[{i}]");
                let tool = fields(item, &["name", "outcome", "ms"])
                    .map_err(|_| invalid(format!("{at}: an object of name, outcome, ms")))?;
                let mut t = Map::new();
                t.insert("name".into(), json!(ident(tool, "name", 80, true)?));
                put(&mut t, "outcome", words(tool, "outcome", 0, 40)?);
                if let Some(ms) = count(tool, "ms", 86_400_000)? {
                    t.insert("ms".into(), json!(ms));
                }
                tools.push(Value::Object(t));
            }
        }
        Some(_) => return Err(invalid("tools: a list of at most 200 objects")),
    }
    if !tools.is_empty() {
        p.insert("tools".into(), json!(tools));
    }
    match map.get("claims") {
        None | Some(Value::Null) => {}
        Some(Value::Object(claims)) if claims.len() <= 12 => {
            let mut out = Map::new();
            for key in claims.keys() {
                if !is_ident(key, 40) {
                    return Err(invalid("claims: keys are short identifiers"));
                }
                let n = count(claims, key, 100_000)?.unwrap_or(0);
                out.insert(key.clone(), json!(n));
            }
            if !out.is_empty() {
                p.insert("claims".into(), Value::Object(out));
            }
        }
        Some(_) => return Err(invalid("claims: an object of at most 12 counts")),
    }
    match map.get("variants") {
        None | Some(Value::Null) => {}
        Some(Value::Object(variants)) if variants.len() <= 8 => {
            let mut out = Map::new();
            for key in variants.keys() {
                if !is_ident(key, 40) {
                    return Err(invalid("variants: keys are short identifiers"));
                }
                out.insert(key.clone(), json!(ident(variants, key, 80, true)?));
            }
            if !out.is_empty() {
                p.insert("variants".into(), Value::Object(out));
            }
        }
        Some(_) => return Err(invalid("variants: an object of at most 8 labels")),
    }
    put(&mut p, "digest", sha256(map, "digest", false)?);
    put(&mut p, "milestone", words(map, "milestone", 0, 80)?);
    Ok(Value::Object(p))
}

fn question(body: &Value, record: &Record) -> WorkResult<Value> {
    let map = fields(
        body,
        &[
            "text",
            "milestone",
            "to",
            "answer_type",
            "options",
            "blocks",
            "default",
            "rid",
        ],
    )?;
    if record.questions.len() >= MAX_OPEN_QUESTIONS {
        return Err(conflict(format!(
            "{MAX_OPEN_QUESTIONS} questions are already open; wait for answers"
        )));
    }
    let answer_type = one_of(map, "answer_type", &ANSWER_TYPES, "text")?;
    let options = list(map, "options", 8, 120)?;
    if answer_type == "choice" && options.len() < 2 {
        return Err(invalid("options: a choice needs 2-8 options"));
    }
    if answer_type != "choice" && !options.is_empty() {
        return Err(invalid("options: only a choice has options"));
    }
    let to: Vec<String> = list(map, "to", 8, 200)?
        .into_iter()
        .map(|t| t.to_lowercase())
        .collect();
    let mut p = Map::new();
    p.insert("id".into(), json!(format!("q{}", record.next_question + 1)));
    p.insert("text".into(), json!(words(map, "text", 1, 600)?));
    p.insert("answer_type".into(), json!(answer_type));
    if !options.is_empty() {
        p.insert("options".into(), json!(options));
    }
    if !to.is_empty() {
        p.insert("to".into(), json!(to));
    }
    put(&mut p, "milestone", words(map, "milestone", 0, 80)?);
    put(&mut p, "blocks", words(map, "blocks", 0, 300)?);
    put(&mut p, "default", words(map, "default", 0, 300)?);
    put(&mut p, "rid", rid(map, false)?);
    Ok(Value::Object(p))
}

fn answer(body: &Value, record: &Record) -> WorkResult<Value> {
    let map = fields(body, &["question", "value", "note", "other"])?;
    let id = ident(map, "question", 20, true)?;
    let asked = record
        .question(&id)
        .ok_or_else(|| conflict(format!("no open question {id}")))?;
    let answer_type = asked["answer_type"].as_str().unwrap_or("text");
    // `other`: the person's own words, for when none of the offered forms fits (a
    // choice with no right option, a yes/no that is really "it depends"). It closes
    // the question like any answer and is marked, so a reader knows it is free text.
    let other = words(map, "other", 0, 2000)?;
    if !other.is_empty() {
        if map.get("value").is_some_and(|v| !v.is_null()) {
            return Err(invalid("value, other: give one, not both"));
        }
        let mut p = Map::new();
        p.insert("question".into(), json!(id));
        p.insert("answer_type".into(), json!(answer_type));
        p.insert("value".into(), json!(other));
        p.insert("other".into(), json!(true));
        put(&mut p, "note", words(map, "note", 0, 1000)?);
        return Ok(Value::Object(p));
    }
    let value = map.get("value").cloned().unwrap_or(Value::Null);
    let value = match answer_type {
        "yes_no" => value
            .as_bool()
            .map(|b| json!(b))
            .ok_or_else(|| invalid("value: true or false"))?,
        "number" => value
            .as_f64()
            .filter(|n| n.is_finite())
            .map(|_| value.clone())
            .ok_or_else(|| invalid("value: a number"))?,
        "choice" => {
            let chosen = value.as_str().map(str::trim).unwrap_or_default();
            let offered = asked["options"]
                .as_array()
                .is_some_and(|o| o.iter().any(|x| x.as_str() == Some(chosen)));
            if !offered {
                return Err(invalid("value: one of the question's options"));
            }
            json!(chosen)
        }
        "file" => {
            let named = value.as_str().unwrap_or_default();
            if !is_sha256(named) {
                return Err(invalid("value: a file's sha256"));
            }
            json!(named)
        }
        _ => json!(words(map, "value", 1, 2000)?),
    };
    let mut p = Map::new();
    p.insert("question".into(), json!(id));
    p.insert("answer_type".into(), json!(answer_type));
    p.insert("value".into(), value);
    put(&mut p, "note", words(map, "note", 0, 1000)?);
    Ok(Value::Object(p))
}

fn file(body: &Value, record: &Record) -> WorkResult<Value> {
    let map = fields(
        body,
        &[
            "sha256", "name", "size", "declared", "state", "analysis", "expires", "parent",
        ],
    )?;
    let digest = sha256(map, "sha256", true)?;
    let known = record.files.iter().any(|f| f["sha256"] == json!(digest));
    if !known && record.files.len() >= MAX_FILES {
        return Err(conflict(format!(
            "a ticket names at most {MAX_FILES} files"
        )));
    }
    let name = words(map, "name", 0, 200)?;
    let size = count(map, "size", MAX_FILE_BYTES)?;
    if !known && (name.is_empty() || size.is_none()) {
        return Err(invalid("name, size: required when a file is first named"));
    }
    let mut p = Map::new();
    p.insert("sha256".into(), json!(digest));
    put(&mut p, "name", name);
    if let Some(size) = size {
        p.insert("size".into(), json!(size));
    }
    put(&mut p, "declared", words(map, "declared", 0, 40)?);
    // A file the ticket already names keeps its state unless the event gives one: an
    // analysis-only event must not reset triage.
    if !known || map.contains_key("state") {
        p.insert(
            "state".into(),
            json!(one_of(map, "state", &FILE_STATES, "registered")?),
        );
    }
    if map.contains_key("analysis") {
        p.insert(
            "analysis".into(),
            json!(one_of(map, "analysis", &ANALYSIS_STATES, "")?),
        );
    }
    put(&mut p, "expires", words(map, "expires", 0, 40)?);
    put(&mut p, "parent", sha256(map, "parent", false)?);
    Ok(Value::Object(p))
}

fn approval(body: &Value) -> WorkResult<Value> {
    let map = fields(
        body,
        &["approval", "tool", "decision", "by", "reason", "rid"],
    )?;
    let mut p = Map::new();
    p.insert("approval".into(), json!(ident(map, "approval", 80, true)?));
    p.insert("tool".into(), json!(ident(map, "tool", 80, true)?));
    p.insert(
        "decision".into(),
        json!(one_of(map, "decision", &DECISIONS, "")?),
    );
    put(&mut p, "by", words(map, "by", 0, 200)?);
    put(&mut p, "reason", words(map, "reason", 0, 300)?);
    put(&mut p, "rid", rid(map, false)?);
    Ok(Value::Object(p))
}

fn feedback(body: &Value, record: &Record) -> WorkResult<Value> {
    let map = fields(body, &["target", "category", "text"])?;
    if record.feedback.len() >= MAX_OPEN_FEEDBACK {
        return Err(conflict(format!(
            "{MAX_OPEN_FEEDBACK} feedback items are still unread"
        )));
    }
    let t = target(map, true)?;
    let category = one_of(map, "category", &CATEGORIES, "")?;
    let said = words(map, "text", if category == "good" { 0 } else { 1 }, 2000)?;
    let mut p = Map::new();
    p.insert("id".into(), json!(format!("f{}", record.next_feedback + 1)));
    p.insert("target".into(), Value::Object(t));
    p.insert("category".into(), json!(category));
    put(&mut p, "text", said);
    Ok(Value::Object(p))
}

/// What a feedback item or comment is about: a turn (rid), a claim in it, a milestone or
/// an event (seq). A comment may leave it out to be about the whole ticket.
fn target(map: &Map<String, Value>, required: bool) -> WorkResult<Map<String, Value>> {
    let named = map.get("target").unwrap_or(&Value::Null);
    if !required && named.is_null() {
        return Ok(Map::new());
    }
    let target = fields(named, &["rid", "claim", "milestone", "seq"])
        .map_err(|_| invalid("target: an object of rid, claim, milestone, seq"))?;
    let mut t = Map::new();
    put(&mut t, "rid", rid(target, false)?);
    put(&mut t, "milestone", words(target, "milestone", 0, 80)?);
    for (key, max) in [("claim", 1000), ("seq", i64::MAX as u64)] {
        if let Some(n) = count(target, key, max)? {
            t.insert(key.into(), json!(n));
        }
    }
    // Absent is the whole ticket (a comment only); present, a target must name something.
    if t.is_empty() {
        return Err(invalid(
            "target: name a turn (rid), a milestone or an event (seq)",
        ));
    }
    if t.contains_key("claim") && !t.contains_key("rid") {
        return Err(invalid("target.claim: needs the turn's rid"));
    }
    Ok(t)
}

/// A person's comment on the ticket, a milestone, a turn or one event of its timeline.
fn comment(body: &Value, record: &Record) -> WorkResult<Value> {
    let map = fields(body, &["target", "text"])?;
    let t = target(map, false)?;
    let said = words(map, "text", 1, 2000)?;
    let mut p = Map::new();
    p.insert("id".into(), json!(format!("c{}", record.next_comment + 1)));
    if !t.is_empty() {
        p.insert("target".into(), Value::Object(t));
    }
    put(&mut p, "text", said);
    Ok(Value::Object(p))
}

fn consumed(body: &Value, record: &Record) -> WorkResult<Value> {
    let map = fields(body, &["ids", "rid"])?;
    let ids = list(map, "ids", 50, 20)?;
    if ids.is_empty() {
        return Err(invalid(
            "ids: 1-50 feedback, comment or answered question ids",
        ));
    }
    for id in &ids {
        let unread = record.feedback.iter().any(|f| f["id"] == json!(id))
            || record.answers.iter().any(|a| a["question"] == json!(id))
            || record.unread_comments.iter().any(|c| c["id"] == json!(id));
        if !unread {
            return Err(conflict(format!(
                "no unread feedback, comment or answer {id}"
            )));
        }
    }
    Ok(json!({"ids": ids, "rid": rid(map, true)?}))
}

// ── projection ────────────────────────────────────────────────────────────────

fn number_of(id: &Value, prefix: char) -> u64 {
    id.as_str()
        .and_then(|s| s.strip_prefix(prefix))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Text of a payload for the search index, or empty.
pub fn searchable(kind: &str, p: &Value) -> String {
    let field = |key: &str| p[key].as_str().unwrap_or_default().to_string();
    match kind {
        "question" => field("text"),
        "feedback" | "comment" => field("text"),
        "file" => field("name"),
        "answer" => {
            let value = match &p["value"] {
                Value::String(s) => s.clone(),
                _ => String::new(),
            };
            format!("{value}\n{}", field("note"))
        }
        _ => String::new(),
    }
}

/// Fold one chained payload into the projection.
pub fn apply(record: &mut Record, kind: &str, at: &str, actor: &str, p: &Value) {
    match kind {
        "turn" => {
            record.turns += 1;
            record.last_turn = json!({"rid": p["rid"], "at": at, "actor": actor});
        }
        "question" => {
            let mut q = p.clone();
            q["at"] = json!(at);
            q["by"] = json!(actor);
            record.next_question = record.next_question.max(number_of(&p["id"], 'q'));
            record.questions.push(q);
        }
        "answer" => {
            let asked = record
                .questions
                .iter()
                .find(|q| q["id"] == p["question"])
                .cloned();
            let before = record.questions.len();
            record.questions.retain(|q| q["id"] != p["question"]);
            record.answered += (before - record.questions.len()) as u64;
            if let Some(asked) = asked {
                let mut answer = json!({
                    "question": p["question"], "text": asked["text"], "value": p["value"],
                    "by": actor, "at": at,
                });
                for (key, from) in [("note", p), ("other", p), ("milestone", &asked)] {
                    if let Some(value) = from.get(key) {
                        answer[key] = value.clone();
                    }
                }
                record.answers.push(answer);
                if record.answers.len() > MAX_UNREAD_ANSWERS {
                    let extra = record.answers.len() - MAX_UNREAD_ANSWERS;
                    record.answers.drain(..extra);
                }
            }
        }
        "file" => {
            let existing = record.files.iter_mut().find(|f| f["sha256"] == p["sha256"]);
            match existing {
                Some(file) => {
                    if let (Some(file), Some(new)) = (file.as_object_mut(), p.as_object()) {
                        for (key, value) in new {
                            file.insert(key.clone(), value.clone());
                        }
                        file.insert("updated".into(), json!(at));
                    }
                }
                None => {
                    let mut file = p.clone();
                    file["at"] = json!(at);
                    file["by"] = json!(actor);
                    record.files.push(file);
                }
            }
        }
        "feedback" => {
            let mut f = p.clone();
            f["at"] = json!(at);
            f["by"] = json!(actor);
            record.next_feedback = record.next_feedback.max(number_of(&p["id"], 'f'));
            record.feedback.push(f);
        }
        "feedback_consumed" => {
            let ids = p["ids"].as_array().cloned().unwrap_or_default();
            let unread = |r: &Record| r.feedback.len() + r.answers.len() + r.unread_comments.len();
            let before = unread(record);
            record.feedback.retain(|f| !ids.contains(&f["id"]));
            record.answers.retain(|a| !ids.contains(&a["question"]));
            record.unread_comments.retain(|c| !ids.contains(&c["id"]));
            record.consumed += (before - unread(record)) as u64;
        }
        "comment" => {
            record.comments += 1;
            record.next_comment = record.next_comment.max(number_of(&p["id"], 'c'));
            let mut c = p.clone();
            c["at"] = json!(at);
            c["by"] = json!(actor);
            record.unread_comments.push(c);
            if record.unread_comments.len() > MAX_UNREAD_COMMENTS {
                let extra = record.unread_comments.len() - MAX_UNREAD_COMMENTS;
                record.unread_comments.drain(..extra);
            }
        }
        // An approval is history only: the event is the record.
        _ => {}
    }
}
