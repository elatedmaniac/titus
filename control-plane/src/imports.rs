//! Approved dataset imports: immutable plans, digest-bound approval and checkpointed,
//! resumable execution through the installed resource adapters.
//!
//! Sources are staged artifacts inside a DS session workspace that the acting principal is a
//! member of; host paths are never accepted. A plan is canonical JSON whose SHA-256 is the
//! approval key. Execution is a durable `write` operation on the destination resource that
//! re-hashes every source, re-checks the approval against the destination revision, then
//! streams records in batches. Each batch goes through the destination kind's adapter with the
//! live dispatch recheck, and a checkpoint is committed only after the sink confirmed it.
//! Record identifiers are `UUIDv5(plan_digest, row_index)`, so a resumed or repeated batch
//! upserts the same records rather than duplicating them.
use crate::{
    Command, Error, Kind, Point, Principal, Result, Store,
    execution::{Recheck, ResourceAdapter},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::{BufRead, BufReader, Read},
    sync::{Arc, Mutex},
};
use uuid::Uuid;

/// Bump when the parser's canonical record order or value coercion changes; it is folded
/// into every plan digest so record identifiers change deliberately, never silently.
pub const PARSER_VERSION: u32 = 1;
const PLAN_VERSION: u32 = 1;
/// Records a plan may cover; the pre-scan refuses larger sources.
const MAX_RECORDS: u64 = 1_000_000;
const MAX_FIELD_BYTES: usize = 64 * 1024;
const MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_COLUMNS: usize = 256;
const MAX_SOURCES: usize = 16;
const MAX_SOURCE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Rejected-record samples retained with the result.
const REJECTED_SAMPLES: usize = 50;
const GRAPH_BATCH: usize = 200;
const DATABASE_PARAMETERS: usize = 2000;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Csv,
    Jsonl,
    Parquet,
}
impl Format {
    pub fn from_name(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".csv") {
            Some(Self::Csv)
        } else if lower.ends_with(".jsonl") || lower.ends_with(".ndjson") {
            Some(Self::Jsonl)
        } else if lower.ends_with(".parquet") {
            Some(Self::Parquet)
        } else {
            None
        }
    }
}
/// A staged artifact reference: resolved through session membership, never a path.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    pub session: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<Format>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredSource {
    pub session: String,
    pub name: String,
    pub format: Format,
    pub sha256: String,
    pub bytes: u64,
    pub records: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnMap {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source: String,
    #[serde(default)]
    pub nullable: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseTarget {
    pub table: String,
    pub columns: Vec<ColumnMap>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeMap {
    pub label: String,
    /// Source column whose value identifies the node (MERGE key).
    pub key: String,
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub label: String,
    /// Source column holding the endpoint node's key value.
    pub source: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationshipMap {
    #[serde(rename = "type")]
    pub kind: String,
    pub from: Endpoint,
    pub to: Endpoint,
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphTarget {
    pub nodes: Vec<NodeMap>,
    #[serde(default)]
    pub relationships: Vec<RelationshipMap>,
}
/// Vectors must be pre-computed in the source: embedding runs outside this process.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionTarget {
    pub vector: String,
    #[serde(default)]
    pub payload: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Database(DatabaseTarget),
    Graph(GraphTarget),
    Collection(CollectionTarget),
}
impl Target {
    fn kind(&self) -> Kind {
        match self {
            Self::Database(_) => Kind::Database,
            Self::Graph(_) => Kind::Graph,
            Self::Collection(_) => Kind::Collection,
        }
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validation {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<u64>,
    /// Rejected records beyond this count fail the import instead of completing with gaps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rejected: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRequest {
    pub destination: String,
    pub sources: Vec<SourceRef>,
    pub target: Target,
    #[serde(default)]
    pub validation: Validation,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub id: String,
    pub kind: Kind,
    pub revision: i64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub records: u64,
    pub batch_size: u64,
    pub batches: u64,
}
/// The immutable plan; its canonical JSON digest binds approval and record identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub plan_version: u32,
    pub parser_version: u32,
    pub destination: Destination,
    pub sources: Vec<StoredSource>,
    pub target: Target,
    pub validation: Validation,
    pub expected: Expected,
    pub created_by: String,
}

/// Canonical JSON: keys sorted at every level, no insignificant whitespace.
pub fn canonical(value: &Value) -> String {
    fn sort(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let sorted: BTreeMap<_, _> =
                    map.iter().map(|(k, v)| (k.clone(), sort(v))).collect();
                Value::Object(sorted.into_iter().collect())
            }
            Value::Array(items) => Value::Array(items.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort(value)).unwrap_or_default()
}
pub fn digest(canonical: &str) -> String {
    format!("{:x}", Sha256::digest(canonical.as_bytes()))
}
/// Deterministic record identity: the plan digest is the namespace, the row ordinal the name.
pub fn record_id(plan_digest: &str, index: u64) -> Uuid {
    let namespace = Uuid::new_v5(&Uuid::NAMESPACE_OID, plan_digest.as_bytes());
    Uuid::new_v5(&namespace, index.to_string().as_bytes())
}
fn identifier(value: &str) -> Result<&str> {
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        || value.starts_with("pg_")
        || value.starts_with("lo_")
    {
        return Err(Error::Invalid);
    }
    Ok(value)
}
fn column_name(value: &str) -> Result<&str> {
    if value.is_empty() || value.len() > 256 || value.contains('\0') {
        return Err(Error::Invalid);
    }
    Ok(value)
}

// ── Sources ──────────────────────────────────────────────────────────────────

/// Resolves a staged artifact for the acting principal; implementations own membership checks.
pub trait Sources: Send + Sync {
    fn open(&self, principal: &Principal, source: &SourceRef) -> Result<File>;
}
/// Production resolver: session membership in the DS supervisor's registry, the principal's
/// storage alias from the identity database, and descriptor-relative workspace access.
pub struct SessionSources {
    sessions: crate::identity_database::IdentityDatabase,
    identity: crate::identity_database::IdentityDatabase,
    files: crate::session_files::SessionFiles,
}
impl SessionSources {
    pub fn from_environment() -> Result<Self> {
        let state = std::path::PathBuf::from(
            std::env::var("DS_STATE_DIR").unwrap_or_else(|_| "/state".into()),
        );
        let workspace = std::path::PathBuf::from(
            std::env::var("DS_WORKSPACE_DIR").unwrap_or_else(|_| "/workspace".into()),
        );
        let identity = std::path::PathBuf::from(
            std::env::var("LINK_DATA_DIR").unwrap_or_else(|_| "/data/link".into()),
        )
        .join("bindings.sqlite");
        Ok(Self {
            sessions: crate::identity_database::IdentityDatabase::open(
                state.join("sessions.sqlite3"),
            )?,
            identity: crate::identity_database::IdentityDatabase::open(identity)?,
            files: crate::session_files::SessionFiles::open(workspace)?,
        })
    }
}
impl Sources for SessionSources {
    fn open(&self, principal: &Principal, source: &SourceRef) -> Result<File> {
        if !crate::session_files::valid_session(&source.session) {
            return Err(Error::Invalid);
        }
        let alias: String = self
            .identity
            .lock()?
            .query_row(
                "SELECT storage_alias FROM stable_principal WHERE id=?",
                [principal.id.to_string()],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::Denied)?;
        let (owner, members): (String, String) = self
            .sessions
            .lock()?
            .query_row(
                "SELECT owner,members FROM sessions WHERE id=?",
                [&source.session],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(Error::Denied)?;
        let members: Vec<String> =
            serde_json::from_str(&members).map_err(|_| Error::Unavailable)?;
        if !members.iter().any(|m| m == &alias) {
            return Err(Error::Denied);
        }
        let dir = self.files.session(&owner, &source.session, false)?;
        crate::session_files::regular(&dir, &source.name)
    }
}

// ── Records ──────────────────────────────────────────────────────────────────

pub type Record = Map<String, Value>;
type RecordStream = Box<dyn Iterator<Item = Result<Record>> + Send>;

fn csv_records(file: File) -> Result<RecordStream> {
    let mut reader = csv::ReaderBuilder::new()
        .buffer_capacity(MAX_LINE_BYTES)
        .flexible(false)
        .from_reader(BufReader::new(file));
    let headers: Vec<String> = reader
        .headers()
        .map_err(|_| Error::Invalid)?
        .iter()
        .map(str::to_owned)
        .collect();
    if headers.is_empty()
        || headers.len() > MAX_COLUMNS
        || headers.iter().any(|h| column_name(h).is_err())
    {
        return Err(Error::Invalid);
    }
    let mut unique = std::collections::HashSet::new();
    if !headers.iter().all(|h| unique.insert(h)) {
        return Err(Error::Invalid);
    }
    Ok(Box::new(reader.into_records().map(move |row| {
        let row = row.map_err(|_| Error::Invalid)?;
        let mut record = Map::new();
        for (header, field) in headers.iter().zip(row.iter()) {
            if field.len() > MAX_FIELD_BYTES {
                return Err(Error::Invalid);
            }
            record.insert(header.clone(), Value::String(field.to_owned()));
        }
        Ok(record)
    })))
}
fn jsonl_records(file: File) -> Result<RecordStream> {
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    Ok(Box::new(std::iter::from_fn(move || {
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader
                .by_ref()
                .take(MAX_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut line)
            {
                Ok(0) => return None,
                Ok(_) => (),
                Err(_) => return Some(Err(Error::Invalid)),
            }
            if line.len() > MAX_LINE_BYTES {
                return Some(Err(Error::Invalid));
            }
            let text = String::from_utf8(std::mem::take(&mut line));
            let Ok(text) = text else {
                return Some(Err(Error::Invalid));
            };
            if text.trim().is_empty() {
                continue;
            }
            return Some(match serde_json::from_str::<Value>(&text) {
                Ok(Value::Object(record))
                    if record.len() <= MAX_COLUMNS
                        && record.keys().all(|k| column_name(k).is_ok()) =>
                {
                    Ok(record)
                }
                _ => Err(Error::Invalid),
            });
        }
    })))
}
#[cfg(feature = "parquet-imports")]
fn parquet_records(file: File) -> Result<RecordStream> {
    use arrow_array::Array;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .map_err(|_| Error::Invalid)?
        .with_batch_size(1024)
        .build()
        .map_err(|_| Error::Invalid)?;
    fn cell(column: &dyn Array, row: usize) -> Result<Value> {
        use arrow_array::cast::AsArray;
        use arrow_schema::DataType;
        if column.is_null(row) {
            return Ok(Value::Null);
        }
        Ok(match column.data_type() {
            DataType::Utf8 => json!(column.as_string::<i32>().value(row)),
            DataType::LargeUtf8 => json!(column.as_string::<i64>().value(row)),
            DataType::Boolean => json!(column.as_boolean().value(row)),
            DataType::Int8 => json!(
                column
                    .as_primitive::<arrow_array::types::Int8Type>()
                    .value(row)
            ),
            DataType::Int16 => json!(
                column
                    .as_primitive::<arrow_array::types::Int16Type>()
                    .value(row)
            ),
            DataType::Int32 => json!(
                column
                    .as_primitive::<arrow_array::types::Int32Type>()
                    .value(row)
            ),
            DataType::Int64 => json!(
                column
                    .as_primitive::<arrow_array::types::Int64Type>()
                    .value(row)
            ),
            DataType::UInt8 => json!(
                column
                    .as_primitive::<arrow_array::types::UInt8Type>()
                    .value(row)
            ),
            DataType::UInt16 => json!(
                column
                    .as_primitive::<arrow_array::types::UInt16Type>()
                    .value(row)
            ),
            DataType::UInt32 => json!(
                column
                    .as_primitive::<arrow_array::types::UInt32Type>()
                    .value(row)
            ),
            DataType::UInt64 => json!(
                column
                    .as_primitive::<arrow_array::types::UInt64Type>()
                    .value(row)
            ),
            DataType::Float32 => json!(
                column
                    .as_primitive::<arrow_array::types::Float32Type>()
                    .value(row)
            ),
            DataType::Float64 => json!(
                column
                    .as_primitive::<arrow_array::types::Float64Type>()
                    .value(row)
            ),
            DataType::List(_) => {
                let list = column.as_list::<i32>();
                let inner = list.value(row);
                let mut items = Vec::with_capacity(inner.len());
                for i in 0..inner.len() {
                    items.push(cell(inner.as_ref(), i)?);
                }
                Value::Array(items)
            }
            _ => return Err(Error::Invalid),
        })
    }
    Ok(Box::new(reader.flat_map(|batch| -> Vec<Result<Record>> {
        let Ok(batch) = batch else {
            return vec![Err(Error::Invalid)];
        };
        let schema = batch.schema();
        if schema.fields().len() > MAX_COLUMNS
            || schema
                .fields()
                .iter()
                .any(|f| column_name(f.name()).is_err())
        {
            return vec![Err(Error::Invalid)];
        }
        (0..batch.num_rows())
            .map(|row| {
                let mut record = Map::new();
                for (field, column) in schema.fields().iter().zip(batch.columns()) {
                    record.insert(field.name().clone(), cell(column.as_ref(), row)?);
                }
                Ok(record)
            })
            .collect()
    })))
}
#[cfg(not(feature = "parquet-imports"))]
fn parquet_records(_: File) -> Result<RecordStream> {
    // Built without the `parquet-imports` feature: refused at plan time, never silently empty.
    Err(Error::Invalid)
}
pub fn records(format: Format, file: File) -> Result<RecordStream> {
    match format {
        Format::Csv => csv_records(file),
        Format::Jsonl => jsonl_records(file),
        Format::Parquet => parquet_records(file),
    }
}
fn hash_file(mut file: &File) -> Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buffer).map_err(|_| Error::Unavailable)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_SOURCE_BYTES {
            return Err(Error::Invalid);
        }
        hasher.update(&buffer[..n]);
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

// ── Validation and batch compilation ────────────────────────────────────────

/// A record refused by the plan's validation rules; the row is skipped, never written.
#[derive(Clone, Debug, Serialize)]
pub struct Rejection {
    pub index: u64,
    pub reason: &'static str,
}
fn text_value(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
fn vector_value(value: &Value) -> Option<Vec<f32>> {
    let items: Vec<Value> = match value {
        Value::Array(items) => items.clone(),
        Value::String(text) => serde_json::from_str::<Vec<Value>>(text).ok()?,
        _ => return None,
    };
    if items.is_empty() || items.len() > 4096 {
        return None;
    }
    items
        .iter()
        // An embedding is stored as f32: the narrowing is the point, and a value too large
        // for f32 becomes infinite and is refused by the filter.
        .map(|v| {
            #[allow(clippy::cast_possible_truncation)]
            v.as_f64().map(|f| f as f32).filter(|f| f.is_finite())
        })
        .collect()
}
fn coerce(kind: &str, value: &Value) -> Option<Value> {
    if value.is_null() {
        return Some(Value::Null);
    }
    let text = text_value(value);
    Some(match kind {
        "text" => Value::String(text?),
        "integer" | "bigint" => match value {
            Value::Number(n) if n.is_i64() => value.clone(),
            Value::String(s) => Value::Number(s.trim().parse::<i64>().ok()?.into()),
            _ => return None,
        },
        "double" | "numeric" => match value {
            Value::Number(_) => value.clone(),
            Value::String(s) => {
                let parsed: f64 = s.trim().parse().ok()?;
                if !parsed.is_finite() {
                    return None;
                }
                Value::String(s.trim().to_owned())
            }
            _ => return None,
        },
        "boolean" => match value {
            Value::Bool(_) => value.clone(),
            Value::String(s) => Value::Bool(match s.trim().to_ascii_lowercase().as_str() {
                "true" | "t" | "1" | "yes" => true,
                "false" | "f" | "0" | "no" => false,
                _ => return None,
            }),
            _ => return None,
        },
        "uuid" => Value::String(Uuid::parse_str(text?.trim()).ok()?.to_string()),
        "timestamptz" | "date" => Value::String(text?.trim().to_owned()),
        "jsonb" => match value {
            Value::String(s) => Value::String(s.clone()),
            other => Value::String(other.to_string()),
        },
        _ => return None,
    })
}
/// Which source columns the target reads; every one must be present in the data.
fn needed_columns(target: &Target) -> Vec<String> {
    let mut columns = Vec::new();
    match target {
        Target::Database(t) => columns.extend(t.columns.iter().map(|c| c.source.clone())),
        Target::Graph(t) => {
            for node in &t.nodes {
                columns.push(node.key.clone());
                columns.extend(node.properties.values().cloned());
            }
            for rel in &t.relationships {
                columns.push(rel.from.source.clone());
                columns.push(rel.to.source.clone());
                columns.extend(rel.properties.values().cloned());
            }
        }
        Target::Collection(t) => {
            columns.push(t.vector.clone());
            columns.extend(t.payload.values().cloned());
        }
    }
    columns
}
fn validate_target(target: &Target) -> Result<()> {
    match target {
        Target::Database(t) => {
            identifier(&t.table)?;
            if t.columns.is_empty() || t.columns.len() > 126 {
                return Err(Error::Invalid);
            }
            let mut names = std::collections::HashSet::new();
            for c in &t.columns {
                identifier(&c.name)?;
                column_name(&c.source)?;
                if ["record_id", "provenance_plan"].contains(&c.name.as_str())
                    || !names.insert(c.name.as_str())
                    || !crate::postgres_provisioner::type_allowed(&c.kind)
                {
                    return Err(Error::Invalid);
                }
            }
            // The generated statement must pass the adapter's SQL gate before approval.
            crate::postgres_provisioner::gate(&insert_statement(t, 1), &["insert"], &[])?;
        }
        Target::Graph(t) => {
            if t.nodes.is_empty() || t.nodes.len() > 16 || t.relationships.len() > 16 {
                return Err(Error::Invalid);
            }
            for node in &t.nodes {
                identifier(&node.label)?;
                column_name(&node.key)?;
                if node.properties.len() > 64 {
                    return Err(Error::Invalid);
                }
                for (property, source) in &node.properties {
                    identifier(property)?;
                    column_name(source)?;
                    if property == "key" || property == "_provenance_plan" {
                        return Err(Error::Invalid);
                    }
                }
            }
            for rel in &t.relationships {
                identifier(&rel.kind)?;
                for endpoint in [&rel.from, &rel.to] {
                    identifier(&endpoint.label)?;
                    column_name(&endpoint.source)?;
                    if !t.nodes.iter().any(|n| n.label == endpoint.label) {
                        return Err(Error::Invalid);
                    }
                }
                if rel.properties.len() > 64 {
                    return Err(Error::Invalid);
                }
                for (property, source) in &rel.properties {
                    identifier(property)?;
                    column_name(source)?;
                }
            }
        }
        Target::Collection(t) => {
            column_name(&t.vector)?;
            if t.payload.len() > 64 {
                return Err(Error::Invalid);
            }
            for (field, source) in &t.payload {
                identifier(field)?;
                column_name(source)?;
                if field.starts_with('_') {
                    return Err(Error::Invalid);
                }
            }
        }
    }
    Ok(())
}
fn insert_statement(target: &DatabaseTarget, rows: usize) -> String {
    let mut columns = vec!["\"record_id\"".to_owned(), "\"provenance_plan\"".to_owned()];
    columns.extend(target.columns.iter().map(|c| format!("\"{}\"", c.name)));
    let width = columns.len();
    let values: Vec<String> = (0..rows)
        .map(|row| {
            let slots: Vec<String> = (0..width)
                .map(|col| format!("${}", row * width + col + 1))
                .collect();
            format!("({})", slots.join(","))
        })
        .collect();
    format!(
        "INSERT INTO \"{}\" ({}) VALUES {} ON CONFLICT (\"record_id\") DO NOTHING",
        target.table,
        columns.join(","),
        values.join(",")
    )
}
pub fn batch_size(target: &Target) -> usize {
    match target {
        Target::Collection(_) => crate::UPSERT_BATCH,
        Target::Graph(_) => GRAPH_BATCH,
        Target::Database(t) => (DATABASE_PARAMETERS / (t.columns.len() + 2)).clamp(1, 200),
    }
}
/// Compile one batch into adapter commands, separating records the rules reject.
pub fn compile_batch(
    plan: &Plan,
    plan_id: &str,
    plan_digest: &str,
    batch: &[(u64, Record)],
) -> Result<(Vec<Command>, Vec<Rejection>)> {
    let mut rejected = Vec::new();
    let mut accepted: Vec<(u64, &Record)> = Vec::new();
    'records: for (index, record) in batch {
        for column in plan
            .validation
            .required
            .iter()
            .chain(needed_columns(&plan.target).iter())
        {
            if record.get(column).is_none_or(Value::is_null)
                && !matches!(&plan.target, Target::Database(t) if t.columns.iter().any(|c| &c.source == column && c.nullable))
            {
                rejected.push(Rejection {
                    index: *index,
                    reason: "missing_required_column",
                });
                continue 'records;
            }
        }
        accepted.push((*index, record));
    }
    let commands = match &plan.target {
        Target::Collection(t) => {
            let mut points = Vec::new();
            for (index, record) in accepted {
                let Some(vector) = vector_value(&record[&t.vector]) else {
                    rejected.push(Rejection {
                        index,
                        reason: "invalid_vector",
                    });
                    continue;
                };
                let mut payload = Map::new();
                for (field, source) in &t.payload {
                    payload.insert(
                        field.clone(),
                        record.get(source).cloned().unwrap_or(Value::Null),
                    );
                }
                payload.insert("_provenance_plan".into(), json!(plan_id));
                payload.insert("_record".into(), json!(index));
                points.push(Point {
                    id: record_id(plan_digest, index).to_string(),
                    vector,
                    payload: Value::Object(payload),
                });
            }
            if points.is_empty() {
                vec![]
            } else {
                vec![Command::CollectionUpsert { points }]
            }
        }
        Target::Database(t) => {
            let mut parameters = Vec::new();
            let mut rows = 0;
            'rows: for (index, record) in accepted {
                let mut row = vec![
                    json!(record_id(plan_digest, index).to_string()),
                    json!(plan_id),
                ];
                for column in &t.columns {
                    let value = record.get(&column.source).unwrap_or(&Value::Null);
                    match coerce(&column.kind, value) {
                        Some(Value::Null) if !column.nullable => {
                            rejected.push(Rejection {
                                index,
                                reason: "null_in_required_column",
                            });
                            continue 'rows;
                        }
                        Some(v) => row.push(v),
                        None => {
                            rejected.push(Rejection {
                                index,
                                reason: "type_coercion_failed",
                            });
                            continue 'rows;
                        }
                    }
                }
                parameters.extend(row);
                rows += 1;
            }
            if rows == 0 {
                vec![]
            } else {
                vec![Command::DatabaseMutate {
                    sql: insert_statement(t, rows),
                    parameters: Value::Array(parameters),
                }]
            }
        }
        Target::Graph(t) => {
            let mut commands = Vec::new();
            let mut usable: Vec<(u64, &Record)> = Vec::new();
            'rows: for (index, record) in accepted {
                for node in &t.nodes {
                    if text_value(&record[&node.key]).is_none() {
                        rejected.push(Rejection {
                            index,
                            reason: "invalid_node_key",
                        });
                        continue 'rows;
                    }
                }
                for rel in &t.relationships {
                    if text_value(&record[&rel.from.source]).is_none()
                        || text_value(&record[&rel.to.source]).is_none()
                    {
                        rejected.push(Rejection {
                            index,
                            reason: "invalid_relationship_key",
                        });
                        continue 'rows;
                    }
                }
                usable.push((index, record));
            }
            if !usable.is_empty() {
                for node in &t.nodes {
                    let rows: Vec<Value> = usable
                        .iter()
                        .map(|(index, record)| {
                            let props: Map<String, Value> = node
                                .properties
                                .iter()
                                .map(|(p, s)| (p.clone(), record.get(s).cloned().unwrap_or(Value::Null)))
                                .collect();
                            json!({"key":text_value(&record[&node.key]),"props":props,"record":record_id(plan_digest,*index).to_string()})
                        })
                        .collect();
                    commands.push(Command::GraphMutate {
                        cypher: format!(
                            "UNWIND $rows AS row MERGE (n:{} {{key: row.key}}) SET n += row.props SET n._provenance_plan = $plan, n._record = row.record RETURN count(n) AS merged",
                            node.label
                        ),
                        parameters: json!({"rows":rows,"plan":plan_id}),
                    });
                }
                for rel in &t.relationships {
                    let rows: Vec<Value> = usable
                        .iter()
                        .map(|(_, record)| {
                            let props: Map<String, Value> = rel
                                .properties
                                .iter()
                                .map(|(p, s)| (p.clone(), record.get(s).cloned().unwrap_or(Value::Null)))
                                .collect();
                            json!({"from":text_value(&record[&rel.from.source]),"to":text_value(&record[&rel.to.source]),"props":props})
                        })
                        .collect();
                    commands.push(Command::GraphMutate {
                        cypher: format!(
                            "UNWIND $rows AS row MATCH (a:{} {{key: row.from}}) MATCH (b:{} {{key: row.to}}) MERGE (a)-[r:{}]->(b) SET r += row.props SET r._provenance_plan = $plan RETURN count(r) AS merged",
                            rel.from.label, rel.to.label, rel.kind
                        ),
                        parameters: json!({"rows":rows,"plan":plan_id}),
                    });
                }
            }
            commands
        }
    };
    Ok((commands, rejected))
}
/// Effect counts recorded per batch: rows for databases, nodes/edges for graphs, points for
/// collections. Counts are what the sink confirmed, not what the source held.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Counts {
    pub records_read: u64,
    pub rows: u64,
    pub nodes: u64,
    pub edges: u64,
    pub points: u64,
    pub rejected: u64,
}
fn tally(counts: &mut Counts, command: &Command, result: &Value) {
    match command {
        Command::CollectionUpsert { points } => {
            counts.points += result["upserted"].as_u64().unwrap_or(points.len() as u64)
        }
        Command::DatabaseMutate { .. } => {
            counts.rows += result["rows_affected"].as_u64().unwrap_or(0)
        }
        Command::GraphMutate { cypher, .. } => {
            let merged = result["rows"][0]["merged"]
                .as_u64()
                .or_else(|| {
                    result["rows"][0]["merged"]
                        .as_i64()
                        .and_then(|v| u64::try_from(v).ok())
                })
                .unwrap_or(0);
            if cypher.contains("MERGE (a)-[") {
                counts.edges += merged;
            } else {
                counts.nodes += merged;
            }
        }
        _ => (),
    }
}

// ── Durable plan records ─────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize)]
pub struct Checkpoint {
    pub operation: String,
    pub batch: u64,
    pub records_done: u64,
    pub last_record: Option<String>,
    pub counts: Counts,
    pub rejected_samples: Vec<Rejection>,
}
impl Store {
    pub(crate) fn imports_schema(db: &rusqlite::Connection) -> rusqlite::Result<()> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS import_plans(id TEXT PRIMARY KEY,destination TEXT NOT NULL REFERENCES resources(id),kind TEXT NOT NULL,created_by TEXT NOT NULL,created INTEGER NOT NULL,digest TEXT NOT NULL,plan TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS import_approvals(plan TEXT PRIMARY KEY REFERENCES import_plans(id),approver TEXT NOT NULL,approved INTEGER NOT NULL,digest TEXT NOT NULL,destination_revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS import_runs(operation TEXT PRIMARY KEY REFERENCES operations(id),plan TEXT NOT NULL REFERENCES import_plans(id),started INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS import_checkpoints(plan TEXT PRIMARY KEY REFERENCES import_plans(id),operation TEXT NOT NULL,batch INTEGER NOT NULL,records_done INTEGER NOT NULL,last_record TEXT,counts TEXT NOT NULL,rejected_samples TEXT NOT NULL,updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS import_results(plan TEXT PRIMARY KEY REFERENCES import_plans(id),operation TEXT NOT NULL,state TEXT NOT NULL,counts TEXT NOT NULL,rejected_samples TEXT NOT NULL,provenance TEXT NOT NULL,finished INTEGER NOT NULL);",
        )
    }
    fn plan_row(&self, id: Uuid) -> Result<(Plan, String, String, String)> {
        self.db
            .query_row(
                "SELECT plan,digest,destination,created_by FROM import_plans WHERE id=?",
                [id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
            .map(|(plan, digest, destination, created_by)| {
                Ok((
                    serde_json::from_str(&plan).map_err(|_| Error::Unavailable)?,
                    digest,
                    destination,
                    created_by,
                ))
            })
            .unwrap_or(Err(Error::Missing))
    }
    /// Store an immutable plan for a destination the principal may write.
    pub fn import_plan_create(&mut self, p: &Principal, plan: &Plan) -> Result<(Uuid, String)> {
        self.atomic(|store| {
            let destination =
                Uuid::parse_str(&plan.destination.id).map_err(|_| Error::Invalid)?;
            let resource = store.get(p, destination)?;
            if !store.allowed(p, &resource, "write")? {
                store.audit(p, &resource.id, "import.plan", "denied")?;
                return Err(Error::Denied);
            }
            if resource.kind != plan.destination.kind
                || resource.revision != plan.destination.revision
                || resource.state != "ready"
                || resource.protected
            {
                return Err(Error::Conflict);
            }
            let text = canonical(&serde_json::to_value(plan).map_err(|_| Error::Invalid)?);
            if text.len() > crate::ARGUMENT_LIMIT {
                return Err(Error::Invalid);
            }
            let digest = digest(&text);
            let id = Uuid::new_v4();
            store.db.execute(
                "INSERT INTO import_plans(id,destination,kind,created_by,created,digest,plan) VALUES (?,?,?,?,?,?,?)",
                params![
                    id.to_string(),
                    resource.id,
                    crate::encoded(&resource.kind)?,
                    p.id.to_string(),
                    crate::now(),
                    digest,
                    text
                ],
            )?;
            store.audit(p, &resource.id, "import.plan", "created")?;
            Ok((id, digest))
        })
    }
    /// Approval binds the exact plan digest to the destination's current revision.
    pub fn import_plan_approve(
        &mut self,
        p: &Principal,
        id: Uuid,
        digest: &str,
        revision: i64,
    ) -> Result<Value> {
        self.atomic(|store| {
            let (plan, stored, destination, _) = store.plan_row(id)?;
            let resource = store.get(p, Uuid::parse_str(&destination).map_err(|_| Error::Unavailable)?)?;
            if !store.allowed(p, &resource, "write")? {
                store.audit(p, &resource.id, "import.approve", "denied")?;
                return Err(Error::Denied);
            }
            // The plan records the revision it was built against; approval binds the digest to
            // the destination's *current* revision, so a reconciled or re-shared destination
            // needs a fresh approval of the same plan rather than a new plan (which would
            // change every record identifier).
            let _ = plan.destination.revision;
            if stored != digest || resource.revision != revision || resource.state != "ready" {
                store.audit(p, &resource.id, "import.approve", "mismatch")?;
                return Err(Error::Conflict);
            }
            if store.import_completed(id)? {
                return Err(Error::Conflict);
            }
            store.db.execute(
                "INSERT INTO import_approvals(plan,approver,approved,digest,destination_revision) VALUES (?,?,?,?,?) ON CONFLICT(plan) DO UPDATE SET approver=excluded.approver,approved=excluded.approved,digest=excluded.digest,destination_revision=excluded.destination_revision",
                params![id.to_string(), p.id.to_string(), crate::now(), digest, revision],
            )?;
            store.audit(p, &resource.id, "import.approve", "approved")?;
            store.import_status(p, id)
        })
    }
    /// Destination of a plan, for scope checks before any content is returned.
    pub fn import_destination(&self, id: Uuid) -> Result<String> {
        self.db
            .query_row(
                "SELECT destination FROM import_plans WHERE id=?",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::Missing)
    }
    pub fn import_latest_operation(&self, id: Uuid) -> Result<Option<Uuid>> {
        self.db
            .query_row(
                "SELECT operation FROM import_runs WHERE plan=? ORDER BY started DESC, rowid DESC LIMIT 1",
                [id.to_string()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|op| Uuid::parse_str(&op).map_err(|_| Error::Unavailable))
            .transpose()
    }
    fn import_completed(&self, id: Uuid) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM import_results WHERE plan=? AND state IN ('completed','completed_with_rejections'))",
            [id.to_string()],
            |r| r.get(0),
        )?)
    }
    /// Submit execution as a durable `write` operation on the destination; the executor routes
    /// `import_execute` to the import engine.
    pub fn import_plan_execute(
        &mut self,
        authorization: &crate::api::Authorization,
        id: Uuid,
        key: Uuid,
    ) -> Result<crate::Operation> {
        let p = &authorization.principal;
        let (_plan, digest, destination, _) = self.plan_row(id)?;
        let destination = Uuid::parse_str(&destination).map_err(|_| Error::Unavailable)?;
        authorization.resource("import.execute", destination)?;
        let approval: Option<(String, i64)> = self
            .db
            .query_row(
                "SELECT digest,destination_revision FROM import_approvals WHERE plan=?",
                [id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let resource = self.get(p, destination)?;
        match approval {
            Some((approved, revision)) if approved == digest && revision == resource.revision => {}
            _ => return Err(Error::Conflict),
        }
        if self.import_completed(id)? {
            return Err(Error::Conflict);
        }
        let running: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM import_runs r JOIN operations o ON o.id=r.operation WHERE r.plan=? AND o.state IN ('requested','running','cancel_requested'))",
            [id.to_string()],
            |r| r.get(0),
        )?;
        if running {
            return Err(Error::Conflict);
        }
        let command = Command::ImportExecute {
            plan: id.to_string(),
        };
        let operation = self.submit_authorized(authorization, destination, key, command)?;
        self.db.execute(
            "INSERT INTO import_runs(operation,plan,started) VALUES (?,?,?) ON CONFLICT(operation) DO NOTHING",
            params![operation.id, id.to_string(), crate::now()],
        )?;
        Ok(operation)
    }
    /// Every plan whose destination is `destination`, newest first, as `import_status`
    /// renders them; plans the principal may not inspect are left out, not refused.
    pub fn import_plans(&self, p: &Principal, destination: Uuid) -> Result<Vec<Value>> {
        let ids: Vec<String> = self
            .db
            .prepare("SELECT id FROM import_plans WHERE destination=? ORDER BY created DESC, rowid DESC LIMIT 50")?
            .query_map([destination.to_string()], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut out = Vec::new();
        for id in ids {
            let id = Uuid::parse_str(&id).map_err(|_| Error::Unavailable)?;
            match self.import_status(p, id) {
                Ok(status) => out.push(status),
                Err(Error::Missing | Error::Denied) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(out)
    }
    pub fn import_status(&self, p: &Principal, id: Uuid) -> Result<Value> {
        let (plan, digest, destination, created_by) = self.plan_row(id)?;
        let resource = self.get(
            p,
            Uuid::parse_str(&destination).map_err(|_| Error::Unavailable)?,
        )?;
        if !self.allowed(p, &resource, "inspect")? {
            return Err(Error::Missing);
        }
        let approval = self
            .db
            .query_row(
                "SELECT approver,approved,digest,destination_revision FROM import_approvals WHERE plan=?",
                [id.to_string()],
                |r| Ok(json!({"approver":r.get::<_,String>(0)?,"approved_at":r.get::<_,i64>(1)?,"digest":r.get::<_,String>(2)?,"destination_revision":r.get::<_,i64>(3)?})),
            )
            .optional()?;
        let operation = self
            .db
            .query_row(
                "SELECT operation FROM import_runs WHERE plan=? ORDER BY started DESC, rowid DESC LIMIT 1",
                [id.to_string()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|op| self.raw_operation(Uuid::parse_str(&op).map_err(|_| Error::Unavailable)?))
            .transpose()?;
        let checkpoint = self.import_checkpoint(id)?;
        let result = self
            .db
            .query_row(
                "SELECT operation,state,counts,rejected_samples,provenance,finished FROM import_results WHERE plan=?",
                [id.to_string()],
                |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,i64>(5)?)),
            )
            .optional()?
            .map(|(operation, state, counts, samples, provenance, finished)| -> Result<Value> {
                Ok(json!({"operation":operation,"state":state,"counts":serde_json::from_str::<Value>(&counts).map_err(|_|Error::Unavailable)?,"rejected_samples":serde_json::from_str::<Value>(&samples).map_err(|_|Error::Unavailable)?,"provenance":serde_json::from_str::<Value>(&provenance).map_err(|_|Error::Unavailable)?,"finished_at":finished}))
            })
            .transpose()?;
        let state = match (&result, &operation, &approval) {
            // A newer execution supersedes a recorded terminal result while it is in flight.
            (Some(result), Some(op), _)
                if result["operation"] != op.id
                    && ["requested", "running", "cancel_requested"]
                        .contains(&op.state.as_str()) =>
            {
                "running".into()
            }
            (Some(result), _, _) => result["state"].as_str().unwrap_or("unknown").to_owned(),
            (None, Some(op), _)
                if ["requested", "running", "cancel_requested"].contains(&op.state.as_str()) =>
            {
                "running".into()
            }
            (None, Some(op), _) => format!("operation_{}", op.state),
            (None, None, Some(_)) => "approved".into(),
            (None, None, None) => "planned".into(),
        };
        Ok(json!({
            "id": id.to_string(),
            "state": state,
            "digest": digest,
            "created_by": created_by,
            "destination": {"id": resource.id, "kind": resource.kind, "revision": resource.revision, "state": resource.state},
            "plan": plan,
            "approval": approval,
            "operation": operation,
            "checkpoint": checkpoint,
            "result": result,
        }))
    }
    pub fn import_checkpoint(&self, id: Uuid) -> Result<Option<Checkpoint>> {
        self.db
            .query_row(
                "SELECT operation,batch,records_done,last_record,counts,rejected_samples FROM import_checkpoints WHERE plan=?",
                [id.to_string()],
                |r| Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?)),
            )
            .optional()?
            .map(|(operation, batch, records_done, last_record, counts, samples)| {
                Ok(Checkpoint {
                    operation,
                    batch: crate::safe::u64_of(batch),
                    records_done: crate::safe::u64_of(records_done),
                    last_record,
                    counts: serde_json::from_str(&counts).map_err(|_| Error::Unavailable)?,
                    rejected_samples: serde_json::from_str::<Vec<Value>>(&samples)
                        .map_err(|_| Error::Unavailable)?
                        .into_iter()
                        .filter_map(|v| {
                            Some(Rejection {
                                index: v["index"].as_u64()?,
                                reason: match v["reason"].as_str()? {
                                    "missing_required_column" => "missing_required_column",
                                    "invalid_vector" => "invalid_vector",
                                    "null_in_required_column" => "null_in_required_column",
                                    "type_coercion_failed" => "type_coercion_failed",
                                    "invalid_node_key" => "invalid_node_key",
                                    "invalid_relationship_key" => "invalid_relationship_key",
                                    _ => "rejected",
                                },
                            })
                        })
                        .collect(),
                })
            })
            .transpose()
    }
    fn import_checkpoint_write(&mut self, id: Uuid, checkpoint: &Checkpoint) -> Result<()> {
        self.atomic(|store| {
            store.db.execute(
                "INSERT INTO import_checkpoints(plan,operation,batch,records_done,last_record,counts,rejected_samples,updated) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(plan) DO UPDATE SET operation=excluded.operation,batch=excluded.batch,records_done=excluded.records_done,last_record=excluded.last_record,counts=excluded.counts,rejected_samples=excluded.rejected_samples,updated=excluded.updated",
                params![
                    id.to_string(),
                    checkpoint.operation,
                    crate::safe::i64_of(checkpoint.batch),
                    crate::safe::i64_of(checkpoint.records_done),
                    checkpoint.last_record,
                    crate::encoded(&checkpoint.counts)?,
                    crate::encoded(&checkpoint.rejected_samples)?,
                    crate::now()
                ],
            )?;
            Ok(())
        })
    }
    fn import_result_write(
        &mut self,
        id: Uuid,
        operation: Uuid,
        state: &str,
        counts: &Counts,
        samples: &[Rejection],
        provenance: &Value,
    ) -> Result<()> {
        self.atomic(|store| {
            store.db.execute(
                "INSERT INTO import_results(plan,operation,state,counts,rejected_samples,provenance,finished) VALUES (?,?,?,?,?,?,?) ON CONFLICT(plan) DO UPDATE SET operation=excluded.operation,state=excluded.state,counts=excluded.counts,rejected_samples=excluded.rejected_samples,provenance=excluded.provenance,finished=excluded.finished",
                params![
                    id.to_string(),
                    operation.to_string(),
                    state,
                    crate::encoded(counts)?,
                    crate::encoded(&samples.to_vec())?,
                    crate::encoded(provenance)?,
                    crate::now()
                ],
            )?;
            Ok(())
        })
    }
}

// ── Engine ───────────────────────────────────────────────────────────────────

/// Writes batches to a destination; the production sink is the resource adapter.
pub trait Sink: Send + Sync {
    fn write<'a>(
        &'a self,
        resource: Uuid,
        operation: Uuid,
        command: Command,
        check: Recheck<'a>,
    ) -> crate::execution::AdapterFuture<'a>;
}
impl Sink for Arc<dyn ResourceAdapter> {
    fn write<'a>(
        &'a self,
        resource: Uuid,
        operation: Uuid,
        command: Command,
        check: Recheck<'a>,
    ) -> crate::execution::AdapterFuture<'a> {
        self.execute(resource, operation, Some(command), check)
    }
}
pub struct Imports {
    store: Arc<Mutex<Store>>,
    sinks: HashMap<Kind, Arc<dyn Sink>>,
    sources: Option<Arc<dyn Sources>>,
    pub(crate) gate: tokio::sync::Semaphore,
}
impl Imports {
    pub fn new(
        store: Arc<Mutex<Store>>,
        adapters: &HashMap<Kind, Arc<dyn ResourceAdapter>>,
        sources: Option<Arc<dyn Sources>>,
    ) -> Result<Self> {
        let sinks = adapters
            .iter()
            .map(|(kind, adapter)| {
                let sink: Arc<dyn Sink> = Arc::new(adapter.clone());
                (*kind, sink)
            })
            .collect();
        Ok(Self {
            store,
            sinks,
            sources,
            gate: tokio::sync::Semaphore::new(2),
        })
    }
    pub fn with_sinks(mut self, sinks: HashMap<Kind, Arc<dyn Sink>>) -> Self {
        self.sinks = sinks;
        self
    }
    fn store(&self) -> Result<std::sync::MutexGuard<'_, Store>> {
        self.store.lock().map_err(|_| Error::Unavailable)
    }
    /// Build and store a plan: hash and pre-scan every source, validate the target against the
    /// destination kind, and record expected effects. Nothing is written to the destination.
    pub fn plan(&self, p: &Principal, request: PlanRequest) -> Result<(Uuid, String)> {
        let sources = self.sources.as_ref().ok_or(Error::Unavailable)?;
        if request.sources.is_empty() || request.sources.len() > MAX_SOURCES {
            return Err(Error::Invalid);
        }
        validate_target(&request.target)?;
        for column in &request.validation.required {
            column_name(column)?;
        }
        let destination = Uuid::parse_str(&request.destination).map_err(|_| Error::Invalid)?;
        let resource = self.store()?.get(p, destination)?;
        if resource.kind != request.target.kind() {
            return Err(Error::Conflict);
        }
        if !self.sinks.contains_key(&resource.kind) {
            return Err(Error::Unavailable);
        }
        let max_rows = request
            .validation
            .max_rows
            .unwrap_or(MAX_RECORDS)
            .min(MAX_RECORDS);
        let needed = needed_columns(&request.target);
        let mut stored = Vec::new();
        let mut total = 0u64;
        for source in &request.sources {
            let format = source
                .format
                .or_else(|| Format::from_name(&source.name))
                .ok_or(Error::Invalid)?;
            let file = sources.open(p, source)?;
            let (sha256, bytes) = hash_file(&file)?;
            let stream = records(format, sources.open(p, source)?)?;
            let mut count = 0u64;
            for (index, record) in stream.enumerate() {
                let record = record?;
                if index == 0 {
                    for column in needed.iter().chain(request.validation.required.iter()) {
                        if !record.contains_key(column) {
                            return Err(Error::Invalid);
                        }
                    }
                }
                count += 1;
                if count + total > max_rows {
                    return Err(Error::Invalid);
                }
            }
            if count == 0 {
                return Err(Error::Invalid);
            }
            total += count;
            stored.push(StoredSource {
                session: source.session.clone(),
                name: source.name.clone(),
                format,
                sha256,
                bytes,
                records: count,
            });
        }
        let batch = batch_size(&request.target) as u64;
        let plan = Plan {
            plan_version: PLAN_VERSION,
            parser_version: PARSER_VERSION,
            destination: Destination {
                id: resource.id.clone(),
                kind: resource.kind,
                revision: resource.revision,
            },
            sources: stored,
            target: request.target,
            validation: request.validation,
            expected: Expected {
                records: total,
                batch_size: batch,
                batches: total.div_ceil(batch),
            },
            created_by: p.id.to_string(),
        };
        self.store()?.import_plan_create(p, &plan)
    }
    /// Execute an approved plan as the dispatcher's durable operation.
    ///
    /// Before any effect: sources are re-hashed and the approval re-checked. Then batches are
    /// written through the sink; a checkpoint is committed only after the sink confirmed the
    /// batch, and resumption starts at the first unconfirmed record. Cancellation between
    /// batches ends with the partial result recorded; the operation reports `cancelled`.
    pub async fn execute(
        &self,
        p: &Principal,
        resource: Uuid,
        operation: Uuid,
        plan_id: Uuid,
        check: Recheck<'_>,
    ) -> Result<Value> {
        let _gate = self.gate.acquire().await.map_err(|_| Error::Unavailable)?;
        check()?;
        let (plan, plan_digest, destination, _) = self.store()?.plan_row(plan_id)?;
        if destination != resource.to_string() {
            return Err(Error::Conflict);
        }
        {
            let store = self.store()?;
            let current = store.resource(resource)?;
            let approval: Option<(String, i64)> = store
                .db
                .query_row(
                    "SELECT digest,destination_revision FROM import_approvals WHERE plan=?",
                    [plan_id.to_string()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if !matches!(approval, Some((ref d, rev)) if *d == plan_digest && rev == current.revision)
                || store.import_completed(plan_id)?
            {
                return Err(Error::Conflict);
            }
        }
        let sources = self.sources.as_ref().ok_or(Error::Unavailable)?;
        let sink = self
            .sinks
            .get(&plan.destination.kind)
            .ok_or(Error::Unavailable)?;
        // Changed sources invalidate the plan: nothing has been written yet.
        let mut streams = Vec::new();
        for source in &plan.sources {
            let reference = SourceRef {
                session: source.session.clone(),
                name: source.name.clone(),
                format: Some(source.format),
            };
            let file = sources.open(p, &reference)?;
            let (sha256, bytes) = hash_file(&file)?;
            if sha256 != source.sha256 || bytes != source.bytes {
                return Err(Error::Conflict);
            }
            streams.push((source.format, sources.open(p, &reference)?));
        }
        check()?;
        let previous = self.store()?.import_checkpoint(plan_id)?;
        let (mut counts, mut samples, mut done, mut batch_index) = match previous {
            Some(c) => (c.counts, c.rejected_samples, c.records_done, c.batch + 1),
            None => (Counts::default(), Vec::new(), 0, 0),
        };
        let provenance = json!({
            "plan": plan_id.to_string(),
            "plan_digest": plan_digest,
            "operation": operation.to_string(),
            "sources": plan.sources.iter().map(|s| json!({"session":s.session,"name":s.name,"sha256":s.sha256,"bytes":s.bytes})).collect::<Vec<_>>(),
            "parser_version": plan.parser_version,
            "resumed_from": done,
        });
        if plan.destination.kind == Kind::Database {
            self.prepare_table(&plan, resource, operation, sink.as_ref(), check)
                .await?;
        }
        let batch_size = crate::safe::usize_of(plan.expected.batch_size);
        let mut iterator = streams
            .into_iter()
            .map(|(format, file)| records(format, file))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .enumerate()
            .map(|(i, r)| (i as u64, r))
            .skip(crate::safe::usize_of(done));
        let max_rejected = plan.validation.max_rejected.unwrap_or(u64::MAX);
        let mut effects = done > 0;
        loop {
            match check() {
                Ok(()) => (),
                Err(Error::Cancelled) if effects => {
                    self.store()?.import_result_write(
                        plan_id,
                        operation,
                        "cancelled",
                        &counts,
                        &samples,
                        &provenance,
                    )?;
                    return Err(Error::Cancelled);
                }
                Err(error) => return Err(error),
            }
            let mut batch = Vec::with_capacity(batch_size);
            for (index, record) in iterator.by_ref() {
                batch.push((index, record?));
                if batch.len() >= batch_size {
                    break;
                }
            }
            if batch.is_empty() {
                break;
            }
            let read = batch.len() as u64;
            let last = batch
                .last()
                .map(|(i, _)| record_id(&plan_digest, *i).to_string());
            let (commands, rejected) =
                compile_batch(&plan, &plan_id.to_string(), &plan_digest, &batch)?;
            counts.records_read += read;
            counts.rejected += rejected.len() as u64;
            for rejection in rejected {
                if samples.len() < REJECTED_SAMPLES {
                    samples.push(rejection);
                }
            }
            if counts.rejected > max_rejected {
                self.store()?.import_result_write(
                    plan_id,
                    operation,
                    "failed",
                    &counts,
                    &samples,
                    &provenance,
                )?;
                return Err(if effects {
                    Error::Unavailable
                } else {
                    Error::Invalid
                });
            }
            for command in commands {
                let result = sink
                    .write(resource, operation, command.clone(), check)
                    .await;
                let result = match result {
                    Ok(value) => value,
                    // Adapters report cancellation only before a batch takes effect, so every
                    // confirmed batch is already checkpointed: this is a clean cancel.
                    Err(Error::Cancelled) => {
                        if effects {
                            self.store()?.import_result_write(
                                plan_id,
                                operation,
                                "cancelled",
                                &counts,
                                &samples,
                                &provenance,
                            )?;
                        }
                        return Err(Error::Cancelled);
                    }
                    Err(error) => {
                        // Sink outcome unknown after effects: leave the checkpoint where the last
                        // confirmed batch ended; the next run resumes and upserts idempotently.
                        self.store()?.import_result_write(
                            plan_id,
                            operation,
                            "interrupted",
                            &counts,
                            &samples,
                            &provenance,
                        )?;
                        return Err(match error {
                            Error::Invalid | Error::Denied | Error::Conflict if !effects => error,
                            Error::Cancelled => Error::Cancelled,
                            _ => Error::Unavailable,
                        });
                    }
                };
                effects = true;
                tally(&mut counts, &command, &result);
            }
            done += read;
            self.store()?.import_checkpoint_write(
                plan_id,
                &Checkpoint {
                    operation: operation.to_string(),
                    batch: batch_index,
                    records_done: done,
                    last_record: last,
                    counts: counts.clone(),
                    rejected_samples: samples.clone(),
                },
            )?;
            batch_index += 1;
        }
        check().map_err(|_| Error::Unavailable)?;
        let state = if counts.rejected > 0 {
            "completed_with_rejections"
        } else {
            "completed"
        };
        self.store()?.import_result_write(
            plan_id,
            operation,
            state,
            &counts,
            &samples,
            &provenance,
        )?;
        Ok(json!({
            "plan": plan_id.to_string(),
            "state": state,
            "counts": counts,
            "rejected_samples": samples,
            "provenance": provenance,
        }))
    }
    /// Create the destination table from the plan's schema when it does not exist yet.
    async fn prepare_table(
        &self,
        plan: &Plan,
        resource: Uuid,
        operation: Uuid,
        sink: &dyn Sink,
        check: Recheck<'_>,
    ) -> Result<()> {
        let Target::Database(target) = &plan.target else {
            return Err(Error::Invalid);
        };
        let schema = sink
            .write(resource, operation, Command::DatabaseSchema, check)
            .await?;
        let existing = schema["tables"]
            .as_array()
            .map(|tables| tables.iter().any(|t| t["table_name"] == target.table))
            .unwrap_or(false);
        if existing {
            return Ok(());
        }
        let mut columns = vec![
            json!({"name":"record_id","type":"uuid","nullable":false,"primary_key":true}),
            json!({"name":"provenance_plan","type":"uuid","nullable":false}),
        ];
        columns.extend(target.columns.iter().map(
            |c| json!({"name":c.name,"type":c.kind,"nullable":c.nullable,"primary_key":false}),
        ));
        let step = json!({"steps":[{"create_table":{"name":target.table,"columns":columns,"indexes":[{"name":format!("{}_provenance_idx",target.table),"columns":["provenance_plan"]}]}}]});
        sink.write(
            resource,
            operation,
            Command::DatabaseSchemaPlan { plan: step },
            check,
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_json_is_key_order_independent() {
        let a =
            serde_json::from_str::<Value>(r#"{"b":1,"a":{"d":[3,{"z":1,"y":2}],"c":2}}"#).unwrap();
        let b =
            serde_json::from_str::<Value>(r#"{"a":{"c":2,"d":[3,{"y":2,"z":1}]},"b":1}"#).unwrap();
        assert_eq!(canonical(&a), canonical(&b));
        assert_eq!(
            canonical(&a),
            r#"{"a":{"c":2,"d":[3,{"y":2,"z":1}]},"b":1}"#
        );
        assert_eq!(digest(&canonical(&a)), digest(&canonical(&b)));
    }
    #[test]
    fn record_ids_are_deterministic_per_plan_digest_and_row() {
        let a = record_id("abc", 7);
        assert_eq!(a, record_id("abc", 7));
        assert_ne!(a, record_id("abc", 8));
        assert_ne!(a, record_id("abd", 7));
        assert_eq!(a.get_version(), Some(uuid::Version::Sha1));
    }
    #[test]
    fn insert_statements_pass_the_sql_gate_and_name_fixed_columns() {
        let target = DatabaseTarget {
            table: "events".into(),
            columns: vec![ColumnMap {
                name: "amount".into(),
                kind: "numeric".into(),
                source: "Amount".into(),
                nullable: false,
            }],
        };
        let sql = insert_statement(&target, 2);
        assert_eq!(
            sql,
            "INSERT INTO \"events\" (\"record_id\",\"provenance_plan\",\"amount\") VALUES ($1,$2,$3),($4,$5,$6) ON CONFLICT (\"record_id\") DO NOTHING"
        );
        crate::postgres_provisioner::gate(&sql, &["insert"], &[]).unwrap();
        assert!(
            validate_target(&Target::Database(DatabaseTarget {
                table: "1bad-name".into(),
                ..target.clone()
            }))
            .is_err()
        );
        assert!(
            validate_target(&Target::Database(DatabaseTarget {
                columns: vec![ColumnMap {
                    name: "record_id".into(),
                    kind: "text".into(),
                    source: "x".into(),
                    nullable: false
                }],
                ..target
            }))
            .is_err()
        );
    }

    // Found by the canonical_json fuzz target: without serde_json's exact float parsing
    // these read back one unit in the last place away, so canonical text re-read and
    // written again differed from itself, and so did its digest.
    #[test]
    fn a_number_reads_back_as_the_number_written() {
        for text in [
            "111111111111111111111111",
            "1.0000000000000002e-5",
            "9007199254740993.0",
        ] {
            let once = canonical(&serde_json::from_str::<Value>(text).unwrap());
            let twice = canonical(&serde_json::from_str::<Value>(&once).unwrap());
            assert_eq!(once, twice, "{text}");
        }
    }

    mod properties {
        use super::*;
        use crate::test_strategies::{json, reversed};
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn canonical_json_does_not_depend_on_key_order(value in json()) {
                prop_assert_eq!(canonical(&value), canonical(&reversed(&value)));
            }

            #[test]
            fn canonical_json_reads_back_as_the_value_and_is_its_own_canonical_form(value in json()) {
                let text = canonical(&value);
                let read: Value = serde_json::from_str(&text).unwrap();
                prop_assert_eq!(&read, &value);
                prop_assert_eq!(canonical(&read), text);
            }

            // A plan's approval is bound to this digest: two plans share one only if equal.
            #[test]
            fn different_values_have_different_canonical_forms(a in json(), b in json()) {
                prop_assert_eq!(a == b, canonical(&a) == canonical(&b));
                prop_assert_eq!(a == b, digest(&canonical(&a)) == digest(&canonical(&b)));
            }
        }
    }
}
