//! Owned PostgreSQL databases: one fixed container and volume per catalog resource.
//!
//! Role privileges inside each database are the authorization boundary for SQL.
//! The textual gate in this module only rejects statement shapes that the
//! bounded commands never need; it is not a substitute for those privileges.
use crate::{
    Command, Error, Kind, Result, Store,
    execution::{AdapterFuture, Recheck, ResourceAdapter},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// `postgres:18-bookworm` image index digest resolved on 2026-10-03.
const IMAGE: &str =
    "postgres:18-bookworm@sha256:3725f4e2499eef5134592b3b4ab79a543ed7f8e533b05b5b637af926630f6650";
const DATABASE: &str = "app";
const MAX_ROWS: usize = 1000;
const MAX_RESPONSE: usize = 4 * 1024 * 1024;
const MAX_BACKUP: u64 = 256 * 1024 * 1024;
const QUERY_TIMEOUT: Duration = Duration::from_secs(20);
const MUTATE_TIMEOUT: Duration = Duration::from_secs(35);
const PLAN_TIMEOUT: Duration = Duration::from_secs(130);

fn labels(id: &str) -> Value {
    json!({"managed-by":"vulkan.control-plane","database-id":id})
}
fn present(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}
fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
fn random_secret() -> Result<String> {
    let mut bytes = [0u8; 30];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| Error::Unavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

// ── Docker runtime ───────────────────────────────────────────────────────────

struct Runtime {
    client: reqwest::Client,
    network: String,
    exchange: String,
    prefix: String,
}
impl Runtime {
    fn new(network: String, exchange: String, prefix: String, socket: &str) -> Result<Self> {
        for value in [&network, &exchange] {
            if value.is_empty()
                || value.len() > 128
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                return Err(Error::Unavailable);
            }
        }
        if prefix.len() > 128
            || prefix.contains("..")
            || prefix.starts_with('/')
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-/".contains(&b))
            || (!prefix.is_empty() && !prefix.ends_with('/'))
        {
            return Err(Error::Unavailable);
        }
        let client = reqwest::Client::builder()
            .unix_socket(socket)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(600))
            .build()
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            client,
            network,
            exchange,
            prefix,
        })
    }
    /// Per-resource exchange directory inside the control plane's data volume.
    fn subpath(&self, id: &str) -> String {
        format!("{}databases/exchange/{id}", self.prefix)
    }
    async fn raw(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        bytes: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<Option<Vec<u8>>> {
        let mut request = self
            .client
            .request(method, format!("http://docker/v1.47{path}"));
        if let Some(body) = body {
            request = request.json(&body);
        }
        if let Some(bytes) = bytes {
            request = request
                .header("content-type", "application/x-tar")
                .body(bytes);
        }
        let mut response = request.send().await.map_err(|_| Error::Unavailable)?;
        if response.status().as_u16() == 404 {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(Error::Unavailable);
        }
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
            if data.len() + chunk.len() > limit {
                return Err(Error::Unavailable);
            }
            data.extend(chunk);
        }
        Ok(Some(data))
    }
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Option<Value>> {
        match self.raw(method, path, body, None, 1024 * 1024).await? {
            None => Ok(None),
            Some(data) if data.is_empty() => Ok(Some(Value::Null)),
            Some(data) => broker_authn::strict::parse(&data)
                .map(Some)
                .map_err(|_| Error::Unavailable),
        }
    }
    fn container(id: &str) -> String {
        format!("managed-db-{id}")
    }
    async fn volume(&self, id: &str, create: bool) -> Result<Option<Value>> {
        let name = Self::container(id);
        let mut found = self
            .call(reqwest::Method::GET, &format!("/volumes/{name}"), None)
            .await?;
        if found.is_none() && create {
            found = self
                .call(
                    reqwest::Method::POST,
                    "/volumes/create",
                    Some(json!({"Name":name,"Driver":"local","Labels":labels(id)})),
                )
                .await?;
        }
        if let Some(v) = &found
            && (v["Labels"] != labels(id) || v["Driver"] != "local" || present(&v["Options"]))
        {
            return Err(Error::Conflict);
        }
        Ok(found)
    }
    fn specification(&self, id: &str, superuser: &str) -> Value {
        json!({"Image":IMAGE,"User":"999:999","Labels":labels(id),"Env":[
            format!("POSTGRES_PASSWORD={superuser}"),
            "POSTGRES_INITDB_ARGS=--data-checksums --auth-host=scram-sha-256 --auth-local=scram-sha-256",
            "PGDATA=/var/lib/postgresql/18/docker"],
            "Healthcheck":{"Test":["CMD","pg_isready","-U","postgres"],"Interval":10000000000u64,"Timeout":5000000000u64,"Retries":5,"StartPeriod":20000000000u64},
            "HostConfig":{"NetworkMode":self.network,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"],"ReadonlyRootfs":true,
                "Memory":536870912,"MemorySwap":536870912,"NanoCpus":1000000000,"PidsLimit":128,"RestartPolicy":{"Name":"unless-stopped"},
                "Mounts":[{"Type":"volume","Source":Self::container(id),"Target":"/var/lib/postgresql"},
                          {"Type":"volume","Source":self.exchange,"Target":"/exchange","VolumeOptions":{"NoCopy":true,"Subpath":self.subpath(id)}}],
                "Tmpfs":{"/var/run/postgresql":"uid=999,gid=999,mode=0700,size=16m","/tmp":"uid=999,gid=999,mode=0700,size=512m"}},
            "NetworkingConfig":{"EndpointsConfig":{&self.network:{}}}})
    }
    async fn inspect(&self, id: &str) -> Result<Option<Value>> {
        let name = Self::container(id);
        let found = self
            .call(
                reqwest::Method::GET,
                &format!("/containers/{name}/json"),
                None,
            )
            .await?;
        if let Some(v) = &found {
            let c = &v["Config"];
            let h = &v["HostConfig"];
            let networks = v["NetworkSettings"]["Networks"]
                .as_object()
                .ok_or(Error::Conflict)?;
            let mounts = v["Mounts"].as_array().ok_or(Error::Conflict)?;
            let declared = h["Mounts"].as_array().ok_or(Error::Conflict)?;
            let exchange = declared
                .iter()
                .filter(|m| m["Target"] == "/exchange")
                .count()
                == 1
                && declared.iter().any(|m| {
                    m["Target"] == "/exchange"
                        && m["Type"] == "volume"
                        && m["Source"] == self.exchange
                        && m["VolumeOptions"]["Subpath"] == self.subpath(id)
                        && m["ReadOnly"] != true
                });
            if !exchange
                || c["Labels"] != labels(id)
                || c["Image"] != IMAGE
                || c["User"] != "999:999"
                || [
                    "Privileged",
                    "Binds",
                    "CapAdd",
                    "Devices",
                    "PortBindings",
                    "PublishAllPorts",
                ]
                .iter()
                .any(|k| present(&h[*k]))
                || h["IpcMode"] == "host"
                || h["PidMode"] == "host"
                || h["NetworkMode"] != self.network
                || networks.len() != 1
                || !networks.contains_key(&self.network)
                || h["CapDrop"] != json!(["ALL"])
                || h["ReadonlyRootfs"] != true
                || h["SecurityOpt"]
                    .as_array()
                    .is_none_or(|a| !a.contains(&json!("no-new-privileges")))
                || h["Memory"] != 536870912
                || h["MemorySwap"] != 536870912
                || h["NanoCpus"] != 1000000000
                || h["PidsLimit"] != 128
                || mounts.iter().any(|m| {
                    if m["Destination"] == "/tmp" || m["Destination"] == "/var/run/postgresql" {
                        m["Type"] != "tmpfs"
                    } else if m["Destination"] == "/exchange" {
                        m["Type"] != "volume" || m["Name"] != self.exchange
                    } else {
                        m["Type"] != "volume"
                            || m["Name"] != name
                            || m["Destination"] != "/var/lib/postgresql"
                    }
                })
                || !mounts
                    .iter()
                    .any(|m| m["Name"] == name && m["Destination"] == "/var/lib/postgresql")
            {
                return Err(Error::Conflict);
            }
        }
        Ok(found)
    }
    async fn ensure(&self, id: &str, superuser: &str, create: bool) -> Result<&'static str> {
        let network = self
            .call(
                reqwest::Method::GET,
                &format!("/networks/{}", self.network),
                None,
            )
            .await?
            .ok_or(Error::Unavailable)?;
        if network["Internal"] != true {
            return Err(Error::Unavailable);
        }
        let name = Self::container(id);
        let mut found = self.inspect(id).await?;
        if found.is_none() {
            if !create {
                return Err(Error::Conflict);
            }
            self.call(
                reqwest::Method::POST,
                &format!("/containers/create?name={name}"),
                Some(self.specification(id, superuser)),
            )
            .await?
            .ok_or(Error::Unavailable)?;
            found = self.inspect(id).await?;
        }
        let mut found = found.ok_or(Error::Unavailable)?;
        if found["State"]["Running"] != true {
            self.call(
                reqwest::Method::POST,
                &format!("/containers/{name}/start"),
                None,
            )
            .await?
            .ok_or(Error::Unavailable)?;
            found = self.inspect(id).await?.ok_or(Error::Unavailable)?;
        }
        Ok(if found["State"]["Health"]["Status"] == "healthy" {
            "ready"
        } else {
            "starting"
        })
    }
    /// Run a fixed command inside the container; returns the exit code and bounded output.
    async fn exec(&self, id: &str, cmd: &[&str], env: &[String]) -> Result<(i64, String)> {
        let name = Self::container(id);
        let created = self
            .call(
                reqwest::Method::POST,
                &format!("/containers/{name}/exec"),
                Some(
                    json!({"Cmd":cmd,"Env":env,"User":"999:999","AttachStdout":true,"AttachStderr":true}),
                ),
            )
            .await?
            .ok_or(Error::Unavailable)?;
        let exec = created["Id"].as_str().ok_or(Error::Unavailable)?.to_owned();
        if !exec.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Unavailable);
        }
        let output = self
            .raw(
                reqwest::Method::POST,
                &format!("/exec/{exec}/start"),
                Some(json!({"Detach":false,"Tty":false})),
                None,
                64 * 1024,
            )
            .await?
            .unwrap_or_default();
        let status = self
            .call(reqwest::Method::GET, &format!("/exec/{exec}/json"), None)
            .await?
            .ok_or(Error::Unavailable)?;
        if status["Running"] == true {
            return Err(Error::Unavailable);
        }
        let code = status["ExitCode"].as_i64().ok_or(Error::Unavailable)?;
        // Demultiplex the stream frames; only printable text is retained for diagnostics.
        let mut text = String::new();
        let mut offset = 0;
        while offset + 8 <= output.len() {
            let size = u32::from_be_bytes([
                output[offset + 4],
                output[offset + 5],
                output[offset + 6],
                output[offset + 7],
            ]) as usize;
            let end = (offset + 8 + size).min(output.len());
            text.extend(
                String::from_utf8_lossy(&output[offset + 8..end])
                    .chars()
                    .filter(|c| !c.is_control() || *c == '\n'),
            );
            offset = end;
        }
        text.truncate(4096);
        Ok((code, text))
    }
}

// ── SQL gate ─────────────────────────────────────────────────────────────────

/// Words that never appear in the bounded read and write commands.
const DENIED: &[&str] = &[
    "abort",
    "alter",
    "analyze",
    "analyse",
    "begin",
    "call",
    "checkpoint",
    "cluster",
    "comment",
    "commit",
    "copy",
    "create",
    "current_setting",
    "dblink",
    "deallocate",
    "declare",
    "discard",
    "drop",
    "end",
    "execute",
    "explain",
    "extension",
    "fetch",
    "grant",
    "import",
    "language",
    "listen",
    "load",
    "lo_export",
    "lo_import",
    "lock",
    "move",
    "notify",
    "owner",
    "policy",
    "prepare",
    "privileges",
    "procedure",
    "program",
    "publication",
    "refresh",
    "reindex",
    "release",
    "reset",
    "revoke",
    "role",
    "rollback",
    "savepoint",
    "security",
    "server",
    "set",
    "set_config",
    "show",
    "start",
    "subscription",
    "system",
    "tablespace",
    "transaction",
    "trigger",
    "truncate",
    "unlisten",
    "vacuum",
    "xmlparse",
];

/// Reject multi-statement text, dollar quoting, transaction or administrative
/// statements, and `pg_*` functions. Returns the statement without comments
/// and without a trailing semicolon.
pub fn gate(sql: &str, allowed: &[&str], extra_denied: &[&str]) -> Result<String> {
    if sql.is_empty()
        || sql.len() > 32000
        || sql
            .chars()
            .any(|c| c == '\0' || (c.is_control() && !c.is_whitespace()))
    {
        return Err(Error::Invalid);
    }
    let chars: Vec<char> = sql.chars().collect();
    let mut clean = String::new();
    let mut shape = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '-' && next == Some('-') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            clean.push(' ');
            shape.push(' ');
            continue;
        }
        if c == '/' && next == Some('*') {
            let mut depth = 1;
            i += 2;
            while i < chars.len() && depth > 0 {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err(Error::Invalid);
            }
            clean.push(' ');
            shape.push(' ');
            continue;
        }
        if c == '\'' || c == '"' {
            let escaped = c == '\''
                && i > 0
                && matches!(chars[i - 1], 'e' | 'E')
                && (i == 1 || !(chars[i - 2].is_alphanumeric() || chars[i - 2] == '_'));
            if escaped {
                return Err(Error::Invalid);
            }
            clean.push(c);
            shape.push(c);
            i += 1;
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == c {
                    if chars.get(i + 1) == Some(&c) {
                        clean.push(c);
                        clean.push(c);
                        i += 2;
                        continue;
                    }
                    closed = true;
                    break;
                }
                clean.push(chars[i]);
                i += 1;
            }
            if !closed {
                return Err(Error::Invalid);
            }
            shape.push('?');
            shape.push(c);
            clean.push(c);
            i += 1;
            continue;
        }
        if c == '$' && !next.is_some_and(|n| n.is_ascii_digit()) {
            return Err(Error::Invalid);
        }
        if c == '\\' {
            return Err(Error::Invalid);
        }
        clean.push(c);
        shape.push(c);
        i += 1;
    }
    let trimmed = shape.trim_end();
    let shape = trimmed.strip_suffix(';').unwrap_or(trimmed);
    if shape.contains(';') {
        return Err(Error::Invalid);
    }
    let words: Vec<String> = shape
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let first = words.first().ok_or(Error::Invalid)?;
    if !allowed.contains(&first.as_str()) {
        return Err(Error::Invalid);
    }
    for word in &words {
        if DENIED.contains(&word.as_str())
            || extra_denied.contains(&word.as_str())
            || word.starts_with("pg_")
            || word.starts_with("lo_")
        {
            return Err(Error::Invalid);
        }
    }
    let clean = clean.trim_end();
    let clean = clean.strip_suffix(';').unwrap_or(clean).trim();
    if clean.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(clean.to_owned())
}

// ── DDL plans ────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    steps: Vec<Step>,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Step {
    CreateTable {
        name: String,
        columns: Vec<Column>,
        #[serde(default)]
        indexes: Vec<Index>,
    },
    AddColumn {
        table: String,
        column: Column,
    },
    CreateIndex {
        table: String,
        index: Index,
    },
    DropTable {
        name: String,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Column {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    nullable: Option<bool>,
    #[serde(default)]
    primary_key: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    name: String,
    columns: Vec<String>,
    #[serde(default)]
    unique: bool,
}
const TYPES: &[(&str, &str)] = &[
    ("text", "text"),
    ("integer", "integer"),
    ("bigint", "bigint"),
    ("boolean", "boolean"),
    ("double", "double precision"),
    ("numeric", "numeric"),
    ("timestamptz", "timestamptz"),
    ("date", "date"),
    ("jsonb", "jsonb"),
    ("uuid", "uuid"),
    ("bytea", "bytea"),
];
/// Whether a plan column type is in the DDL allowlist.
pub fn type_allowed(kind: &str) -> bool {
    TYPES.iter().any(|(name, _)| *name == kind)
}
fn identifier(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    if value.is_empty()
        || value.len() > 63
        || !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        || value.starts_with("pg_")
    {
        return Err(Error::Invalid);
    }
    Ok(format!("\"{value}\""))
}
fn column(column: &Column) -> Result<String> {
    let kind = TYPES
        .iter()
        .find(|(name, _)| *name == column.kind)
        .map(|(_, sql)| *sql)
        .ok_or(Error::Invalid)?;
    let mut text = format!("{} {kind}", identifier(&column.name)?);
    if column.primary_key {
        if column.nullable == Some(true) {
            return Err(Error::Invalid);
        }
        text.push_str(" PRIMARY KEY");
    } else if column.nullable == Some(false) {
        text.push_str(" NOT NULL");
    }
    Ok(text)
}
fn index(table: &str, index: &Index) -> Result<String> {
    if index.columns.is_empty() || index.columns.len() > 16 {
        return Err(Error::Invalid);
    }
    let columns = index
        .columns
        .iter()
        .map(|c| identifier(c))
        .collect::<Result<Vec<_>>>()?
        .join(", ");
    Ok(format!(
        "CREATE {}INDEX {} ON {table} ({columns})",
        if index.unique { "UNIQUE " } else { "" },
        identifier(&index.name)?
    ))
}
/// Compile a structured schema plan into DDL; anything outside the plan grammar is rejected.
pub fn compile_plan(plan: &Value) -> Result<Vec<String>> {
    let plan: Plan = serde_json::from_value(plan.clone()).map_err(|_| Error::Invalid)?;
    if plan.steps.is_empty() || plan.steps.len() > 64 {
        return Err(Error::Invalid);
    }
    let mut statements = Vec::new();
    for step in &plan.steps {
        match step {
            Step::CreateTable {
                name,
                columns,
                indexes,
            } => {
                if columns.is_empty()
                    || columns.len() > 128
                    || columns.iter().filter(|c| c.primary_key).count() > 1
                {
                    return Err(Error::Invalid);
                }
                let table = identifier(name)?;
                let body = columns
                    .iter()
                    .map(column)
                    .collect::<Result<Vec<_>>>()?
                    .join(", ");
                statements.push(format!("CREATE TABLE {table} ({body})"));
                for item in indexes {
                    statements.push(index(&table, item)?);
                }
            }
            Step::AddColumn { table, column: c } => {
                if c.primary_key {
                    return Err(Error::Invalid);
                }
                statements.push(format!(
                    "ALTER TABLE {} ADD COLUMN {}",
                    identifier(table)?,
                    column(c)?
                ));
            }
            Step::CreateIndex { table, index: item } => {
                statements.push(index(&identifier(table)?, item)?);
            }
            Step::DropTable { name } => {
                statements.push(format!("DROP TABLE {}", identifier(name)?));
            }
        }
    }
    Ok(statements)
}

// ── Credentials and connections ──────────────────────────────────────────────

#[derive(Deserialize, serde::Serialize)]
struct Credentials {
    superuser: String,
    owner: String,
    writer: String,
    reader: String,
}
#[derive(Clone, Copy)]
enum RoleKind {
    Superuser,
    Owner,
    Writer,
    Reader,
}
impl RoleKind {
    fn login(self) -> &'static str {
        match self {
            Self::Superuser => "postgres",
            Self::Owner => "owner_login",
            Self::Writer => "writer_login",
            Self::Reader => "reader_login",
        }
    }
}
/// A parameter sent in text format for whatever type the server inferred.
///
/// Statements are prepared with unknown parameter types so PostgreSQL resolves
/// them from context; the typed `ToSql` implementations would then refuse to
/// bind a string to a `bigint` column, so this value accepts every type and
/// lets the server parse the text itself.
#[derive(Debug)]
struct Param(Option<String>);
impl tokio_postgres::types::ToSql for Param {
    fn to_sql(
        &self,
        _: &tokio_postgres::types::Type,
        out: &mut tokio_postgres::types::private::BytesMut,
    ) -> std::result::Result<tokio_postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>>
    {
        match &self.0 {
            None => Ok(tokio_postgres::types::IsNull::Yes),
            Some(text) => {
                out.extend_from_slice(text.as_bytes());
                Ok(tokio_postgres::types::IsNull::No)
            }
        }
    }
    fn accepts(_: &tokio_postgres::types::Type) -> bool {
        true
    }
    fn encode_format(&self, _: &tokio_postgres::types::Type) -> tokio_postgres::types::Format {
        tokio_postgres::types::Format::Text
    }
    tokio_postgres::types::to_sql_checked!();
}
fn parameter(value: &Value) -> Result<Param> {
    Ok(Param(match value {
        Value::Null => None,
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => {
            if s.len() > 65536 || s.contains('\0') {
                return Err(Error::Invalid);
            }
            Some(s.clone())
        }
        Value::Array(_) | Value::Object(_) => Some(value.to_string()),
    }))
}
fn database_error(error: tokio_postgres::Error) -> Error {
    if error.as_db_error().is_some() {
        Error::Invalid
    } else {
        Error::Unavailable
    }
}
struct Limits {
    reads: Arc<Semaphore>,
    writes: Arc<Semaphore>,
}

pub struct Databases {
    catalog: Arc<Mutex<Store>>,
    root: PathBuf,
    runtime: Runtime,
    gate: Semaphore,
    limits: Mutex<HashMap<String, Arc<Limits>>>,
    store_limit: i64,
    owner_limit: i64,
}
impl Databases {
    pub fn open(catalog: Arc<Mutex<Store>>) -> Result<Self> {
        let root = PathBuf::from(env("INGEST_DATA_DIR", "/data/docling")).join("databases");
        std::fs::create_dir_all(&root).map_err(|_| Error::Unavailable)?;
        std::fs::create_dir_all(root.join("backups")).map_err(|_| Error::Unavailable)?;
        std::fs::create_dir_all(root.join("exchange")).map_err(|_| Error::Unavailable)?;
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in [
            (root.clone(), 0o711),
            (root.join("backups"), 0o700),
            (root.join("exchange"), 0o711),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .map_err(|_| Error::Unavailable)?;
        }
        catalog.lock().map_err(|_| Error::Unavailable)?.db.execute_batch(
            "CREATE TABLE IF NOT EXISTS database_backends(id TEXT PRIMARY KEY REFERENCES resources(id), created INTEGER NOT NULL, volume_known INTEGER NOT NULL DEFAULT 0, runtime_known INTEGER NOT NULL DEFAULT 0, bootstrapped INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS database_backups(id TEXT PRIMARY KEY, resource TEXT NOT NULL REFERENCES resources(id), created INTEGER NOT NULL, bytes INTEGER NOT NULL, digest TEXT NOT NULL)",
        )?;
        let network = env("INGEST_DB_NETWORK", &env("INGEST_GRAPH_NETWORK", ""));
        let store_limit: i64 = env("INGEST_DB_STORE_LIMIT", "4")
            .parse()
            .map_err(|_| Error::Unavailable)?;
        let owner_limit: i64 = env("INGEST_DB_OWNER_LIMIT", "2")
            .parse()
            .map_err(|_| Error::Unavailable)?;
        if !(1..=32).contains(&store_limit) || !(1..=8).contains(&owner_limit) {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            catalog,
            root,
            runtime: Runtime::new(
                network,
                env("INGEST_DB_EXCHANGE_VOLUME", ""),
                env("INGEST_DB_EXCHANGE_PREFIX", ""),
                &env("CONTROL_DOCKER_SOCKET", "/var/run/docker.sock"),
            )?,
            gate: Semaphore::new(1),
            limits: Mutex::new(HashMap::new()),
            store_limit,
            owner_limit,
        })
    }
    fn limits(&self, id: &str) -> Result<Arc<Limits>> {
        let mut map = self.limits.lock().map_err(|_| Error::Unavailable)?;
        Ok(map
            .entry(id.to_owned())
            .or_insert_with(|| {
                Arc::new(Limits {
                    reads: Arc::new(Semaphore::new(2)),
                    writes: Arc::new(Semaphore::new(1)),
                })
            })
            .clone())
    }
    fn credentials(&self, id: &str, create: bool) -> Result<Credentials> {
        let path = self.root.join(format!("{id}.secret"));
        if create {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
            {
                Ok(mut file) => {
                    let fresh = Credentials {
                        superuser: random_secret()?,
                        owner: random_secret()?,
                        writer: random_secret()?,
                        reader: random_secret()?,
                    };
                    file.write_all(
                        serde_json::to_string(&fresh)
                            .map_err(|_| Error::Unavailable)?
                            .as_bytes(),
                    )
                    .map_err(|_| Error::Unavailable)?;
                    file.sync_all().map_err(|_| Error::Unavailable)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(Error::Unavailable),
            }
        }
        let mut text = String::new();
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| Error::Unavailable)?
            .take(1024)
            .read_to_string(&mut text)
            .map_err(|_| Error::Unavailable)?;
        let credentials: Credentials =
            serde_json::from_str(&text).map_err(|_| Error::Unavailable)?;
        for secret in [
            &credentials.superuser,
            &credentials.owner,
            &credentials.writer,
            &credentials.reader,
        ] {
            if !(30..=128).contains(&secret.len())
                || !secret
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                return Err(Error::Unavailable);
            }
        }
        Ok(credentials)
    }
    async fn connect(
        &self,
        id: &str,
        role: RoleKind,
        database: &str,
    ) -> Result<tokio_postgres::Client> {
        let credentials = self.credentials(id, false)?;
        let password = match role {
            RoleKind::Superuser => &credentials.superuser,
            RoleKind::Owner => &credentials.owner,
            RoleKind::Writer => &credentials.writer,
            RoleKind::Reader => &credentials.reader,
        };
        let mut config = tokio_postgres::Config::new();
        config
            .host(Runtime::container(id))
            .port(5432)
            .user(role.login())
            .password(password)
            .dbname(database)
            .application_name("titus-control-plane")
            .connect_timeout(Duration::from_secs(5));
        let (client, connection) = tokio::time::timeout(
            Duration::from_secs(8),
            config.connect(tokio_postgres::NoTls),
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(client)
    }
    fn backend(&self, id: &str) -> Result<(bool, bool, bool)> {
        self.catalog
            .lock()
            .map_err(|_| Error::Unavailable)?
            .db
            .query_row(
                "SELECT volume_known,runtime_known,bootstrapped FROM database_backends WHERE id=?",
                [id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? == 1,
                        r.get::<_, i64>(1)? == 1,
                        r.get::<_, i64>(2)? == 1,
                    ))
                },
            )
            .optional()?
            .ok_or(Error::Conflict)
    }
    fn mark(&self, id: &str, column: &str) -> Result<()> {
        let sql = match column {
            "volume_known" => "UPDATE database_backends SET volume_known=1 WHERE id=?",
            "runtime_known" => "UPDATE database_backends SET runtime_known=1 WHERE id=?",
            _ => "UPDATE database_backends SET bootstrapped=1 WHERE id=?",
        };
        self.catalog
            .lock()
            .map_err(|_| Error::Unavailable)?
            .db
            .execute(sql, [id])?;
        Ok(())
    }
    fn resource_state(&self, id: &str, state: &str) -> Result<()> {
        self.catalog
            .lock()
            .map_err(|_| Error::Unavailable)?
            .db
            .execute(
                "UPDATE resources SET state=?,revision=revision+1 WHERE id=? AND state NOT IN ('deleted','cancelled')",
                params![state, id],
            )?;
        Ok(())
    }
    fn quota(&self, id: &str) -> Result<()> {
        let db = self.catalog.lock().map_err(|_| Error::Unavailable)?;
        let owner: String =
            db.db
                .query_row("SELECT owner FROM resources WHERE id=?", [id], |r| r.get(0))?;
        let (total, owned): (i64, i64) = db.db.query_row(
            "SELECT count(*),coalesce(sum(owner=?),0) FROM resources WHERE kind='\"database\"' AND state NOT IN ('deleted','cancelled','failed')",
            [owner],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if total > self.store_limit || owned > self.owner_limit {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    async fn bootstrap(&self, id: &str) -> Result<()> {
        let credentials = self.credentials(id, false)?;
        let admin = self.connect(id, RoleKind::Superuser, "postgres").await?;
        let exists: bool = admin
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='db_owner')",
                &[],
            )
            .await
            .map_err(database_error)?
            .get(0);
        if !exists {
            let attributes =
                "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT";
            let cluster = [
                format!("CREATE ROLE db_owner NOLOGIN {attributes}"),
                format!("CREATE ROLE db_writer NOLOGIN {attributes}"),
                format!("CREATE ROLE db_reader NOLOGIN {attributes}"),
                format!(
                    "CREATE ROLE owner_login LOGIN PASSWORD '{}' CONNECTION LIMIT 2 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
                    credentials.owner
                ),
                format!(
                    "CREATE ROLE writer_login LOGIN PASSWORD '{}' CONNECTION LIMIT 2 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
                    credentials.writer
                ),
                format!(
                    "CREATE ROLE reader_login LOGIN PASSWORD '{}' CONNECTION LIMIT 4 NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
                    credentials.reader
                ),
                "GRANT db_owner TO owner_login WITH INHERIT TRUE, SET TRUE".into(),
                "GRANT db_writer TO writer_login WITH INHERIT TRUE, SET FALSE".into(),
                "GRANT db_reader TO reader_login WITH INHERIT TRUE, SET FALSE".into(),
                format!("CREATE DATABASE {DATABASE} OWNER db_owner"),
                format!("REVOKE ALL ON DATABASE {DATABASE} FROM PUBLIC"),
                format!("GRANT CONNECT ON DATABASE {DATABASE} TO db_owner, db_writer, db_reader"),
                format!("ALTER DATABASE {DATABASE} CONNECTION LIMIT 8"),
                format!(
                    "ALTER ROLE reader_login IN DATABASE {DATABASE} SET default_transaction_read_only = on"
                ),
                format!(
                    "ALTER ROLE reader_login IN DATABASE {DATABASE} SET statement_timeout = '15s'"
                ),
                format!("ALTER ROLE reader_login IN DATABASE {DATABASE} SET lock_timeout = '2s'"),
                format!(
                    "ALTER ROLE reader_login IN DATABASE {DATABASE} SET idle_in_transaction_session_timeout = '10s'"
                ),
                format!(
                    "ALTER ROLE writer_login IN DATABASE {DATABASE} SET statement_timeout = '30s'"
                ),
                format!("ALTER ROLE writer_login IN DATABASE {DATABASE} SET lock_timeout = '5s'"),
                format!(
                    "ALTER ROLE writer_login IN DATABASE {DATABASE} SET idle_in_transaction_session_timeout = '15s'"
                ),
                format!(
                    "ALTER ROLE owner_login IN DATABASE {DATABASE} SET statement_timeout = '120s'"
                ),
                format!("ALTER ROLE owner_login IN DATABASE {DATABASE} SET lock_timeout = '10s'"),
                format!(
                    "ALTER ROLE owner_login IN DATABASE {DATABASE} SET idle_in_transaction_session_timeout = '30s'"
                ),
            ];
            for statement in &cluster {
                admin
                    .batch_execute(statement)
                    .await
                    .map_err(database_error)?;
            }
        }
        drop(admin);
        let app = self.connect(id, RoleKind::Superuser, DATABASE).await?;
        app.batch_execute(
            "REVOKE ALL ON SCHEMA public FROM PUBLIC;
             ALTER SCHEMA public OWNER TO db_owner;
             GRANT USAGE, CREATE ON SCHEMA public TO db_owner;
             GRANT USAGE ON SCHEMA public TO db_writer, db_reader;
             GRANT SELECT ON ALL TABLES IN SCHEMA public TO db_reader;
             GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO db_writer;
             GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO db_writer;
             ALTER DEFAULT PRIVILEGES FOR ROLE db_owner IN SCHEMA public GRANT SELECT ON TABLES TO db_reader;
             ALTER DEFAULT PRIVILEGES FOR ROLE db_owner IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO db_writer;
             ALTER DEFAULT PRIVILEGES FOR ROLE db_owner IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO db_writer;
             ALTER DEFAULT PRIVILEGES FOR ROLE db_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;",
        )
        .await
        .map_err(database_error)?;
        Ok(())
    }
    async fn reconcile(&self, id: &str, recovery: bool, check: Recheck<'_>) -> Result<Value> {
        check()?;
        let (volume, runtime, bootstrapped) = self.backend(id)?;
        if self.runtime.volume(id, !volume).await?.is_none() {
            self.resource_state(id, "missing_storage")?;
            return Err(Error::Unavailable);
        }
        let credentials = self.credentials(id, !volume)?;
        self.exchange(id)?;
        self.mark(id, "volume_known")?;
        check()?;
        let state = match self
            .runtime
            .ensure(id, &credentials.superuser, recovery || !runtime)
            .await
        {
            Ok(state) => state,
            Err(Error::Conflict) => {
                self.resource_state(id, "recovery_required")?;
                return Err(Error::Unavailable);
            }
            Err(error) => {
                self.resource_state(id, "failed")?;
                return Err(error);
            }
        };
        self.mark(id, "runtime_known")?;
        let mut state = state;
        for _ in 0..150 {
            check()?;
            if state == "ready" {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let found = self.runtime.inspect(id).await?.ok_or(Error::Unavailable)?;
            if found["State"]["Health"]["Status"] == "healthy" {
                state = "ready";
            }
        }
        if state != "ready" {
            self.resource_state(id, "failed")?;
            return Err(Error::Unavailable);
        }
        check()?;
        if !bootstrapped {
            self.bootstrap(id).await?;
            self.mark(id, "bootstrapped")?;
        }
        let probe = self.connect(id, RoleKind::Reader, DATABASE).await?;
        probe
            .batch_execute("SELECT 1")
            .await
            .map_err(database_error)?;
        check()?;
        self.resource_state(id, "ready")?;
        Ok(json!({"resource_id":id,"state":"ready"}))
    }
    async fn running(&self, id: &str) -> Result<()> {
        let (volume, _, bootstrapped) = self.backend(id)?;
        if !volume || !bootstrapped || self.runtime.volume(id, false).await?.is_none() {
            return Err(Error::Conflict);
        }
        let found = self.runtime.inspect(id).await?.ok_or(Error::Unavailable)?;
        if found["State"]["Running"] != true {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    async fn schema(&self, id: &str) -> Result<Value> {
        let client = self.connect(id, RoleKind::Reader, DATABASE).await?;
        let rows = tokio::time::timeout(QUERY_TIMEOUT, client.query(
            "SELECT to_jsonb(t) FROM (SELECT c.table_name, jsonb_agg(jsonb_build_object('name',c.column_name,'type',c.data_type,'nullable',c.is_nullable='YES') ORDER BY c.ordinal_position) AS columns, (SELECT coalesce(jsonb_agg(jsonb_build_object('name',i.indexname,'definition',i.indexdef)),'[]'::jsonb) FROM pg_indexes i WHERE i.schemaname='public' AND i.tablename=c.table_name) AS indexes FROM information_schema.columns c WHERE c.table_schema='public' GROUP BY c.table_name ORDER BY c.table_name LIMIT 500) t",
            &[],
        )).await.map_err(|_| Error::Unavailable)?.map_err(database_error)?;
        let tables: Vec<Value> = rows.iter().map(|r| r.get::<_, Value>(0)).collect();
        Ok(json!({"resource_id":id,"tables":tables}))
    }
    async fn query(&self, id: &str, sql: &str, parameters: &Value) -> Result<Value> {
        let sql = gate(
            sql,
            &["select", "with", "values", "table"],
            &["into", "for"],
        )?;
        let values = parameters
            .as_array()
            .ok_or(Error::Invalid)?
            .iter()
            .map(parameter)
            .collect::<Result<Vec<_>>>()?;
        let client = self.connect(id, RoleKind::Reader, DATABASE).await?;
        let wrapped = format!(
            "SELECT to_jsonb(q) FROM ({sql}) AS q LIMIT {}",
            MAX_ROWS + 1
        );
        let work = async {
            client
                .batch_execute("BEGIN READ ONLY")
                .await
                .map_err(database_error)?;
            let types = vec![tokio_postgres::types::Type::UNKNOWN; values.len()];
            let statement = client
                .prepare_typed(&wrapped, &types)
                .await
                .map_err(database_error)?;
            let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = values
                .iter()
                .map(|v| v as &(dyn tokio_postgres::types::ToSql + Sync))
                .collect();
            let rows = client
                .query(&statement, &refs)
                .await
                .map_err(database_error)?;
            let _ = client.batch_execute("ROLLBACK").await;
            Ok::<_, Error>(rows)
        };
        let rows = tokio::time::timeout(QUERY_TIMEOUT, work)
            .await
            .map_err(|_| Error::Unavailable)??;
        let truncated = rows.len() > MAX_ROWS;
        let mut output = Vec::new();
        let mut size = 0;
        for row in rows.iter().take(MAX_ROWS) {
            let value: Value = row.get(0);
            size += value.to_string().len();
            if size > MAX_RESPONSE {
                return Err(Error::Invalid);
            }
            output.push(value);
        }
        Ok(json!({"resource_id":id,"rows":output,"truncated":truncated}))
    }
    async fn mutate(&self, id: &str, sql: &str, parameters: &Value) -> Result<Value> {
        let sql = gate(sql, &["insert", "update", "delete"], &[])?;
        let values = parameters
            .as_array()
            .ok_or(Error::Invalid)?
            .iter()
            .map(parameter)
            .collect::<Result<Vec<_>>>()?;
        let mut client = self.connect(id, RoleKind::Writer, DATABASE).await?;
        let work = async {
            let tx = client.transaction().await.map_err(database_error)?;
            let types = vec![tokio_postgres::types::Type::UNKNOWN; values.len()];
            let statement = tx
                .prepare_typed(&sql, &types)
                .await
                .map_err(database_error)?;
            let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = values
                .iter()
                .map(|v| v as &(dyn tokio_postgres::types::ToSql + Sync))
                .collect();
            let affected = tx
                .execute(&statement, &refs)
                .await
                .map_err(database_error)?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            Ok::<_, Error>(affected)
        };
        let affected = tokio::time::timeout(MUTATE_TIMEOUT, work)
            .await
            .map_err(|_| Error::Unavailable)??;
        Ok(json!({"resource_id":id,"rows_affected":affected}))
    }
    async fn plan(&self, id: &str, plan: &Value) -> Result<Value> {
        let statements = compile_plan(plan)?;
        let mut client = self.connect(id, RoleKind::Owner, DATABASE).await?;
        let work = async {
            let tx = client.transaction().await.map_err(database_error)?;
            tx.batch_execute("SET LOCAL ROLE db_owner")
                .await
                .map_err(database_error)?;
            for statement in &statements {
                tx.batch_execute(statement).await.map_err(database_error)?;
            }
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            Ok::<_, Error>(())
        };
        tokio::time::timeout(PLAN_TIMEOUT, work)
            .await
            .map_err(|_| Error::Unavailable)??;
        Ok(json!({"resource_id":id,"statements":statements.len()}))
    }
    /// Files move through the per-resource exchange directory: the database
    /// container sees it at `/exchange`, the control plane under its data root.
    fn exchange(&self, id: &str) -> Result<PathBuf> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.root.join("exchange").join(id);
        match std::fs::create_dir(&path) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err(Error::Unavailable),
        }
        let metadata = std::fs::symlink_metadata(&path).map_err(|_| Error::Unavailable)?;
        if !metadata.is_dir() {
            return Err(Error::Unavailable);
        }
        // The container's postgres user (999) must create and read dump files here.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o733))
            .map_err(|_| Error::Unavailable)?;
        Ok(path)
    }
    fn sweep(&self, id: &str, keep: Option<&str>) {
        if let Ok(entries) = std::fs::read_dir(self.root.join("exchange").join(id)) {
            for entry in entries.flatten() {
                if keep.is_none_or(|k| entry.file_name() != k) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
    async fn backup(&self, id: &str, check: Recheck<'_>) -> Result<Value> {
        let exchange = self.exchange(id)?;
        self.sweep(id, None);
        let credentials = self.credentials(id, false)?;
        let env = vec![format!("PGPASSWORD={}", credentials.owner)];
        let backup_id = Uuid::new_v4().to_string();
        let file = format!("backup-{backup_id}.dump");
        let target = format!("/exchange/{file}");
        let (code, text) = self
            .runtime
            .exec(
                id,
                &[
                    "pg_dump",
                    "-Fc",
                    "-h",
                    "/var/run/postgresql",
                    "-U",
                    "owner_login",
                    "-d",
                    DATABASE,
                    "-f",
                    &target,
                ],
                &env,
            )
            .await?;
        if code != 0 {
            self.sweep(id, None);
            return Err(if text.contains("permission denied") {
                Error::Denied
            } else {
                Error::Unavailable
            });
        }
        check().map_err(|_| Error::Unavailable)?;
        let source = exchange.join(&file);
        let metadata = std::fs::symlink_metadata(&source).map_err(|_| Error::Unavailable)?;
        if !metadata.is_file() || metadata.len() > MAX_BACKUP {
            self.sweep(id, None);
            return Err(Error::Unavailable);
        }
        let mut hasher = Sha256::new();
        let mut reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&source)
            .map_err(|_| Error::Unavailable)?;
        let mut buffer = vec![0u8; 1 << 20];
        let mut bytes = 0u64;
        loop {
            let n = reader.read(&mut buffer).map_err(|_| Error::Unavailable)?;
            if n == 0 {
                break;
            }
            bytes += n as u64;
            hasher.update(&buffer[..n]);
        }
        drop(reader);
        let digest = format!("{:x}", hasher.finalize());
        let destination = self.root.join("backups").join(format!("{backup_id}.dump"));
        std::fs::rename(&source, &destination).map_err(|_| Error::Unavailable)?;
        let stored = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&destination)
            .map_err(|_| Error::Unavailable)?;
        stored.sync_all().map_err(|_| Error::Unavailable)?;
        self.catalog
            .lock()
            .map_err(|_| Error::Unavailable)?
            .db
            .execute(
                "INSERT INTO database_backups(id,resource,created,bytes,digest) VALUES(?,?,?,?,?)",
                params![
                    backup_id,
                    id,
                    jsonwebtoken::get_current_timestamp(),
                    crate::safe::i64_of(bytes),
                    digest
                ],
            )?;
        Ok(json!({"resource_id":id,"backup_id":backup_id,"bytes":bytes,"sha256":digest}))
    }
    async fn restore(&self, id: &str, backup_id: &str, check: Recheck<'_>) -> Result<Value> {
        let backup_id = Uuid::parse_str(backup_id)
            .map_err(|_| Error::Invalid)?
            .to_string();
        let (source, bytes, digest): (String, i64, String) = {
            let db = self.catalog.lock().map_err(|_| Error::Unavailable)?;
            let row = db
                .db
                .query_row(
                    "SELECT b.resource,b.bytes,b.digest FROM database_backups b JOIN resources s ON s.id=b.resource JOIN resources t ON t.id=? WHERE b.id=? AND s.owner=t.owner",
                    params![id, backup_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            row.ok_or(Error::Missing)?
        };
        // Restores land only in an empty, separately provisioned database.
        let probe = self.connect(id, RoleKind::Reader, DATABASE).await?;
        let tables: i64 = probe
            .query_one(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'",
                &[],
            )
            .await
            .map_err(database_error)?
            .get(0);
        if tables != 0 || source == id {
            return Err(Error::Conflict);
        }
        drop(probe);
        let path = self.root.join("backups").join(format!("{backup_id}.dump"));
        let mut data = Vec::new();
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| Error::Unavailable)?
            .take(MAX_BACKUP + 1)
            .read_to_end(&mut data)
            .map_err(|_| Error::Unavailable)?;
        if crate::safe::i64_of(data.len()) != bytes
            || format!("{:x}", Sha256::digest(&data)) != digest
        {
            return Err(Error::Unavailable);
        }
        check()?;
        let exchange = self.exchange(id)?;
        self.sweep(id, None);
        let file = format!("restore-{backup_id}.dump");
        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(exchange.join(&file))
            .map_err(|_| Error::Unavailable)?;
        staged.write_all(&data).map_err(|_| Error::Unavailable)?;
        staged.sync_all().map_err(|_| Error::Unavailable)?;
        drop(staged);
        drop(data);
        let target = format!("/exchange/{file}");
        let credentials = self.credentials(id, false)?;
        let env = vec![format!("PGPASSWORD={}", credentials.owner)];
        let (code, _) = self
            .runtime
            .exec(
                id,
                &[
                    "pg_restore",
                    "--no-owner",
                    "--no-privileges",
                    "--role=db_owner",
                    "--exit-on-error",
                    "--single-transaction",
                    "-h",
                    "/var/run/postgresql",
                    "-U",
                    "owner_login",
                    "-d",
                    DATABASE,
                    &target,
                ],
                &env,
            )
            .await?;
        self.sweep(id, None);
        if code != 0 {
            return Err(Error::Unavailable);
        }
        Ok(json!({"resource_id":id,"restored_from":source,"backup_id":backup_id}))
    }
    async fn inspect(&self, id: &str) -> Result<Value> {
        let (volume, runtime, bootstrapped) = self.backend(id)?;
        let state = {
            let db = self.catalog.lock().map_err(|_| Error::Unavailable)?;
            db.db
                .query_row("SELECT state FROM resources WHERE id=?", [id], |r| {
                    r.get::<_, String>(0)
                })?
        };
        let found = self.runtime.inspect(id).await?;
        let running = found
            .as_ref()
            .is_some_and(|v| v["State"]["Running"] == true);
        let healthy = found
            .as_ref()
            .is_some_and(|v| v["State"]["Health"]["Status"] == "healthy");
        let size = if running && bootstrapped {
            match self.connect(id, RoleKind::Reader, DATABASE).await {
                Ok(client) => client
                    .query_one("SELECT pg_database_size(current_database())", &[])
                    .await
                    .ok()
                    .map(|r| r.get::<_, i64>(0)),
                Err(_) => None,
            }
        } else {
            None
        };
        let backups: Vec<Value> = {
            let db = self.catalog.lock().map_err(|_| Error::Unavailable)?;
            let mut stmt = db.db.prepare(
                "SELECT id,created,bytes,digest FROM database_backups WHERE resource=? ORDER BY created DESC LIMIT 50",
            )?;
            stmt
                .query_map([id], |r| {
                    Ok(json!({"backup_id":r.get::<_,String>(0)?,"created":r.get::<_,i64>(1)?,"bytes":r.get::<_,i64>(2)?,"sha256":r.get::<_,String>(3)?}))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        Ok(json!({
            "resource_id":id,"state":state,"volume_known":volume,"runtime_known":runtime,"bootstrapped":bootstrapped,
            "running":running,"healthy":healthy,"database":DATABASE,"size_bytes":size,
            "roles":{"owner":"owner_login","writer":"writer_login","reader":"reader_login"},
            "limits":{"memory_bytes":536870912,"cpus":1,"pids":128,"connections":8,"max_rows":MAX_ROWS,"max_response_bytes":MAX_RESPONSE,
                      "reader_statement_timeout":"15s","writer_statement_timeout":"30s","owner_statement_timeout":"120s"},
            "backups":backups}))
    }
    async fn delete(&self, id: &str, check: Recheck<'_>) -> Result<Value> {
        let runtime = self.runtime.inspect(id).await;
        let runtime = match runtime {
            Ok(v) => v,
            Err(Error::Conflict) => Some(Value::Null),
            Err(e) => return Err(e),
        };
        let volume = self
            .runtime
            .volume(id, false)
            .await
            .unwrap_or(Some(Value::Null));
        check()?;
        let name = Runtime::container(id);
        if runtime.is_some() {
            self.runtime
                .call(
                    reqwest::Method::DELETE,
                    &format!("/containers/{name}?force=true"),
                    None,
                )
                .await?;
        }
        check().map_err(|_| Error::Unavailable)?;
        if volume.is_some() {
            self.runtime
                .call(reqwest::Method::DELETE, &format!("/volumes/{name}"), None)
                .await?;
        }
        check().map_err(|_| Error::Unavailable)?;
        match std::fs::remove_file(self.root.join(format!("{id}.secret"))) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(Error::Unavailable),
        }
        let backups: Vec<String> = {
            let db = self.catalog.lock().map_err(|_| Error::Unavailable)?;
            let mut stmt = db
                .db
                .prepare("SELECT id FROM database_backups WHERE resource=?")?;
            stmt.query_map([id], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        for backup in &backups {
            match std::fs::remove_file(self.root.join("backups").join(format!("{backup}.dump"))) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err(Error::Unavailable),
            }
        }
        self.sweep(id, None);
        match std::fs::remove_dir(self.root.join("exchange").join(id)) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(Error::Unavailable),
        }
        let db = self.catalog.lock().map_err(|_| Error::Unavailable)?;
        db.db
            .execute("DELETE FROM database_backups WHERE resource=?", [id])?;
        db.db
            .execute("DELETE FROM database_backends WHERE id=?", [id])?;
        db.db.execute(
            "UPDATE resources SET state='deleted',revision=revision+1 WHERE id=? AND state!='deleted'",
            [id],
        )?;
        self.limits
            .lock()
            .map_err(|_| Error::Unavailable)?
            .remove(id);
        Ok(json!({"resource_id":id,"state":"deleted"}))
    }
    async fn perform(
        &self,
        id: Uuid,
        operation: Uuid,
        command: Option<Command>,
        check: Recheck<'_>,
    ) -> Result<Value> {
        let id = id.to_string();
        let lifecycle = command.is_none()
            || matches!(
                command,
                Some(
                    Command::Recover
                        | Command::Delete { .. }
                        | Command::DatabaseSchemaPlan { .. }
                        | Command::DatabaseBackup
                        | Command::DatabaseRestore { .. }
                )
            );
        let _gate = if lifecycle {
            Some(self.gate.acquire().await.map_err(|_| Error::Unavailable)?)
        } else {
            None
        };
        check()?;
        match command {
            None => {
                self.catalog.lock().map_err(|_| Error::Unavailable)?.db.execute(
                    "INSERT INTO database_backends(id,created) SELECT r.id,? FROM resources r JOIN operations o ON o.resource=r.id WHERE r.id=? AND r.kind='\"database\"' AND o.id=? ON CONFLICT(id) DO NOTHING",
                    params![jsonwebtoken::get_current_timestamp(), id, operation.to_string()],
                )?;
                self.quota(&id)?;
                self.reconcile(&id, false, check).await
            }
            Some(Command::Recover) => self.reconcile(&id, true, check).await,
            Some(Command::Inspect) => self.inspect(&id).await,
            Some(Command::Delete { .. }) => self.delete(&id, check).await,
            Some(command) => {
                self.running(&id).await?;
                let limits = self.limits(&id)?;
                let (_read, _write) = match &command {
                    Command::DatabaseSchema | Command::DatabaseQuery { .. } => (
                        Some(
                            limits
                                .reads
                                .clone()
                                .try_acquire_owned()
                                .map_err(|_| Error::Busy)?,
                        ),
                        None,
                    ),
                    _ => (
                        None,
                        Some(
                            limits
                                .writes
                                .clone()
                                .try_acquire_owned()
                                .map_err(|_| Error::Busy)?,
                        ),
                    ),
                };
                check()?;
                let committed = matches!(
                    command,
                    Command::DatabaseMutate { .. } | Command::DatabaseSchemaPlan { .. }
                );
                let result = match command {
                    Command::DatabaseSchema => self.schema(&id).await?,
                    Command::DatabaseQuery { sql, parameters } => {
                        self.query(&id, &sql, &parameters).await?
                    }
                    Command::DatabaseMutate { sql, parameters } => {
                        self.mutate(&id, &sql, &parameters).await?
                    }
                    Command::DatabaseSchemaPlan { plan } => self.plan(&id, &plan).await?,
                    Command::DatabaseBackup => self.backup(&id, check).await?,
                    Command::DatabaseRestore { backup_id } => {
                        self.restore(&id, &backup_id, check).await?
                    }
                    _ => return Err(Error::Invalid),
                };
                match check() {
                    Ok(()) => Ok(result),
                    // The transaction committed: the effect is certain, and the caller observes
                    // the cancel request at its next checkpoint rather than through ambiguity.
                    Err(Error::Cancelled) if committed => Ok(result),
                    Err(_) => Err(Error::Unavailable),
                }
            }
        }
    }
}
impl ResourceAdapter for Databases {
    fn kind(&self) -> Kind {
        Kind::Database
    }
    fn execute<'a>(
        &'a self,
        resource: Uuid,
        operation: Uuid,
        command: Option<Command>,
        check: Recheck<'a>,
    ) -> AdapterFuture<'a> {
        Box::pin(self.perform(resource, operation, command, check))
    }
    fn probe<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        // Docker reachability only; `/version` answers JSON unlike `/_ping`.
        Box::pin(async move {
            self.runtime
                .call(reqwest::Method::GET, "/version", None)
                .await
                .is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_accepts_bounded_reads() {
        let sql = gate(
            "SELECT id, name -- comment\nFROM people WHERE name = 'x;y' AND id = $1;",
            &["select", "with"],
            &["into", "for"],
        )
        .unwrap();
        assert_eq!(
            sql,
            "SELECT id, name  \nFROM people WHERE name = 'x;y' AND id = $1"
        );
        assert!(
            gate(
                "WITH t AS (SELECT 1) SELECT * FROM t",
                &["select", "with"],
                &[]
            )
            .is_ok()
        );
    }
    #[test]
    fn gate_rejects_administrative_shapes() {
        for sql in [
            "SELECT 1; SELECT 2",
            "BEGIN",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT * FROM t FOR UPDATE",
            "SELECT * INTO t2 FROM t",
            "COPY t FROM '/x'",
            "SET ROLE db_owner",
            "DO $$ BEGIN END $$",
            "DO 'BEGIN END'",
            "SELECT set_config('a','b',false)",
            "SELECT E'\\x'",
            "DELETE FROM t",
            "/* unterminated",
            "SELECT 'open",
            "",
            "SELECT lo_import('/x')",
            "SELECT current_setting('x')",
            "CREATE TABLE t(a int)",
            "GRANT ALL ON t TO PUBLIC",
        ] {
            assert!(
                gate(sql, &["select", "with"], &["into", "for"]).is_err(),
                "{sql}"
            );
        }
        assert!(
            gate(
                "INSERT INTO t VALUES ($1)",
                &["insert", "update", "delete"],
                &[]
            )
            .is_ok()
        );
        assert!(gate("TRUNCATE t", &["insert", "update", "delete"], &[]).is_err());
        assert!(
            gate(
                "ALTER TABLE t ADD c int",
                &["insert", "update", "delete"],
                &[]
            )
            .is_err()
        );
    }
    #[test]
    fn plans_compile_to_fixed_ddl() {
        let plan = json!({"steps":[
            {"create_table":{"name":"people","columns":[
                {"name":"id","type":"bigint","primary_key":true},
                {"name":"email","type":"text","nullable":false},
                {"name":"meta","type":"jsonb"}],
                "indexes":[{"name":"people_email","columns":["email"],"unique":true}]}},
            {"add_column":{"table":"people","column":{"name":"born","type":"date"}}},
            {"create_index":{"table":"people","index":{"name":"people_born","columns":["born"]}}},
            {"drop_table":{"name":"old"}}]});
        let statements = compile_plan(&plan).unwrap();
        assert_eq!(
            statements,
            vec![
                "CREATE TABLE \"people\" (\"id\" bigint PRIMARY KEY, \"email\" text NOT NULL, \"meta\" jsonb)",
                "CREATE UNIQUE INDEX \"people_email\" ON \"people\" (\"email\")",
                "ALTER TABLE \"people\" ADD COLUMN \"born\" date",
                "CREATE INDEX \"people_born\" ON \"people\" (\"born\")",
                "DROP TABLE \"old\"",
            ]
        );
    }
    #[test]
    fn plans_reject_unknown_shapes() {
        for plan in [
            json!({"steps":[]}),
            json!({"steps":[{"create_table":{"name":"Bad Name","columns":[{"name":"a","type":"text"}]}}]}),
            json!({"steps":[{"create_table":{"name":"t","columns":[{"name":"a","type":"serial"}]}}]}),
            json!({"steps":[{"create_table":{"name":"pg_t","columns":[{"name":"a","type":"text"}]}}]}),
            json!({"steps":[{"create_table":{"name":"t","columns":[{"name":"a","type":"text","primary_key":true},{"name":"b","type":"text","primary_key":true}]}}]}),
            json!({"steps":[{"raw":{"sql":"DROP DATABASE app"}}]}),
            json!({"steps":[{"add_column":{"table":"t","column":{"name":"a","type":"text","primary_key":true}}}]}),
            json!({"steps":[{"create_index":{"table":"t","index":{"name":"i","columns":[]}}}]}),
            json!({"steps":[{"drop_table":{"name":"t\"; DROP DATABASE app; --"}}]}),
        ] {
            assert!(compile_plan(&plan).is_err(), "{plan}");
        }
    }
    #[test]
    fn parameters_become_untyped_text() {
        assert_eq!(parameter(&json!(null)).unwrap().0, None);
        assert_eq!(parameter(&json!(3)).unwrap().0.as_deref(), Some("3"));
        assert_eq!(parameter(&json!(true)).unwrap().0.as_deref(), Some("true"));
        assert_eq!(parameter(&json!("x")).unwrap().0.as_deref(), Some("x"));
        assert_eq!(
            parameter(&json!({"a":1})).unwrap().0.as_deref(),
            Some("{\"a\":1}")
        );
        use tokio_postgres::types::ToSql;
        assert!(Param::accepts(&tokio_postgres::types::Type::INT8));
        assert!(matches!(
            Param(Some("1".into())).encode_format(&tokio_postgres::types::Type::INT8),
            tokio_postgres::types::Format::Text
        ));
        assert!(parameter(&json!("a\0b")).is_err());
    }
}
