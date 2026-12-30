//! Human approvals for gated catalog tools, held by discord-link.
//!
//! A record pins one tool call: the canonical arguments and the target fields a
//! service can check (`bind`). It is approved or declined once, then consumed once
//! when a task bundle is minted for it. The bot reports who clicked; Discord clicks
//! are not independently verifiable, so this defends against the model (or a bot
//! path that skips approval) reaching a gated effect, not against a compromised bot.
use crate::{
    Error, Result,
    identity_api::{IdentityApi, Person, current, discord, live},
    identity_signing::now_ns,
    identity_writes::audit,
    tool_catalog::{Caller, ToolCatalog},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

/// A pending request waits this long for a decision.
const PENDING_TTL: u64 = 900;
/// An approval must be used this soon after it is granted.
const APPROVED_TTL: u64 = 600;
/// Terminal records are kept this long for `/approvals` history, then pruned.
const RETAIN: u64 = 7 * 86_400;
const PENDING_PER_PRINCIPAL: u64 = 20;
const MAX_ARGS: usize = 16_384;
/// One card line; the bot sanitizes again and attaches the exact payload when longer.
const CARD_VALUE: usize = 1_500;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tool_approval (
  id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  discord_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  args TEXT NOT NULL,
  bind TEXT NOT NULL,
  card TEXT NOT NULL,
  origin TEXT NOT NULL,
  state TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_by TEXT,
  decided_at INTEGER,
  consumed_at INTEGER
);
CREATE INDEX IF NOT EXISTS tool_approval_principal ON tool_approval(principal_id, state);
";

/// How `/task-bundles` treats bundles that name a catalog tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Tool names are accepted and recorded; nothing is checked.
    Off,
    /// Violations are counted and logged; the bundle is still minted.
    Monitor,
    /// Violations refuse the bundle.
    Enforce,
}
impl Mode {
    pub(crate) fn from_environment() -> Result<Self> {
        match std::env::var("CONTROL_APPROVALS").as_deref() {
            Err(_) | Ok("") | Ok("off") => Ok(Self::Off),
            Ok("monitor") => Ok(Self::Monitor),
            Ok("enforce") => Ok(Self::Enforce),
            Ok(_) => Err(Error::Unavailable),
        }
    }
}

/// Approval events for `control_plane_tool_approvals_total{event=...}`.
#[derive(Clone, Copy)]
pub enum Event {
    Created,
    Approved,
    Declined,
    Cancelled,
    Consumed,
    Violation,
    Refused,
}

// Same canonical form as the task manifest, so identical calls compare equal.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort();
            format!(
                "{{{}}}",
                keys.into_iter()
                    .map(|key| format!("{}: {}", json!(key), canonical(&map[key])))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
        Value::Array(v) => format!(
            "[{}]",
            v.iter().map(canonical).collect::<Vec<_>>().join(", ")
        ),
        _ => value.to_string(),
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn canonical_for_fuzzing(value: &Value) -> String {
    canonical(value)
}

fn now() -> u64 {
    jsonwebtoken::get_current_timestamp()
}

/// Settle every record whose window has passed, and drop old terminal ones.
fn sweep(db: &Connection, at: u64) -> Result<()> {
    db.execute(
        "UPDATE tool_approval SET state='expired' WHERE state IN ('pending','approved') AND expires_at<=?",
        [at],
    )?;
    db.execute(
        "DELETE FROM tool_approval WHERE state NOT IN ('pending','approved') AND created_at<?",
        [at.saturating_sub(RETAIN)],
    )?;
    Ok(())
}

fn valid_id(id: &str) -> bool {
    id.len() == 16
        && id.starts_with("APR-")
        && crate::safe::part(id, 4..)
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}

/// Who may decide or cancel a record: the person who asked, or a live admin.
pub(crate) fn may_settle(record_principal: &str, who: &Person) -> bool {
    record_principal == who.principal || who.tier == "admin"
}

fn curator(alias: &str) -> bool {
    let owner = std::env::var("LINK_PUBLIC_CORPUS_OWNER").unwrap_or_default();
    let owner = owner.trim();
    !owner.is_empty() && alias.eq_ignore_ascii_case(owner)
}

fn line(value: &Value) -> String {
    let text = match value {
        Value::String(s) => s.clone(),
        other => canonical(other),
    };
    if text.chars().count() > CARD_VALUE {
        text.chars().take(CARD_VALUE).collect::<String>() + "…"
    } else {
        text
    }
}

/// Check the arguments against the tool's schema keys and pin the bound fields.
/// Returns the plain card shown in the `/approvals` queue and to the bridge.
pub(crate) fn pin(
    tool: &Value,
    args: &Map<String, Value>,
    bind: &Map<String, Value>,
    curator: bool,
) -> Result<Value> {
    let gate = tool["gate"].as_object().ok_or(Error::Invalid)?;
    let properties = tool["spec"]["parameters"]["properties"]
        .as_object()
        .ok_or(Error::Unavailable)?;
    let required = tool["spec"]["parameters"]["required"]
        .as_array()
        .ok_or(Error::Unavailable)?;
    if !args.keys().all(|k| properties.contains_key(k))
        || !required
            .iter()
            .all(|k| k.as_str().is_some_and(|k| args.contains_key(k)))
    {
        return Err(Error::Invalid);
    }
    // Curated writes name their resolved scope; only the curator may write `shared`.
    if tool["curated"] == true {
        match args.get("scope").and_then(Value::as_str) {
            Some("private") => {}
            Some("shared") if curator => {}
            Some("shared") => return Err(Error::Denied),
            _ => return Err(Error::Invalid),
        }
    }
    let entries = gate["bind"].as_array().ok_or(Error::Unavailable)?;
    let fields: BTreeSet<&str> = entries.iter().filter_map(|e| e["field"].as_str()).collect();
    if bind.len() != fields.len() || !bind.keys().all(|k| fields.contains(k.as_str())) {
        return Err(Error::Invalid);
    }
    for entry in entries {
        let field = entry["field"].as_str().ok_or(Error::Unavailable)?;
        let value = &bind[field];
        if let Some(arg) = entry["arg"].as_str() {
            let expected = args
                .get(arg)
                .or(entry.get("default"))
                .ok_or(Error::Invalid)?;
            if value != expected {
                return Err(Error::Invalid);
            }
        } else {
            let pattern = entry["derived"].as_str().ok_or(Error::Unavailable)?;
            let text = value.as_str().ok_or(Error::Invalid)?;
            if !regex::Regex::new(pattern)
                .map_err(|_| Error::Unavailable)?
                .is_match(text)
            {
                return Err(Error::Invalid);
            }
        }
    }
    let lines: Vec<Value> = gate["card"]["show"]
        .as_array()
        .ok_or(Error::Unavailable)?
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|name| {
            bind.get(name)
                .or_else(|| args.get(name))
                .map(|v| json!([name, line(v)]))
        })
        .collect();
    Ok(json!({"title": gate["card"]["title"], "lines": lines}))
}

fn view(row: &rusqlite::Row) -> rusqlite::Result<Value> {
    let parse = |i: usize| -> rusqlite::Result<Value> {
        Ok(serde_json::from_str(&row.get::<_, String>(i)?).unwrap_or(Value::Null))
    };
    Ok(json!({
        "id": row.get::<_, String>(0)?,
        "tool": row.get::<_, String>(1)?,
        "args": parse(2)?,
        "bind": parse(3)?,
        "card": parse(4)?,
        "origin": row.get::<_, String>(5)?,
        "state": row.get::<_, String>(6)?,
        "created_at": row.get::<_, u64>(7)?,
        "expires_at": row.get::<_, u64>(8)?,
        "requested_by": row.get::<_, String>(9)?,
    }))
}
const COLUMNS: &str =
    "id,tool,args,bind,card,origin,state,created_at,expires_at,discord_id,principal_id";

fn record(db: &Connection, id: &str) -> Result<(Value, String)> {
    db.query_row(
        &format!("SELECT {COLUMNS} FROM tool_approval WHERE id=?"),
        [id],
        |r| Ok((view(r)?, r.get::<_, String>(10)?)),
    )
    .optional()?
    .ok_or(Error::Missing)
}

/// Resolve the requester's live identity exactly as `/task-bundles` does.
fn person(api: &IdentityApi, db: &Connection, id: &str) -> Result<Person> {
    let person = live(db, discord(id)?)?;
    let ns = now_ns()?;
    current(db, &[&person.alias, &person.principal], ns)?;
    crate::task_auth::require_current(&api.revocations, &[&person.alias, &person.principal], ns)?;
    Ok(person)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    discord_id: String,
    tool: String,
    args: Map<String, Value>,
    bind: Map<String, Value>,
    #[serde(default = "public")]
    workspace: String,
    #[serde(default = "discord_origin")]
    origin: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Who {
    discord_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    discord_id: String,
    approve: bool,
}
fn public() -> String {
    "public".into()
}
fn discord_origin() -> String {
    "discord".into()
}

fn body<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
    serde_json::from_slice(bytes).map_err(|_| Error::Invalid)
}

impl IdentityApi {
    fn catalog(&self) -> Result<&ToolCatalog> {
        self.tools.as_ref().ok_or(Error::Unavailable)
    }

    /// `POST /approvals`: open (or reuse) the record for one gated tool call.
    pub(crate) fn approval_create(&self, db: &Connection, bytes: &[u8]) -> Result<Value> {
        let req: Create = body(bytes)?;
        let catalog = self.catalog()?;
        if !["public", "private"].contains(&req.workspace.as_str())
            || !["discord", "bridge"].contains(&req.origin.as_str())
        {
            return Err(Error::Invalid);
        }
        let person = person(self, db, &req.discord_id)?;
        let tool = catalog.tool(&req.tool).ok_or(Error::Invalid)?;
        let caller = Caller {
            person: &person,
            curator: curator(&person.alias),
            private: req.workspace == "private",
        };
        if !catalog.offers(&caller, &req.tool)? {
            return Err(Error::Denied);
        }
        let card = pin(tool, &req.args, &req.bind, caller.curator)?;
        let args = canonical(&Value::Object(req.args));
        let bind = canonical(&Value::Object(req.bind));
        if args.len() > MAX_ARGS || bind.len() > MAX_ARGS {
            return Err(Error::Invalid);
        }
        let at = now();
        sweep(db, at)?;
        // The same call asked again (a resumed turn, the bridge re-asking) reuses its record.
        let existing = db
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM tool_approval WHERE principal_id=? AND tool=? AND args=? AND bind=? AND state IN ('pending','approved') ORDER BY created_at DESC LIMIT 1"
                ),
                params![person.principal, req.tool, args, bind],
                view,
            )
            .optional()?;
        if let Some(existing) = existing {
            return Ok(existing);
        }
        let pending: u64 = db.query_row(
            "SELECT count(*) FROM tool_approval WHERE principal_id=? AND state='pending'",
            [&person.principal],
            |r| r.get(0),
        )?;
        if pending >= PENDING_PER_PRINCIPAL {
            return Err(Error::Busy);
        }
        let id = format!(
            "APR-{}",
            crate::safe::hex_prefix(uuid::Uuid::new_v4().simple(), 12)
        );
        db.execute(
            "INSERT INTO tool_approval(id,principal_id,discord_id,tool,args,bind,card,origin,state,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,'pending',?,?)",
            params![
                id,
                person.principal,
                req.discord_id,
                req.tool,
                args,
                bind,
                card.to_string(),
                req.origin,
                at,
                at + PENDING_TTL
            ],
        )?;
        audit(
            db,
            &req.discord_id,
            Some(&person.alias),
            "approval.create",
            Some(&id),
            &req.tool,
        )?;
        crate::metrics::approval(Event::Created);
        Ok(record(db, &id)?.0)
    }

    /// `POST /approvals/list`: the caller's own open and recent records; admins see
    /// every pending record.
    pub(crate) fn approval_list(&self, db: &Connection, bytes: &[u8]) -> Result<Value> {
        let req: Who = body(bytes)?;
        let person = person(self, db, &req.discord_id)?;
        sweep(db, now())?;
        let sql = format!(
            "SELECT {COLUMNS} FROM tool_approval WHERE principal_id=?1 OR (?2 AND state='pending') ORDER BY created_at DESC LIMIT 50"
        );
        let mut statement = db.prepare(&sql)?;
        let rows = statement
            .query_map(params![person.principal, person.tier == "admin"], view)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({"approvals": rows}))
    }

    /// `POST /approvals/{id}/decision`: the requester, or a live admin, decides once.
    pub(crate) fn approval_decide(&self, db: &Connection, id: &str, bytes: &[u8]) -> Result<Value> {
        let req: Decision = body(bytes)?;
        if !valid_id(id) {
            return Err(Error::Invalid);
        }
        let decider = person(self, db, &req.discord_id)?;
        let at = now();
        sweep(db, at)?;
        let (record_view, principal) = record(db, id)?;
        if !may_settle(&principal, &decider) {
            return Err(Error::Denied);
        }
        let (state, expires) = if req.approve {
            ("approved", at + APPROVED_TTL)
        } else {
            ("declined", record_view["expires_at"].as_u64().unwrap_or(at))
        };
        let changed = db.execute(
            "UPDATE tool_approval SET state=?, decided_by=?, decided_at=?, expires_at=? WHERE id=? AND state='pending'",
            params![state, decider.principal, at, expires, id],
        )?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        audit(
            db,
            &req.discord_id,
            Some(&decider.alias),
            if req.approve {
                "approval.approve"
            } else {
                "approval.decline"
            },
            Some(id),
            record_view["tool"].as_str().unwrap_or_default(),
        )?;
        crate::metrics::approval(if req.approve {
            Event::Approved
        } else {
            Event::Declined
        });
        Ok(record(db, id)?.0)
    }

    /// `POST /approvals/{id}/cancel`: withdraw an open record (requester or admin).
    pub(crate) fn approval_cancel(&self, db: &Connection, id: &str, bytes: &[u8]) -> Result<Value> {
        let req: Who = body(bytes)?;
        if !valid_id(id) {
            return Err(Error::Invalid);
        }
        let who = person(self, db, &req.discord_id)?;
        sweep(db, now())?;
        let (_, principal) = record(db, id)?;
        if !may_settle(&principal, &who) {
            return Err(Error::Denied);
        }
        if db.execute(
            "UPDATE tool_approval SET state='cancelled' WHERE id=? AND state IN ('pending','approved')",
            [id],
        )? != 1
        {
            return Err(Error::Conflict);
        }
        audit(
            db,
            &req.discord_id,
            Some(&who.alias),
            "approval.cancel",
            Some(id),
            "",
        )?;
        crate::metrics::approval(Event::Cancelled);
        Ok(record(db, id)?.0)
    }
}

/// Consume an approved record while minting a bundle, inside the bundle's transaction.
/// Returns the `{id, tool, bind}` the grant and its persisted manifest carry.
pub(crate) fn consume(db: &Connection, principal: &str, tool: &str, id: &str) -> Result<Value> {
    if !valid_id(id) {
        return Err(Error::Invalid);
    }
    let at = now();
    sweep(db, at)?;
    let row: Option<(String, String, String)> = db
        .query_row(
            "SELECT principal_id,tool,bind FROM tool_approval WHERE id=? AND state='approved' AND consumed_at IS NULL AND expires_at>?",
            params![id, at],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (owner, approved_tool, bind) = row.ok_or(Error::Denied)?;
    if owner != principal || approved_tool != tool {
        return Err(Error::Denied);
    }
    if db.execute(
        "UPDATE tool_approval SET state='consumed', consumed_at=? WHERE id=? AND state='approved'",
        params![at, id],
    )? != 1
    {
        return Err(Error::Denied);
    }
    crate::metrics::approval(Event::Consumed);
    let bind: Value = serde_json::from_str(&bind).map_err(|_| Error::Unavailable)?;
    Ok(json!({"id": id, "tool": tool, "bind": bind}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> ToolCatalog {
        ToolCatalog::open().unwrap()
    }
    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn bind_must_agree_with_arguments_and_patterns() {
        let catalog = catalog();
        let delete = catalog.tool("rag_delete").unwrap();
        let args = object(json!({"doc_id": "d-91", "scope": "private"}));
        let card = pin(delete, &args, &object(json!({"doc_id": "d-91"})), false).unwrap();
        assert_eq!(card["lines"][0], json!(["doc_id", "d-91"]));
        // A bind naming another document than the arguments is refused.
        assert!(pin(delete, &args, &object(json!({"doc_id": "d-92"})), false).is_err());
        // Missing or extra bound fields are refused.
        assert!(pin(delete, &args, &object(json!({})), false).is_err());
        assert!(
            pin(
                delete,
                &args,
                &object(json!({"doc_id": "d-91", "url": "x"})),
                false
            )
            .is_err()
        );
        // Unknown arguments are refused (the schema forbids additional properties).
        let extra = object(json!({"doc_id": "d-91", "scope": "private", "force": true}));
        assert!(pin(delete, &extra, &object(json!({"doc_id": "d-91"})), false).is_err());
        // Derived values must match the manifest's anchored pattern.
        let close = catalog.tool("ticket_close").unwrap();
        let outcome = object(json!({"outcome": "done-when met"}));
        assert!(
            pin(
                close,
                &outcome,
                &object(json!({"ticket": "TKT-0013"})),
                false
            )
            .is_ok()
        );
        assert!(
            pin(
                close,
                &outcome,
                &object(json!({"ticket": "TKT-13; drop"})),
                false
            )
            .is_err()
        );
        // Optional arguments bind to their declared default.
        let write = catalog.tool("graph_write").unwrap();
        let id = "0ff0c972-bcca-470f-a26e-607ca24d1ac9";
        let call = object(json!({"cypher": "CREATE (n)", "graph_id": id, "request_id": id}));
        let pinned = object(json!({"resource_id": id, "cypher": "CREATE (n)", "parameters": {}}));
        assert!(pin(write, &call, &pinned, false).is_ok());
    }

    #[test]
    fn curated_writes_name_their_scope_and_shared_is_the_curators() {
        let catalog = catalog();
        let ingest = catalog.tool("rag_ingest_url").unwrap();
        let bind = object(json!({"url": "https://example.org/a"}));
        let call = |scope: Value| {
            let mut args = object(json!({"url": "https://example.org/a"}));
            if !scope.is_null() {
                args.insert("scope".into(), scope);
            }
            args
        };
        assert!(pin(ingest, &call(json!("private")), &bind, false).is_ok());
        assert!(matches!(
            pin(ingest, &call(json!("shared")), &bind, false),
            Err(Error::Denied)
        ));
        assert!(pin(ingest, &call(json!("shared")), &bind, true).is_ok());
        // The conversation default is resolved by the bot before it asks.
        assert!(matches!(
            pin(ingest, &call(Value::Null), &bind, true),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn services_accept_only_the_effect_an_approval_names() {
        use crate::api::bound;
        let approval = json!({"id": "APR-00000000000a", "tool": "graph_write", "bind": {"resource_id": "g1", "cypher": "CREATE (n)", "parameters": {}}});
        let observed = |cypher: &str| {
            [
                ("resource_id", json!("g1")),
                ("cypher", json!(cypher)),
                ("parameters", json!({})),
            ]
        };
        let write = "graph_write";
        assert!(bound(Some(&approval), write, &observed("CREATE (n)")).is_ok());
        assert!(
            bound(
                Some(&approval),
                write,
                &observed("MATCH (n) DETACH DELETE n")
            )
            .is_err()
        );
        // Nothing approved: the route's ordinary checks are the only ones.
        assert!(bound(None, write, &observed("anything")).is_ok());
        // An approval naming none of the route's fields belongs to another effect.
        assert!(bound(Some(&approval), write, &[("name", json!("g1"))]).is_err());
        // Partial observed fields cannot skip verifying a pinned field.
        assert!(
            bound(
                Some(&approval),
                write,
                &[
                    ("resource_id", json!("g1")),
                    ("cypher", json!("CREATE (n)"))
                ]
            )
            .is_err()
        );
        // Empty bind is malformed and refused.
        let empty = json!({"id": "APR-00000000000c", "tool": "graph_write", "bind": {}});
        assert!(bound(Some(&empty), write, &observed("CREATE (n)")).is_err());
        // Nor can an approval be spent on another tool that shares a field:
        // a write approval does not recover the graph, and a recover approval
        // does not license an arbitrary write on it.
        assert!(
            bound(
                Some(&approval),
                "graph_recover",
                &[("resource_id", json!("g1"))]
            )
            .is_err()
        );
        let recover = json!({"id": "APR-00000000000b", "tool": "graph_recover", "bind": {"resource_id": "g1"}});
        assert!(
            bound(
                Some(&recover),
                "graph_recover",
                &[("resource_id", json!("g1"))]
            )
            .is_ok()
        );
        assert!(
            bound(
                Some(&recover),
                write,
                &observed("MATCH (n) DETACH DELETE n")
            )
            .is_err()
        );
        assert!(
            bound(
                Some(&json!({"tool": "graph_write", "bind": "nope"})),
                write,
                &observed("CREATE (n)")
            )
            .is_err()
        );
        // A grant carrying an approval reaches only the handlers that bind one.
        use crate::api::spendable;
        assert!(spendable(Some(&approval), "graph.mutate").is_ok());
        assert!(spendable(Some(&approval), "graph.read").is_err());
        assert!(spendable(Some(&approval), "resources.delete").is_err());
        assert!(spendable(None, "resources.delete").is_ok());
    }

    #[test]
    fn a_catalog_tool_mints_only_its_own_operations() {
        use crate::identity_tasks::tool_violations;
        let catalog = catalog();
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let search = catalog.tool("rag_search").unwrap();
        assert_eq!(
            tool_violations(search, &set(&["read"])),
            (set(&[]), set(&[]))
        );
        // rag_search asking for delete is outside its surface (and not its gate).
        assert_eq!(
            tool_violations(search, &set(&["delete"])),
            (set(&["delete"]), set(&[]))
        );
        let delete = catalog.tool("rag_delete").unwrap();
        assert_eq!(
            tool_violations(delete, &set(&["delete"])),
            (set(&[]), set(&["delete"]))
        );
        let close = catalog.tool("ticket_close").unwrap();
        assert_eq!(
            tool_violations(close, &set(&["ticket.read"])),
            (set(&[]), set(&[]))
        );
        assert_eq!(
            tool_violations(close, &set(&["ticket.close"])).1,
            set(&["ticket.close"])
        );
    }

    #[test]
    fn only_the_requester_or_an_admin_settles_a_record() {
        let owner = "0ff0c972-bcca-470f-a26e-607ca24d1ac9";
        let person = |principal: &str, tier: &str| Person {
            alias: "x@example.com".into(),
            principal: principal.into(),
            tier: tier.into(),
        };
        assert!(may_settle(owner, &person(owner, "reader")));
        assert!(may_settle(owner, &person("someone-else", "admin")));
        assert!(!may_settle(owner, &person("someone-else", "operator")));
        assert!(!may_settle(owner, &person("someone-else", "reader")));
        assert!(!may_settle(owner, &person("someone-else", "")));
    }

    #[test]
    fn ungated_tools_have_no_approval() {
        let catalog = catalog();
        let search = catalog.tool("rag_search").unwrap();
        assert!(pin(search, &object(json!({"query": "x"})), &Map::new(), false).is_err());
    }

    fn database() -> Connection {
        let mut db = Connection::open_in_memory().unwrap();
        crate::identity_startup::migrate(&mut db).unwrap();
        db
    }
    fn insert(db: &Connection, id: &str, principal: &str, state: &str, expires: u64) {
        db.execute(
            "INSERT INTO tool_approval(id,principal_id,discord_id,tool,args,bind,card,origin,state,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            params![id, principal, "123456789012345678", "rag_delete", "{}", "{\"doc_id\": \"d-91\"}", "{}", "discord", state, now(), expires],
        )
        .unwrap();
    }

    #[test]
    fn consumption_is_single_use_and_bound_to_principal_and_tool() {
        let db = database();
        let alice = "0ff0c972-bcca-470f-a26e-607ca24d1ac9";
        let later = now() + 60;
        insert(&db, "APR-00000000000a", alice, "approved", later);
        assert!(matches!(
            consume(&db, "someone-else", "rag_delete", "APR-00000000000a"),
            Err(Error::Denied)
        ));
        assert!(matches!(
            consume(&db, alice, "graph_write", "APR-00000000000a"),
            Err(Error::Denied)
        ));
        let claim = consume(&db, alice, "rag_delete", "APR-00000000000a").unwrap();
        assert_eq!(claim["bind"], json!({"doc_id": "d-91"}));
        assert!(
            consume(&db, alice, "rag_delete", "APR-00000000000a").is_err(),
            "replay refused"
        );
        // Pending, declined and expired records never mint.
        insert(&db, "APR-00000000000b", alice, "pending", later);
        insert(&db, "APR-00000000000c", alice, "declined", later);
        insert(&db, "APR-00000000000d", alice, "approved", now() - 1);
        for id in ["APR-00000000000b", "APR-00000000000c", "APR-00000000000d"] {
            assert!(consume(&db, alice, "rag_delete", id).is_err(), "{id}");
        }
        let state: String = db
            .query_row(
                "SELECT state FROM tool_approval WHERE id='APR-00000000000d'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "expired");
        assert!(matches!(
            consume(&db, alice, "rag_delete", "not-an-id"),
            Err(Error::Invalid)
        ));
    }

    mod properties {
        use super::*;
        use crate::test_strategies::{json, object, reversed};
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn canonical_arguments_do_not_depend_on_key_order(value in json()) {
                prop_assert_eq!(canonical(&value), canonical(&reversed(&value)));
            }

            // The stored arguments are compared as this text when an approval is consumed.
            #[test]
            fn canonical_arguments_read_back_as_the_value(a in json(), b in json()) {
                let read: Value = serde_json::from_str(&canonical(&a)).unwrap();
                prop_assert_eq!(&read, &a);
                prop_assert_eq!(a == b, canonical(&a) == canonical(&b));
            }

            #[test]
            fn a_card_line_is_bounded(value in json(), long in ".{1400,1700}") {
                prop_assert!(line(&value).chars().count() <= CARD_VALUE + 1);
                prop_assert!(line(&Value::String(long)).chars().count() <= CARD_VALUE + 1);
            }

            #[test]
            fn only_a_well_formed_id_is_valid(
                id in prop_oneof![
                    "APR-[0-9a-f]{12}",
                    "APR-[0-9a-f]{10,14}",
                    "APR-[0-9a-fA-Fg-z]{12}",
                    "[A-Z]{3}-[0-9a-f]{12}",
                    ".{0,20}",
                ]
            ) {
                let bytes = id.as_bytes();
                let expected = bytes.len() == 16
                    && bytes.starts_with(b"APR-")
                    && bytes[4..].iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b));
                prop_assert_eq!(valid_id(&id), expected);
            }

            // A human approves the bound fields, so a pinned call must bind exactly the
            // fields its gate names, each equal to the argument it stands for, and a shared
            // write must come from the curator. Calls are built from each gated tool's own
            // manifest entry, mostly right and wrong in one or two places.
            #[test]
            fn a_pinned_call_binds_what_its_gate_names(
                which in any::<prop::sample::Index>(),
                choices in proptest::collection::vec(any::<u8>(), 48),
                curator in any::<bool>(),
            ) {
                let manifest: Value =
                    serde_json::from_str(include_str!("../tools/datastore.json")).unwrap();
                let gated: Vec<&Value> = manifest["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|tool| tool["gate"].is_object())
                    .collect();
                prop_assert!(gated.len() >= 7, "the manifest lost its gated tools");
                let tool = gated[which.index(gated.len())];
                let pool = [
                    json!("private"), json!("shared"), json!("d-91"), json!("TKT-0013"),
                    json!("https://arxiv.org/pdf/2401.00001"), json!({}), json!(7), json!(""),
                ];
                let mut choices = choices.into_iter();
                let mut next = move || usize::from(choices.next().unwrap_or(0));
                let mut args = Map::new();
                for name in tool["spec"]["parameters"]["properties"].as_object().unwrap().keys() {
                    if next() % 8 != 0 {
                        args.insert(name.clone(), pool[next() % pool.len()].clone());
                    }
                }
                if next() % 16 == 0 {
                    args.insert("unknown".into(), json!(true));
                }
                let entries = tool["gate"]["bind"].as_array().unwrap();
                let mut bind = Map::new();
                for entry in entries {
                    if next() % 8 == 0 {
                        continue;
                    }
                    let stands_for = entry["arg"].as_str().and_then(|arg| args.get(arg));
                    let value = match stands_for.or(entry.get("default")) {
                        Some(value) if next() % 4 != 0 => value.clone(),
                        _ => pool[next() % pool.len()].clone(),
                    };
                    bind.insert(entry["field"].as_str().unwrap().into(), value);
                }
                if next() % 16 == 0 {
                    bind.insert("unknown".into(), json!(true));
                }

                if pin(tool, &args, &bind, curator).is_ok() {
                    let fields: BTreeSet<&str> =
                        entries.iter().filter_map(|entry| entry["field"].as_str()).collect();
                    prop_assert_eq!(bind.keys().map(String::as_str).collect::<BTreeSet<_>>(), fields);
                    for entry in entries {
                        if let Some(arg) = entry["arg"].as_str() {
                            let expected = args.get(arg).or(entry.get("default"));
                            prop_assert_eq!(bind.get(entry["field"].as_str().unwrap()), expected);
                        }
                    }
                    prop_assert!(!args.contains_key("unknown"));
                    if tool["curated"] == true {
                        let scope = args["scope"].as_str();
                        prop_assert!(scope == Some("private") || (scope == Some("shared") && curator));
                    }
                }
            }

            // Arguments of any shape are pinned or refused, never a panic.
            #[test]
            fn any_arguments_are_pinned_or_refused(
                tool in prop::sample::select(vec!["rag_delete", "ticket_close", "graph_write"]),
                args in object(),
                bind in object(),
                curator in any::<bool>(),
            ) {
                let catalog = catalog();
                let _ = pin(catalog.tool(tool).unwrap(), &args, &bind, curator);
            }
        }
    }
}
