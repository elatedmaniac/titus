//! Task delegation keeps manifests and signed scope in one transaction.
use crate::{
    Error, Result,
    identity_api::{IdentityApi, Person, current, live},
    identity_signing::now_ns,
    identity_writes::audit,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    discord_id: String,
    task_id: Option<uuid::Uuid>,
    graph_id: Option<uuid::Uuid>,
    resource_id: Option<uuid::Uuid>,
    #[serde(default = "public")]
    workspace: String,
    session: Option<String>,
    capabilities: Vec<String>,
    operations: Option<Vec<String>>,
    /// The catalog tool this bundle serves, named by trusted bot code (never the model).
    tool: Option<String>,
    /// An approved `tool_approval` record, consumed by this bundle.
    approval_id: Option<String>,
}
fn public() -> String {
    "public".into()
}
fn set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|v| v.to_string()).collect()
}
// Retain Python's canonical separators so existing tasks renew across either runtime.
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
/// Lifetime of an acting task: the grant itself is bounded by MAX_TTL (300 s).
const ACTING_DEADLINE: u64 = 900;
const ACTING_GRANT: u64 = 300;
/// Operations rag-mcp may hold for the acting principal on the public corpus:
/// read always; writes only for the corpus curator at operator tier or above,
/// exactly the rule `/task-bundles` applies to `research.write` on `public`.
/// Admin tier and the configured public-corpus curator; an unset curator never matches.
pub(crate) fn curator_admin(tier: &str, alias: &str, curator: &str) -> bool {
    tier == "admin" && !curator.is_empty() && alias == curator
}
/// Work-item operations by live tier; readers read, operators and admins also write.
pub(crate) fn ticket_operations(tier: &str) -> BTreeSet<String> {
    let ops: &[&str] = if ["operator", "admin"].contains(&tier) {
        &["ticket.read", "ticket.write", "ticket.close"]
    } else if tier == "reader" {
        &["ticket.read"]
    } else {
        &[]
    };
    ops.iter().map(|v| (*v).to_owned()).collect()
}
/// Docling quarantine review operations, minted only under `research.quarantine`.
pub(crate) fn quarantine_operations() -> BTreeSet<String> {
    ["quarantine.read", "quarantine.release"]
        .iter()
        .map(|v| (*v).to_owned())
        .collect()
}
pub(crate) fn acting_operations(person: &Person, curator: &str) -> BTreeSet<String> {
    let mut operations = set(&["read"]);
    if ["operator", "admin"].contains(&person.tier.as_str())
        && !curator.is_empty()
        && person.alias == curator
    {
        operations.extend(set(&["ingest", "delete", "reingest"]));
    }
    operations
}
/// A docling-ingest task grant for the acting principal, with actor `rag-mcp`.
/// Persisted in `task_authorization` like any bundle, so revocation clears it.
pub(crate) fn acting_grant(
    db: &Connection,
    signer: &crate::identity_signing::Signer,
    discord: &str,
    person: &Person,
    ns: u64,
    curator: &str,
) -> Result<Value> {
    {
        let operations = acting_operations(person, curator);
        let capabilities = if operations.contains("ingest") {
            set(&["research.read", "research.write"])
        } else {
            set(&["research.read"])
        };
        let manifest = json!({"workspace":"public","session":null,"capabilities":capabilities,"operations":operations});
        let now = ns / 1_000_000_000;
        let deadline = now + ACTING_DEADLINE;
        let expires = now + ACTING_GRANT;
        db.execute("DELETE FROM task_authorization WHERE deadline<=?", [now])?;
        if db.query_row("SELECT count(*) FROM task_authorization", [], |r| {
            r.get::<_, u64>(0)
        })? >= 4096
        {
            return Err(Error::Busy);
        }
        let task = uuid::Uuid::new_v4().to_string();
        db.execute(
            "INSERT INTO task_authorization VALUES (?,?,?,?,?,?,?)",
            params![
                task,
                person.principal,
                "rag-mcp",
                discord,
                ns,
                deadline,
                canonical(&manifest)
            ],
        )?;
        let claims = json!({"iss":"discord-link","sub":person.principal,"storage_alias":person.alias,"aud":"docling-ingest","actor":"rag-mcp","task_id":task,"parent_id":task,"resource":"workspace:public","operations":operations,"iat":now,"issued_ns":ns,"exp":expires,"task_deadline":deadline,"jti":uuid::Uuid::new_v4().simple().to_string()});
        let grant = signer.sign("beepboop-task+jwt", &claims)?;
        Ok(
            json!({"grant":grant,"audience":"docling-ingest","task_id":task,"expires_at":expires,"task_deadline":deadline}),
        )
    }
}
/// Operations a bundle for `tool` would mint outside the tool's declared set, and
/// its gated operations among them.
pub(crate) fn tool_violations(
    tool: &Value,
    selected: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let names = |v: &Value| -> BTreeSet<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let outside = selected.difference(&names(&tool["ops"])).cloned().collect();
    let gated = selected
        .intersection(&names(&tool["gate"]["ops"]))
        .cloned()
        .collect();
    (outside, gated)
}
/// Enforce catalog tool scope and approval requirements for one task bundle.
pub(crate) fn enforce_tool_scope(
    db: &Connection,
    catalog: Option<&crate::tool_catalog::ToolCatalog>,
    mode: crate::approvals::Mode,
    principal: &str,
    tool: Option<&str>,
    approval_id: Option<&str>,
    selected: &BTreeSet<String>,
) -> Result<Option<Value>> {
    use crate::approvals::{Event, Mode};
    let Some(name) = tool else {
        if approval_id.is_some() {
            return Err(Error::Invalid);
        }
        if mode != Mode::Off
            && let Some(catalog) = catalog
        {
            let gated: BTreeSet<String> = selected
                .intersection(&catalog.gated_ops())
                .cloned()
                .collect();
            if !gated.is_empty() {
                eprintln!("tool approval violation tool=<none> unapproved={gated:?} mode={mode:?}");
                crate::metrics::approval(Event::Violation);
                if mode == Mode::Enforce {
                    crate::metrics::approval(Event::Refused);
                    return Err(Error::Denied);
                }
            }
        }
        return Ok(None);
    };
    // With the catalog off a tool name is recorded but never interpreted.
    let Some(catalog) = catalog else {
        return if approval_id.is_some() {
            Err(Error::Unavailable)
        } else {
            Ok(None)
        };
    };
    let tool = catalog.tool(name).ok_or(Error::Invalid)?;
    let (outside, gated) = tool_violations(tool, selected);
    // A presented approval is always checked in full; it is never "monitored". It
    // is consumed only by the gated operation, so the tool's other bundles (the
    // read before a delete) leave it for the request it names.
    let approval = match approval_id {
        Some(id) if !gated.is_empty() => Some(crate::approvals::consume(db, principal, name, id)?),
        _ => None,
    };
    let unapproved = approval.is_none() && !gated.is_empty();
    let unapproved_ops = if unapproved {
        gated.clone()
    } else {
        BTreeSet::new()
    };
    if mode != Mode::Off && (unapproved || !outside.is_empty()) {
        eprintln!(
            "tool approval violation tool={name} outside={outside:?} unapproved={:?} mode={mode:?}",
            unapproved_ops
        );
        crate::metrics::approval(Event::Violation);
        if mode == Mode::Enforce {
            crate::metrics::approval(Event::Refused);
            return Err(Error::Denied);
        }
    }
    Ok(approval)
}
impl IdentityApi {
    /// The tool rule for one bundle: a bundle naming a catalog tool holds only that
    /// tool's operations, and its gated operations consume an approved record.
    /// Omitting `tool` cannot bypass approval for any operation gated in the catalog.
    fn tool_scope(
        &self,
        db: &Connection,
        req: &Bundle,
        principal: &str,
        selected: &BTreeSet<String>,
    ) -> Result<Option<Value>> {
        enforce_tool_scope(
            db,
            self.tools.as_ref(),
            self.approvals,
            principal,
            req.tool.as_deref(),
            req.approval_id.as_deref(),
            selected,
        )
    }
    pub(crate) fn acting_grant(
        &self,
        db: &Connection,
        discord: &str,
        person: &Person,
        ns: u64,
    ) -> Result<Value> {
        let curator = std::env::var("LINK_PUBLIC_CORPUS_OWNER").unwrap_or_default();
        acting_grant(db, &self.signer, discord, person, ns, &curator)
    }
    pub(crate) fn bundle(
        &self,
        db: &Connection,
        bytes: &[u8],
        credential_expires: Option<u64>,
    ) -> Result<Value> {
        broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
        let req: Bundle = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        if req.discord_id.is_empty()
            || req.discord_id.len() > 32
            || !req.discord_id.bytes().all(|v| v.is_ascii_digit())
            || !["public", "private"].contains(&req.workspace.as_str())
            || req.session.as_ref().is_some_and(|s| {
                s.is_empty()
                    || s.len() > 64
                    || !s
                        .bytes()
                        .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'-'))
            })
            || req.capabilities.is_empty()
            || req.capabilities.len() > 10
            || req
                .operations
                .as_ref()
                .is_some_and(|o| o.is_empty() || o.len() > 12)
        {
            return Err(Error::Invalid);
        }
        let person = live(db, &req.discord_id)?;
        let alias = &person.alias;
        let principal = &person.principal;
        let tier = &person.tier;
        let caps: BTreeSet<_> = req.capabilities.iter().cloned().collect();
        let known = set(&[
            "research.read",
            "research.write",
            "session.execute",
            "session.store",
            "session.read",
            "session.manage",
            "session.list",
            "research.admin",
            "research.quarantine",
            "graph.read",
            "graph.write",
            "broker.graph.read",
            "graph.manage",
            "graph.use",
            "resource.catalog",
            "ticket.use",
        ]);
        if caps.len() != req.capabilities.len() || !caps.is_subset(&known) {
            return Err(Error::Invalid);
        }
        let mut allowed = BTreeSet::new();
        if caps.contains("research.read") {
            allowed.insert("read".to_string());
        }
        if caps.contains("research.write") {
            allowed.extend(set(&["ingest", "delete", "reingest"]));
        }
        for cap in &caps {
            if let Some(operation) = cap.strip_prefix("session.") {
                allowed.insert(
                    if ["session.execute", "session.store"].contains(&cap.as_str()) {
                        operation.to_string()
                    } else {
                        cap.clone()
                    },
                );
            }
        }
        let mut resource_scope = None;
        let mut resource_ops = BTreeSet::new();
        if caps.contains("resource.catalog") {
            if caps.len() != 1 {
                return Err(Error::Invalid);
            }
            resource_scope = Some(
                req.resource_id
                    .map(|id| format!("resource:{id}"))
                    .unwrap_or_else(|| format!("resources:{principal}")),
            );
            resource_ops = if req.resource_id.is_some() {
                set(&[
                    "resources.inspect",
                    "graph.schema",
                    "graph.query",
                    "collection.inspect",
                    "collection.query",
                    "database.schema",
                    "database.query",
                    "operations.inspect",
                    "import.inspect",
                ])
            } else {
                set(&["resources.list"])
            };
            if ["operator", "admin"].contains(&tier.as_str()) {
                resource_ops.extend(if req.resource_id.is_some() {
                    set(&[
                        "graph.mutate",
                        "collection.upsert",
                        "collection.delete_points",
                        "database.mutate",
                        "database.plan",
                        "database.backup",
                        "database.restore",
                        "resources.recover",
                        "resources.delete",
                        "operations.cancel",
                        "permissions.list",
                        "permissions.update",
                        "import.plan",
                        "import.approve",
                        "import.execute",
                    ])
                } else {
                    set(&["resources.create"])
                });
            }
            allowed.extend(resource_ops.clone());
        } else if req.resource_id.is_some() {
            return Err(Error::Invalid);
        }
        // Work items are public: every linked user reads them; operators and admins
        // write. `ticket.close` only makes a close eligible: the store still requires the
        // item's owner or a live admin.
        if caps.contains("ticket.use") {
            if caps.len() != 1 {
                return Err(Error::Invalid);
            }
            resource_scope = Some(crate::ticket::api::RESOURCE.to_string());
            resource_ops = ticket_operations(tier);
            allowed.extend(resource_ops.clone());
        }
        let graph_caps: BTreeSet<_> = caps
            .intersection(&set(&["graph.read", "graph.write"]))
            .cloned()
            .collect();
        if !graph_caps.is_empty() {
            if tier != "admin" {
                return Err(Error::Denied);
            }
            allowed.extend(graph_caps);
        }
        if caps.contains("graph.manage") {
            if tier != "admin" {
                return Err(Error::Denied);
            }
            allowed.extend(set(&[
                "graph.create",
                "graph.list",
                "graph.status",
                "graph.recover",
            ]));
        }
        if caps.contains("graph.use") {
            if tier != "admin" || req.graph_id.is_none() {
                return Err(Error::Denied);
            }
            allowed.extend(set(&["graph.schema", "graph.query", "graph.mutate"]));
        } else if req.graph_id.is_some() {
            return Err(Error::Invalid);
        }
        let broker_resource = std::env::var("LINK_BROKER_GRAPH_RESOURCE").unwrap_or_default();
        let broker_owner = std::env::var("LINK_BROKER_GRAPH_OWNER").unwrap_or_default();
        if caps.contains("broker.graph.read") {
            if broker_resource.is_empty() {
                return Err(Error::Unavailable);
            }
            if tier != "admin" || (!broker_owner.is_empty() && principal != &broker_owner) {
                return Err(Error::Denied);
            }
            allowed.insert(
                if broker_resource == "graph:fincen" {
                    "graph.fincen"
                } else {
                    "graph.search"
                }
                .into(),
            );
        }
        let curator = std::env::var("LINK_PUBLIC_CORPUS_OWNER").unwrap_or_default();
        if caps.contains("research.admin") {
            if !curator_admin(tier, alias, &curator) {
                return Err(Error::Denied);
            }
            allowed.insert("admin".into());
        }
        // Quarantine review (VirusTotal holds): the same curator-admin rule as corpus admin.
        if caps.contains("research.quarantine") {
            if !curator_admin(tier, alias, &curator) {
                return Err(Error::Denied);
            }
            allowed.extend(quarantine_operations());
        }
        let selected = req
            .operations
            .as_ref()
            .map(|v| v.iter().cloned().collect::<BTreeSet<_>>())
            .unwrap_or_else(|| allowed.clone());
        if req
            .operations
            .as_ref()
            .is_some_and(|v| v.len() != selected.len())
        {
            return Err(Error::Invalid);
        }
        if selected.is_empty() || !selected.is_subset(&allowed) {
            return Err(Error::Denied);
        }
        let approval = self.tool_scope(db, &req, principal, &selected)?;
        if caps.contains("research.write")
            && (!["operator", "admin"].contains(&tier.as_str())
                || (req.workspace == "public" && alias != &curator))
        {
            return Err(Error::Denied);
        }
        let session_caps: BTreeSet<_> = caps
            .iter()
            .filter(|v| v.starts_with("session."))
            .cloned()
            .collect();
        if !session_caps.is_empty()
            && (!["operator", "admin"].contains(&tier.as_str())
                || (session_caps != set(&["session.list"]) && req.session.is_none()))
        {
            return Err(Error::Denied);
        }
        let dm = format!(
            "dm-{}",
            crate::safe::hex_prefix(Sha256::digest(alias.as_bytes()), 24)
        );
        if req
            .session
            .as_ref()
            .is_some_and(|s| (req.workspace == "private" || s.starts_with("dm-")) && s != &dm)
        {
            return Err(Error::Denied);
        }
        let mut manifest = json!({"workspace":req.workspace,"session":req.session,"capabilities":caps,"operations":selected});
        if let Some(id) = req.graph_id {
            manifest["graph_id"] = id.to_string().into();
        }
        if let Some(scope) = &resource_scope {
            manifest["resource"] = scope.clone().into();
        }
        if caps.contains("broker.graph.read") {
            manifest["broker_resource"] = broker_resource.clone().into();
        }
        // Persisted so every service that re-reads the task sees which tool asked and
        // what a human approved; a renewal must match, and an approval never renews.
        if let Some(tool) = &req.tool {
            manifest["tool"] = tool.clone().into();
        }
        if let Some(approval) = &approval {
            manifest["approval"] = approval.clone();
        }
        let ns = now_ns()?;
        let now = ns / 1_000_000_000;
        current(db, &[alias, principal], ns)?;
        crate::task_auth::require_current(&self.revocations, &[alias, principal], ns)?;
        let task = req.task_id.unwrap_or_else(uuid::Uuid::new_v4).to_string();
        let deadline = if req.task_id.is_some() {
            let row=db.query_row("SELECT principal_id,client_id,discord_id,issued_ns,deadline,manifest FROM task_authorization WHERE task_id=?",[&task],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,u64>(3)?,r.get::<_,u64>(4)?,r.get::<_,String>(5)?))).optional()?.ok_or(Error::Denied)?;
            if row.0 != *principal
                || row.1 != "discord-bot"
                || row.2 != req.discord_id
                || row.4 <= now
                || serde_json::from_str::<Value>(&row.5).map_err(|_| Error::Unavailable)?
                    != manifest
            {
                return Err(Error::Denied);
            }
            current(db, &[alias, principal], row.3)?;
            crate::task_auth::require_current(&self.revocations, &[alias, principal], row.3)?;
            row.4
        } else {
            db.execute("DELETE FROM task_authorization WHERE deadline<=?", [now])?;
            if db.query_row("SELECT count(*) FROM task_authorization", [], |r| {
                r.get::<_, u64>(0)
            })? >= 4096
            {
                return Err(Error::Busy);
            }
            db.execute(
                "INSERT INTO task_authorization VALUES (?,?,?,?,?,?,?)",
                params![
                    task,
                    principal,
                    "discord-bot",
                    req.discord_id,
                    ns,
                    now + 900,
                    canonical(&manifest)
                ],
            )?;
            now + 900
        };
        let expires = (now + 300)
            .min(deadline)
            .min(credential_expires.unwrap_or(u64::MAX));
        if expires <= now {
            return Err(Error::Denied);
        }
        let workspace = if req.workspace == "public" {
            "workspace:public".into()
        } else {
            format!("workspace:{principal}")
        };
        let mut grants = serde_json::Map::new();
        let mut hop = |name: &str,
                       actor: &str,
                       audience: &str,
                       ops: BTreeSet<String>,
                       resource: &str|
         -> Result<()> {
            if !ops.is_empty() {
                let mut claims = json!({"iss":"discord-link","sub":principal,"storage_alias":alias,"aud":audience,"actor":actor,"task_id":task,"parent_id":task,"resource":resource,"operations":ops,"iat":now,"issued_ns":ns,"exp":expires,"task_deadline":deadline,"jti":uuid::Uuid::new_v4().simple().to_string()});
                if let Some(tool) = &req.tool {
                    claims["tool"] = tool.clone().into();
                }
                if let Some(approval) = &approval {
                    claims["approval"] = approval.clone();
                }
                grants.insert(
                    name.into(),
                    self.signer.sign("beepboop-task+jwt", &claims)?.into(),
                );
            }
            Ok(())
        };
        let intersection = |values: &[&str]| {
            selected
                .intersection(&set(values))
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        if let Some(scope) = &resource_scope {
            hop(
                "control-plane",
                "discord-bot",
                "control-plane",
                selected.intersection(&resource_ops).cloned().collect(),
                scope,
            )?;
        }
        let research = intersection(&[
            "read",
            "ingest",
            "delete",
            "reingest",
            "admin",
            "quarantine.read",
            "quarantine.release",
        ]);
        if !research.is_empty() {
            hop(
                "docling",
                "discord-bot",
                "docling-ingest",
                research.clone(),
                &workspace,
            )?;
            hop(
                "provisioner",
                "docling-ingest",
                "rag-provisioner",
                set(&[if research.iter().any(|v| v != "read") {
                    "lease.write"
                } else {
                    "lease.read"
                }]),
                &workspace,
            )?;
        }
        let session = intersection(&[
            "execute",
            "store",
            "session.read",
            "session.manage",
            "session.list",
        ]);
        let session_resource = req
            .session
            .as_ref()
            .map(|s| format!("session:{s}"))
            .unwrap_or_else(|| format!("sessions:{principal}"));
        if !session.is_empty() {
            hop(
                "session",
                "discord-bot",
                "ds-kernel",
                session,
                &session_resource,
            )?;
            if selected.contains("execute") {
                hop(
                    "broker",
                    "ds-kernel",
                    "sandbox-broker",
                    set(&["create", "exec", "sync", "export", "destroy"]),
                    &session_resource,
                )?;
            }
        }
        hop(
            "graph",
            "discord-bot",
            "neo4j-graph",
            intersection(&["graph.read", "graph.write"]),
            "graph:neo4j",
        )?;
        hop(
            "graph-provisioner",
            "discord-bot",
            "rag-provisioner",
            intersection(&[
                "graph.create",
                "graph.list",
                "graph.status",
                "graph.recover",
            ]),
            &format!("graphs:{principal}"),
        )?;
        if resource_scope.is_none() {
            hop(
                "managed-graph",
                "discord-bot",
                "managed-graph",
                intersection(&["graph.schema", "graph.query", "graph.mutate"]),
                &format!(
                    "graph:{}",
                    req.graph_id
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "None".into())
                ),
            )?;
        }
        hop(
            "data-broker",
            "discord-bot",
            "capability-broker",
            intersection(&["graph.search", "graph.fincen"]),
            &broker_resource,
        )?;
        audit(
            db,
            &req.discord_id,
            Some(alias),
            "task-bundle",
            Some(&task),
            "",
        )?;
        Ok(
            json!({"task_id":task,"principal_id":principal,"expires_at":expires,"task_deadline":deadline,"grants":grants}),
        )
    }
}

#[cfg(test)]
mod acting_tests {
    use super::*;
    use crate::identity_signing::Signer;

    fn person(tier: &str, alias: &str) -> Person {
        Person {
            alias: alias.into(),
            principal: "0ff0c972-bcca-470f-a26e-607ca24d1ac9".into(),
            tier: tier.into(),
        }
    }
    fn database() -> Connection {
        let mut db = Connection::open_in_memory().unwrap();
        crate::identity_startup::migrate(&mut db).unwrap();
        db
    }

    #[test]
    fn work_operations_follow_the_live_tier_and_never_reach_rag_mcp() {
        assert_eq!(
            ticket_operations("reader"),
            ["ticket.read".to_string()].into()
        );
        let write: BTreeSet<String> = ["ticket.read", "ticket.write", "ticket.close"]
            .iter()
            .map(|v| (*v).to_owned())
            .collect();
        assert_eq!(ticket_operations("operator"), write);
        assert_eq!(ticket_operations("admin"), write);
        assert!(ticket_operations("").is_empty());
        let curator = "ops@example.com";
        for tier in ["reader", "operator", "admin"] {
            let acting = acting_operations(&person(tier, curator), curator);
            assert!(acting.iter().all(|op| !op.starts_with("work.")));
        }
    }
    #[test]
    fn quarantine_review_is_curator_admin_only_and_never_acting() {
        let curator = "ops@example.com";
        assert!(curator_admin("admin", curator, curator));
        assert!(!curator_admin("operator", curator, curator));
        assert!(!curator_admin("admin", "other@example.com", curator));
        assert!(!curator_admin("admin", "", ""));
        let review = quarantine_operations();
        for tier in ["reader", "operator", "admin"] {
            let acting = acting_operations(&person(tier, curator), curator);
            assert!(
                acting.is_disjoint(&review),
                "rag-mcp must never review quarantine"
            );
        }
    }
    #[test]
    fn writes_only_for_the_curator_at_operator_tier() {
        let curator = "ops@example.com";
        let read = set(&["read"]);
        let write = set(&["read", "ingest", "delete", "reingest"]);
        assert_eq!(acting_operations(&person("admin", curator), curator), write);
        assert_eq!(
            acting_operations(&person("operator", curator), curator),
            write
        );
        assert_eq!(acting_operations(&person("reader", curator), curator), read);
        assert_eq!(
            acting_operations(&person("admin", "other@example.com"), curator),
            read
        );
        // No configured curator never means "everyone is the curator".
        assert_eq!(acting_operations(&person("admin", ""), ""), read);
    }

    #[test]
    fn acting_grant_is_a_persisted_bounded_docling_grant_for_rag_mcp() {
        let db = database();
        let signer = Signer::seed(&[7; 32], 16).unwrap();
        let who = person("admin", "ops@example.com");
        let ns = now_ns().unwrap();
        let issued = acting_grant(
            &db,
            &signer,
            "123456789012345678",
            &who,
            ns,
            "ops@example.com",
        )
        .unwrap();
        assert_eq!(issued["audience"], "docling-ingest");
        let claims = broker_authn::delegation::signed_for(
            issued["grant"].as_str().unwrap(),
            &signer.jwks(),
            "beepboop-task+jwt",
            "discord-link",
            "docling-ingest",
        )
        .unwrap();
        let now = ns / 1_000_000_000;
        assert_eq!(claims["actor"], "rag-mcp");
        assert_eq!(claims["sub"], who.principal);
        assert_eq!(claims["storage_alias"], "ops@example.com");
        assert_eq!(claims["resource"], "workspace:public");
        assert_eq!(claims["issued_ns"], ns);
        assert_eq!(claims["iat"], now);
        // The Python verifier caps a grant at 300 s and inside its task deadline.
        assert_eq!(claims["exp"], now + ACTING_GRANT);
        assert_eq!(claims["task_deadline"], now + ACTING_DEADLINE);
        assert_eq!(
            claims["operations"],
            json!(["delete", "ingest", "read", "reingest"])
        );
        let (client, principal, deadline): (String, String, u64) = db
            .query_row(
                "SELECT client_id,principal_id,deadline FROM task_authorization WHERE task_id=?",
                [issued["task_id"].as_str().unwrap()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(client, "rag-mcp");
        assert_eq!(principal, who.principal);
        assert_eq!(deadline, now + ACTING_DEADLINE);
        // A reader acting principal gets a read-only grant.
        let reader = acting_grant(
            &db,
            &signer,
            "123456789012345678",
            &person("reader", "ops@example.com"),
            ns,
            "ops@example.com",
        )
        .unwrap();
        let claims = broker_authn::delegation::signed_for(
            reader["grant"].as_str().unwrap(),
            &signer.jwks(),
            "beepboop-task+jwt",
            "discord-link",
            "docling-ingest",
        )
        .unwrap();
        assert_eq!(claims["operations"], json!(["read"]));
        // Revocation clears persisted acting tasks like any other bundle.
        db.execute(
            "INSERT INTO stable_principal VALUES (?,?,?,?,?)",
            params![
                who.principal,
                "ops@example.com",
                "123456789012345678",
                "https://accounts.google.com",
                "subject"
            ],
        )
        .unwrap();
        crate::identity_api::revoke(&db, "ops@example.com", ns + 1, false).unwrap();
        let left: u64 = db
            .query_row("SELECT count(*) FROM task_authorization", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn omitted_tool_cannot_bypass_gated_operations_when_enforced() {
        use crate::approvals::Mode;
        use crate::tool_catalog::ToolCatalog;
        let db = database();
        let catalog = ToolCatalog::open().unwrap();
        let principal = "0ff0c972-bcca-470f-a26e-607ca24d1ac9";
        let now = jsonwebtoken::get_current_timestamp();

        // Ungated ops remain allowed without naming a tool.
        for op in ["read", "ticket.read"] {
            assert!(
                enforce_tool_scope(
                    &db,
                    Some(&catalog),
                    Mode::Enforce,
                    principal,
                    None,
                    None,
                    &set(&[op]),
                )
                .unwrap()
                .is_none(),
                "{op}"
            );
        }
        // Gated ops are refused when tool is omitted under enforce.
        for op in [
            "delete",
            "ingest",
            "graph.mutate",
            "resources.create",
            "ticket.close",
        ] {
            assert!(
                matches!(
                    enforce_tool_scope(
                        &db,
                        Some(&catalog),
                        Mode::Enforce,
                        principal,
                        None,
                        None,
                        &set(&[op]),
                    ),
                    Err(Error::Denied)
                ),
                "expected deny for omitted tool on {op}"
            );
        }
        // Monitor mode logs but still allows omitted tool.
        assert!(
            enforce_tool_scope(
                &db,
                Some(&catalog),
                Mode::Monitor,
                principal,
                None,
                None,
                &set(&["delete"]),
            )
            .unwrap()
            .is_none()
        );
        // An approval_id without a tool name is always invalid.
        assert!(matches!(
            enforce_tool_scope(
                &db,
                Some(&catalog),
                Mode::Enforce,
                principal,
                None,
                Some("APR-00000000000a"),
                &set(&["delete"]),
            ),
            Err(Error::Invalid)
        ));
        // Named tool without approval is refused for gated ops, and ops outside tool surface are refused.
        assert!(matches!(
            enforce_tool_scope(
                &db,
                Some(&catalog),
                Mode::Enforce,
                principal,
                Some("rag_delete"),
                None,
                &set(&["delete"]),
            ),
            Err(Error::Denied)
        ));
        assert!(matches!(
            enforce_tool_scope(
                &db,
                Some(&catalog),
                Mode::Enforce,
                principal,
                Some("rag_search"),
                None,
                &set(&["delete"]),
            ),
            Err(Error::Denied)
        ));
        // Valid approved record is consumed once and replay is refused.
        db.execute(
            "INSERT INTO tool_approval(id,principal_id,discord_id,tool,args,bind,card,origin,state,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            params![
                "APR-00000000000a",
                principal,
                "123456789012345678",
                "rag_delete",
                "{}",
                "{\"doc_id\": \"d-91\"}",
                "{}",
                "discord",
                "approved",
                now,
                now + 60,
            ],
        )
        .unwrap();
        let consumed = enforce_tool_scope(
            &db,
            Some(&catalog),
            Mode::Enforce,
            principal,
            Some("rag_delete"),
            Some("APR-00000000000a"),
            &set(&["delete"]),
        )
        .unwrap();
        assert_eq!(consumed.unwrap()["bind"], json!({"doc_id": "d-91"}));
        assert!(matches!(
            enforce_tool_scope(
                &db,
                Some(&catalog),
                Mode::Enforce,
                principal,
                Some("rag_delete"),
                Some("APR-00000000000a"),
                &set(&["delete"]),
            ),
            Err(Error::Denied)
        ));
    }
}
