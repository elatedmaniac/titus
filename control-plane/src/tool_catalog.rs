//! Datastore tool catalog: one manifest and one Cedar policy, filtered per caller.
//!
//! discord-link decides WHO may see a tool (live tier, private research, corpus
//! curator). The caller still intersects the list with what it is wired to reach;
//! deployment wiring never lives here.
use crate::{
    Error, Result,
    identity_api::{IdentityApi, Person, current, discord, live},
    identity_signing::now_ns,
};
use cedar_policy::{Authorizer, Context, Decision, Entities, PolicySet, Request};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, str::FromStr};

const MANIFEST: &str = include_str!("../tools/datastore.json");
const POLICY: &str = include_str!("../policies/tools.cedar");
const SCHEMA: &str = include_str!("../policies/tools.cedarschema");
pub(crate) const CATEGORIES: [&str; 3] = ["rag", "graph", "ticket"];
pub(crate) const ROLES: [&str; 3] = ["research", "datasci", "orchestrator"];
const TIERS: [&str; 3] = ["reader", "operator", "admin"];
/// The corpus scope only the curator may write to.
const SHARED: &str = "shared";

pub(crate) struct ToolCatalog {
    tools: Vec<Value>,
    policy: PolicySet,
    revision: String,
}

/// Who is asking and in which conversation; built only from verified identity.
pub(crate) struct Caller<'a> {
    pub(crate) person: &'a Person,
    pub(crate) curator: bool,
    pub(crate) private: bool,
}

fn flag(value: &Value) -> Result<bool> {
    value.as_bool().ok_or(Error::Unavailable)
}

fn valid_name(name: &str) -> bool {
    (2..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|v| v.is_ascii_lowercase() || v.is_ascii_digit() || v == b'_')
}

/// Reject a manifest entry the listing could not serve faithfully.
fn validate(tool: &Value, seen: &mut BTreeSet<String>) -> Result<()> {
    let keys: BTreeSet<&str> = tool
        .as_object()
        .ok_or(Error::Unavailable)?
        .keys()
        .map(String::as_str)
        .collect();
    let expected: BTreeSet<&str> = [
        "name",
        "category",
        "min_tier",
        "private_ok",
        "curated",
        "roles",
        "approval",
        "annotations",
        "ops",
        "gate",
        "spec",
    ]
    .into();
    let name = tool["name"].as_str().ok_or(Error::Unavailable)?;
    if keys != expected || !valid_name(name) || !seen.insert(name.to_owned()) {
        return Err(Error::Unavailable);
    }
    let roles = tool["roles"].as_array().ok_or(Error::Unavailable)?;
    if !CATEGORIES.contains(&tool["category"].as_str().unwrap_or_default())
        || !TIERS.contains(&tool["min_tier"].as_str().unwrap_or_default())
        || !["none", "required"].contains(&tool["approval"].as_str().unwrap_or_default())
        || roles.is_empty()
        || !roles
            .iter()
            .all(|r| ROLES.contains(&r.as_str().unwrap_or_default()))
    {
        return Err(Error::Unavailable);
    }
    flag(&tool["private_ok"])?;
    flag(&tool["annotations"]["readOnly"])?;
    flag(&tool["annotations"]["destructive"])?;
    let spec = &tool["spec"];
    let parameters = &spec["parameters"];
    let properties = parameters["properties"]
        .as_object()
        .ok_or(Error::Unavailable)?;
    if spec["name"] != name
        || spec["description"].as_str().is_none_or(str::is_empty)
        || parameters["type"] != "object"
        || parameters["additionalProperties"] != false
        || !parameters["required"].as_array().is_some_and(|r| {
            r.iter()
                .all(|v| v.as_str().is_some_and(|k| properties.contains_key(k)))
        })
    {
        return Err(Error::Unavailable);
    }
    // A curated tool must expose the shared scope, or there is nothing to narrow.
    if flag(&tool["curated"])?
        && !properties
            .get("scope")
            .and_then(|s| s["enum"].as_array())
            .is_some_and(|e| e.iter().any(|v| v == SHARED))
    {
        return Err(Error::Unavailable);
    }
    let ops = strings(&tool["ops"])?;
    if ops.is_empty() {
        return Err(Error::Unavailable);
    }
    // A gate exists exactly when approval is required, and gates only the tool's own ops.
    match (&tool["gate"], tool["approval"].as_str()) {
        (Value::Null, Some("none")) => Ok(()),
        (gate, Some("required")) if gate.is_object() => validate_gate(gate, &ops, properties),
        _ => Err(Error::Unavailable),
    }
}

/// A non-empty list of distinct non-empty strings.
fn strings(value: &Value) -> Result<BTreeSet<String>> {
    let items = value.as_array().ok_or(Error::Unavailable)?;
    let set: BTreeSet<String> = items
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .map(str::to_owned)
                .ok_or(Error::Unavailable)
        })
        .collect::<Result<_>>()?;
    if set.len() != items.len() {
        return Err(Error::Unavailable);
    }
    Ok(set)
}

fn validate_gate(
    gate: &Value,
    ops: &BTreeSet<String>,
    properties: &serde_json::Map<String, Value>,
) -> Result<()> {
    let gated = strings(&gate["ops"])?;
    let bind = gate["bind"].as_array().ok_or(Error::Unavailable)?;
    if gated.is_empty() || !gated.is_subset(ops) || bind.is_empty() {
        return Err(Error::Unavailable);
    }
    let mut fields = BTreeSet::new();
    for entry in bind {
        let keys: BTreeSet<&str> = entry
            .as_object()
            .ok_or(Error::Unavailable)?
            .keys()
            .map(String::as_str)
            .collect();
        let field = entry["field"].as_str().ok_or(Error::Unavailable)?;
        if !valid_name(field) || !fields.insert(field.to_owned()) {
            return Err(Error::Unavailable);
        }
        match (entry["arg"].as_str(), entry["derived"].as_str()) {
            // An argument the model supplies; optional ones name a default.
            (Some(arg), None)
                if properties.contains_key(arg)
                    && (keys == ["arg", "field"].into()
                        || keys == ["arg", "default", "field"].into()) => {}
            // A value the bot derives before asking; the pattern must pin it whole.
            (None, Some(pattern))
                if keys == ["derived", "field"].into()
                    && pattern.starts_with('^')
                    && pattern.ends_with('$')
                    && regex::Regex::new(pattern).is_ok() => {}
            _ => return Err(Error::Unavailable),
        }
    }
    let card = &gate["card"];
    let show = strings(&card["show"])?;
    if card["title"].as_str().is_none_or(str::is_empty)
        || !show
            .iter()
            .all(|v| fields.contains(v) || properties.contains_key(v))
    {
        return Err(Error::Unavailable);
    }
    Ok(())
}

impl ToolCatalog {
    pub(crate) fn open() -> Result<Self> {
        let manifest: Value = serde_json::from_str(MANIFEST).map_err(|_| Error::Unavailable)?;
        if manifest["version"] != 1 {
            return Err(Error::Unavailable);
        }
        let tools = manifest["tools"]
            .as_array()
            .filter(|t| !t.is_empty())
            .ok_or(Error::Unavailable)?
            .clone();
        let mut seen = BTreeSet::new();
        for tool in &tools {
            validate(tool, &mut seen)?;
        }
        let policy = PolicySet::from_str(POLICY).map_err(|_| Error::Unavailable)?;
        let (schema, _) =
            cedar_policy::Schema::from_cedarschema_str(SCHEMA).map_err(|_| Error::Unavailable)?;
        if !cedar_policy::Validator::new(schema)
            .validate(&policy, cedar_policy::ValidationMode::Strict)
            .validation_passed()
        {
            return Err(Error::Unavailable);
        }
        let digest = Sha256::new()
            .chain_update(MANIFEST)
            .chain_update([0])
            .chain_update(POLICY)
            .finalize();
        Ok(Self {
            tools,
            policy,
            revision: crate::safe::hex_prefix(digest, 16),
        })
    }

    pub(crate) fn revision(&self) -> &str {
        &self.revision
    }

    /// One manifest entry by name.
    pub(crate) fn tool(&self, name: &str) -> Option<&Value> {
        self.tools.iter().find(|t| t["name"] == name)
    }

    /// Union of all gated operations declared across the catalog manifest.
    pub(crate) fn gated_ops(&self) -> BTreeSet<String> {
        let mut ops = BTreeSet::new();
        for tool in &self.tools {
            if let Some(items) = tool["gate"]["ops"].as_array() {
                for item in items {
                    if let Some(name) = item.as_str() {
                        ops.insert(name.to_owned());
                    }
                }
            }
        }
        ops
    }

    /// May this caller be offered `name` at all (tier, private research)?
    pub(crate) fn offers(&self, caller: &Caller, name: &str) -> Result<bool> {
        match self.tool(name) {
            Some(tool) => self.permitted(caller, tool),
            None => Ok(false),
        }
    }

    #[cfg(test)]
    fn names(&self) -> BTreeSet<&str> {
        self.tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect()
    }

    fn permitted(&self, caller: &Caller, tool: &Value) -> Result<bool> {
        let name = tool["name"].as_str().ok_or(Error::Unavailable)?;
        let entities = Entities::from_json_value(
            json!([
                {"uid":{"type":"ToolAccess::User","id":caller.person.principal},
                 "attrs":{"tier":caller.person.tier},"parents":[]},
                {"uid":{"type":"ToolAccess::Tool","id":name},
                 "attrs":{"min_tier":tool["min_tier"],"private_ok":tool["private_ok"]},"parents":[]}
            ]),
            None,
        )
        .map_err(|_| Error::Unavailable)?;
        let request = Request::new(
            format!("ToolAccess::User::{}", json!(caller.person.principal))
                .parse()
                .map_err(|_| Error::Unavailable)?,
            "ToolAccess::Action::\"invoke\""
                .parse()
                .map_err(|_| Error::Unavailable)?,
            format!("ToolAccess::Tool::{}", json!(name))
                .parse()
                .map_err(|_| Error::Unavailable)?,
            Context::from_json_value(json!({"private": caller.private}), None)
                .map_err(|_| Error::Unavailable)?,
            None,
        )
        .map_err(|_| Error::Unavailable)?;
        Ok(Authorizer::new()
            .is_authorized(&request, &self.policy, &entities)
            .decision()
            == Decision::Allow)
    }

    /// The tools this caller may invoke, in manifest order. `role` narrows to one
    /// job's surface; `categories` (empty = all) narrows to tool classes.
    pub(crate) fn visible(
        &self,
        caller: &Caller,
        role: Option<&str>,
        categories: &BTreeSet<String>,
    ) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        for tool in &self.tools {
            if (!categories.is_empty()
                && !categories.contains(tool["category"].as_str().unwrap_or_default()))
                || role.is_some_and(|r| {
                    !tool["roles"]
                        .as_array()
                        .is_some_and(|roles| roles.iter().any(|v| v == r))
                })
                || !self.permitted(caller, tool)?
            {
                continue;
            }
            let mut spec = tool["spec"].clone();
            // Non-curators keep curated tools for their own corpus only: the model is
            // never offered a scope the store would refuse.
            if tool["curated"] == true && !caller.curator {
                let scope = &mut spec["parameters"]["properties"]["scope"]["enum"];
                if let Some(values) = scope.as_array_mut() {
                    values.retain(|v| v != SHARED);
                    if values.is_empty() {
                        continue;
                    }
                }
            }
            out.push(json!({
                "name": tool["name"],
                "category": tool["category"],
                "approval": tool["approval"],
                "annotations": tool["annotations"],
                "spec": spec,
            }));
        }
        Ok(out)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Listing {
    discord_id: String,
    #[serde(default = "public")]
    workspace: String,
    role: Option<String>,
    #[serde(default)]
    categories: Vec<String>,
}
fn public() -> String {
    "public".into()
}

impl IdentityApi {
    /// `POST /tools/catalog`: the bot (workload-authenticated before dispatch)
    /// names the Discord account exactly as it does for `/task-bundles`; tier,
    /// curator and revocation come from the live tables, never the request.
    pub(crate) fn tool_catalog(&self, db: &Connection, bytes: &[u8]) -> Result<Value> {
        let catalog = self.tools.as_ref().ok_or(Error::Unavailable)?;
        broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
        let req: Listing = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        let categories: BTreeSet<String> = req.categories.iter().cloned().collect();
        if !["public", "private"].contains(&req.workspace.as_str())
            || req.role.as_deref().is_some_and(|r| !ROLES.contains(&r))
            || categories.len() != req.categories.len()
            || !categories.iter().all(|c| CATEGORIES.contains(&c.as_str()))
        {
            return Err(Error::Invalid);
        }
        let person = live(db, discord(&req.discord_id)?)?;
        let ns = now_ns()?;
        current(db, &[&person.alias, &person.principal], ns)?;
        crate::task_auth::require_current(
            &self.revocations,
            &[&person.alias, &person.principal],
            ns,
        )?;
        let owner = std::env::var("LINK_PUBLIC_CORPUS_OWNER").unwrap_or_default();
        let owner = owner.trim();
        let caller = Caller {
            person: &person,
            curator: !owner.is_empty() && person.alias.eq_ignore_ascii_case(owner),
            private: req.workspace == "private",
        };
        let tools = catalog.visible(&caller, req.role.as_deref(), &categories)?;
        Ok(json!({"revision": catalog.revision(), "tools": tools}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(tier: &str) -> Person {
        Person {
            alias: "someone@example.com".into(),
            principal: "0ff0c972-bcca-470f-a26e-607ca24d1ac9".into(),
            tier: tier.into(),
        }
    }
    fn names(tools: &[Value]) -> BTreeSet<String> {
        tools
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    }
    fn list(tier: &str, curator: bool, private: bool, role: Option<&str>) -> Vec<Value> {
        let catalog = ToolCatalog::open().unwrap();
        let who = person(tier);
        catalog
            .visible(
                &Caller {
                    person: &who,
                    curator,
                    private,
                },
                role,
                &BTreeSet::new(),
            )
            .unwrap()
    }
    fn scope(tools: &[Value], name: &str) -> Value {
        tools.iter().find(|t| t["name"] == name).unwrap()["spec"]["parameters"]["properties"]
            ["scope"]["enum"]
            .clone()
    }

    #[test]
    fn manifest_and_policy_load_with_a_stable_revision() {
        let a = ToolCatalog::open().unwrap();
        let b = ToolCatalog::open().unwrap();
        assert_eq!(a.revision(), b.revision());
        assert_eq!(a.revision().len(), 16);
        assert_eq!(a.names().len(), 20); // report_publish joined the ticket tools (2026-11-02)
    }

    #[test]
    fn tiers_climb_one_ladder() {
        let reader = names(&list("reader", false, false, None));
        let operator = names(&list("operator", false, false, None));
        let admin = names(&list("admin", false, false, None));
        assert_eq!(
            reader,
            [
                "rag_search",
                "rag_list",
                "rag_read_document",
                "ticket_recall"
            ]
            .map(String::from)
            .into()
        );
        assert!(reader.is_subset(&operator) && operator.is_subset(&admin));
        assert!(operator.contains("ticket_close") && !operator.contains("graph_query"));
        assert_eq!(admin.len(), 20);
        assert!(list("", false, false, None).is_empty());
        assert!(list("owner", false, false, None).is_empty());
    }

    #[test]
    fn private_research_hides_shared_graph_and_ticket_state() {
        let private = names(&list("admin", true, true, None));
        assert!(private.iter().all(|n| n.starts_with("rag_")), "{private:?}");
        assert_eq!(private.len(), 6);
    }

    #[test]
    fn only_the_curator_is_offered_the_shared_scope() {
        let other = list("operator", false, false, None);
        assert_eq!(scope(&other, "rag_ingest_url"), json!(["private"]));
        assert_eq!(scope(&other, "rag_delete"), json!(["private"]));
        // Reading is not curated: everyone may still search the shared corpus.
        assert_eq!(
            scope(&other, "rag_search"),
            json!(["shared", "private", "both"])
        );
        let curator = list("operator", true, false, None);
        assert_eq!(
            scope(&curator, "rag_ingest_url"),
            json!(["shared", "private"])
        );
    }

    #[test]
    fn roles_narrow_to_one_job() {
        let orchestrator = names(&list("admin", false, false, Some("orchestrator")));
        assert!(orchestrator.contains("ticket_close") && !orchestrator.contains("graph_query"));
        let datasci = names(&list("admin", false, false, Some("datasci")));
        assert!(datasci.contains("graph_write") && !datasci.contains("rag_delete"));
        assert!(list("admin", false, false, Some("nobody")).is_empty());
    }

    #[test]
    fn categories_narrow_to_tool_classes() {
        let catalog = ToolCatalog::open().unwrap();
        let who = person("admin");
        let tickets = catalog
            .visible(
                &Caller {
                    person: &who,
                    curator: false,
                    private: false,
                },
                None,
                &["ticket".to_owned()].into(),
            )
            .unwrap();
        assert_eq!(tickets.len(), 7);
        assert!(tickets.iter().all(|t| t["category"] == "ticket"));
    }

    #[test]
    fn malformed_entries_are_refused() {
        let good: Value = serde_json::from_str::<Value>(MANIFEST).unwrap()["tools"][0].clone();
        let mut seen = BTreeSet::new();
        validate(&good, &mut seen).unwrap();
        assert!(validate(&good, &mut seen).is_err(), "duplicate name");
        for (path, value) in [
            ("/min_tier", json!("owner")),
            ("/category", json!("security")),
            ("/approval", json!("maybe")),
            ("/roles", json!([])),
            ("/spec/name", json!("other_tool")),
            ("/spec/parameters/additionalProperties", json!(true)),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(validate(&bad, &mut BTreeSet::new()).is_err(), "{path}");
        }
        let mut extra = good.clone();
        extra["owner"] = json!("me");
        assert!(validate(&extra, &mut BTreeSet::new()).is_err());
    }

    #[test]
    fn gated_ops_lists_every_manifest_gate_and_excludes_reads() {
        let catalog = ToolCatalog::open().unwrap();
        let gated = catalog.gated_ops();
        for op in [
            "ingest",
            "delete",
            "graph.mutate",
            "resources.create",
            "graph.create",
            "resources.recover",
            "graph.recover",
            "ticket.close",
        ] {
            assert!(gated.contains(op), "missing gated op {op}");
        }
        for op in [
            "read",
            "ticket.read",
            "ticket.write",
            "graph.query",
            "graph.schema",
            "resources.list",
        ] {
            assert!(!gated.contains(op), "unexpected gated op {op}");
        }
    }
}
