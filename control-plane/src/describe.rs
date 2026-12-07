//! What this control plane mounts, for `control-plane --print-routes` and docs/SYSTEM.md.
//!
//! The tables below are checked against the router and match-arm sources by the tests
//! at the bottom: add a route without listing it here (or the reverse) and `cargo test`
//! fails, so the generated system description cannot drift from what is served.

use serde_json::{Value, json};

/// The authorization a handler checks first. Every route names exactly one; a test in
/// `tests/api.rs` drives each non-public resource route without credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// No credential: health, JWKS, readiness.
    Public,
    /// Reachable only on the internal network (no credential is checked).
    NetworkOnly,
    /// A task grant carrying this operation scope.
    Grant(&'static str),
    /// A task grant carrying this scope, on a route that also writes the store.
    StoreGrant(&'static str),
    /// The scope depends on the command in the body (e.g. `resources.*`).
    PerCommand(&'static str),
    /// A grant scope that also requires the caller to own the resource.
    Owner(&'static str),
    /// A workload (service) token.
    Workload,
    /// A workload token, for the ticket feed.
    WorkloadTicketFeed,
    /// A workload token plus an admin's link token.
    WorkloadAndAdminLink,
    /// A bearer credential checked inline by the handler.
    Bearer,
    /// A browser session behind Cloudflare Access.
    BrowserSession,
    /// The secret of an onboarding page link: in the address once, then an HttpOnly cookie.
    Invitation,
}
impl Auth {
    pub fn is_public(self) -> bool {
        matches!(self, Auth::Public | Auth::NetworkOnly)
    }
    /// The label `--print-routes` and docs/SYSTEM.md show.
    pub fn label(self) -> String {
        match self {
            Auth::Public => "public".into(),
            Auth::NetworkOnly => "network only".into(),
            Auth::Grant(scope) => scope.into(),
            Auth::StoreGrant(scope) => format!("{scope} (store)"),
            Auth::PerCommand(scope) => format!("per command ({scope})"),
            Auth::Owner(scope) => format!("{scope} (owner)"),
            Auth::Workload => "workload token".into(),
            Auth::WorkloadTicketFeed => "workload token (ticket feed)".into(),
            Auth::WorkloadAndAdminLink => "workload token + admin link token".into(),
            Auth::Bearer => "bearer (inline)".into(),
            Auth::BrowserSession => "browser session (Cloudflare Access)".into(),
            Auth::Invitation => "invitation link".into(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Route {
    pub service: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    /// The authorization operation or scheme the handler checks first.
    pub auth: Auth,
}
impl Route {
    const fn new(
        service: &'static str,
        method: &'static str,
        path: &'static str,
        auth: Auth,
    ) -> Self {
        Self {
            service,
            method,
            path,
            auth,
        }
    }
}

pub const ROUTES: &[Route] = &[
    Route::new(
        "resources",
        "GET",
        "/v1/resources",
        Auth::Grant("resources.list"),
    ),
    Route::new(
        "resources",
        "POST",
        "/v1/resources",
        Auth::Grant("resources.create"),
    ),
    Route::new(
        "resources",
        "GET",
        "/v1/diagnostics/timings",
        Auth::Grant("resources.list"),
    ),
    Route::new("resources", "GET", "/v1/readyz", Auth::Public),
    Route::new(
        "resources",
        "GET",
        "/v1/resources/{id}",
        Auth::Grant("resources.inspect"),
    ),
    Route::new(
        "resources",
        "GET",
        "/v1/resources/{id}/operations",
        Auth::Grant("operations.inspect"),
    ),
    Route::new(
        "resources",
        "POST",
        "/v1/resources/{id}/operations",
        Auth::PerCommand("resources.*"),
    ),
    Route::new(
        "resources",
        "POST",
        "/v1/resources/{id}/read",
        Auth::PerCommand("resources.*"),
    ),
    Route::new(
        "resources",
        "POST",
        "/v1/imports/plans",
        Auth::Grant("import.plan"),
    ),
    Route::new(
        "resources",
        "GET",
        "/v1/resources/{id}/imports",
        Auth::Grant("import.inspect"),
    ),
    Route::new(
        "resources",
        "GET",
        "/v1/imports/plans/{id}",
        Auth::Grant("import.inspect"),
    ),
    Route::new(
        "resources",
        "POST",
        "/v1/imports/plans/{id}/approve",
        Auth::Grant("import.approve"),
    ),
    Route::new(
        "resources",
        "POST",
        "/v1/imports/plans/{id}/execute",
        Auth::StoreGrant("import.execute"),
    ),
    Route::new(
        "resources",
        "POST",
        "/v1/imports/plans/{id}/cancel",
        Auth::Grant("operations.cancel"),
    ),
    Route::new(
        "resources",
        "GET",
        "/v1/operations/{id}",
        Auth::Grant("operations.inspect"),
    ),
    Route::new(
        "resources",
        "POST",
        "/v1/operations/{id}/cancel",
        Auth::Grant("operations.cancel"),
    ),
    Route::new(
        "resources",
        "GET",
        "/v1/resources/{id}/permissions",
        Auth::Grant("permissions.list"),
    ),
    Route::new(
        "resources",
        "PUT",
        "/v1/resources/{id}/permissions/{principal}",
        Auth::Grant("permissions.update"),
    ),
    Route::new(
        "resources",
        "DELETE",
        "/v1/resources/{id}/permissions/{principal}",
        Auth::Grant("permissions.update"),
    ),
    Route::new(
        "tickets",
        "POST",
        "/v1/tickets",
        Auth::Grant("ticket.write"),
    ),
    Route::new("tickets", "GET", "/v1/tickets", Auth::Grant("ticket.read")),
    Route::new(
        "tickets",
        "GET",
        "/v1/tickets/search",
        Auth::Grant("ticket.read"),
    ),
    Route::new(
        "tickets",
        "GET",
        "/v1/tickets/feed",
        Auth::WorkloadTicketFeed,
    ),
    Route::new(
        "tickets",
        "GET",
        "/v1/tickets/{reference}",
        Auth::Grant("ticket.read"),
    ),
    Route::new(
        "tickets",
        "PATCH",
        "/v1/tickets/{reference}",
        Auth::Grant("ticket.write"),
    ),
    Route::new(
        "tickets",
        "GET",
        "/v1/tickets/{reference}/events",
        Auth::Grant("ticket.read"),
    ),
    Route::new(
        "tickets",
        "POST",
        "/v1/tickets/{reference}/notes",
        Auth::Grant("ticket.write"),
    ),
    Route::new(
        "tickets",
        "GET",
        "/v1/tickets/{reference}/goal",
        Auth::Grant("ticket.read"),
    ),
    Route::new(
        "tickets",
        "POST",
        "/v1/tickets/{reference}/goal",
        Auth::Grant("ticket.write"),
    ),
    Route::new(
        "tickets",
        "POST",
        "/v1/tickets/{reference}/log",
        Auth::Grant("ticket.write"),
    ),
    Route::new(
        "tickets",
        "POST",
        "/v1/tickets/{reference}/attach",
        Auth::Grant("ticket.write"),
    ),
    Route::new(
        "tickets",
        "POST",
        "/v1/tickets/{reference}/record",
        Auth::Grant("ticket.write"),
    ),
    Route::new(
        "tickets",
        "GET",
        "/v1/tickets/{reference}/turns",
        Auth::Grant("ticket.read"),
    ),
    Route::new(
        "tickets",
        "GET",
        "/v1/tickets/{reference}/turns/{rid}",
        Auth::Grant("ticket.read"),
    ),
    Route::new(
        "tickets",
        "PUT",
        "/v1/tickets/{reference}/turns/{rid}",
        Auth::Grant("ticket.write"),
    ),
    Route::new(
        "tickets",
        "PUT",
        "/v1/tickets/{reference}/checkpoint",
        Auth::Grant("ticket.write"),
    ),
    Route::new(
        "tickets",
        "POST",
        "/v1/tickets/{reference}/close-proposal",
        Auth::Grant("ticket.write"),
    ),
    Route::new(
        "tickets",
        "POST",
        "/v1/tickets/{reference}/close",
        Auth::Grant("ticket.close"),
    ),
    Route::new(
        "tickets",
        "POST",
        "/v1/tickets/{reference}/reopen",
        Auth::Grant("ticket.close"),
    ),
    Route::new(
        "tickets",
        "GET",
        "/v1/tickets/audit/verify",
        Auth::Grant("ticket.read"),
    ),
    Route::new("graphs", "GET", "/graphs", Auth::Grant("graph.list")),
    Route::new("graphs", "POST", "/graphs", Auth::Grant("graph.create")),
    Route::new("graphs", "GET", "/graphs/{id}", Auth::Grant("graph.status")),
    Route::new(
        "graphs",
        "POST",
        "/graphs/{id}/recover",
        Auth::Grant("graph.recover"),
    ),
    Route::new(
        "graphs",
        "GET",
        "/internal/graphs/{id}/{operation}",
        Auth::Owner("graph.<operation>"),
    ),
    Route::new("collections", "POST", "/lease", Auth::Bearer),
    Route::new("collections", "POST", "/dashboard-lease", Auth::Bearer),
    Route::new("collections", "GET", "/metrics", Auth::NetworkOnly),
    Route::new("identity", "POST", "/tokens", Auth::Workload),
    Route::new("identity", "POST", "/task-bundles", Auth::Workload),
    Route::new("identity", "POST", "/tools/catalog", Auth::Workload),
    Route::new("identity", "POST", "/approvals", Auth::Workload),
    Route::new("identity", "POST", "/approvals/list", Auth::Workload),
    Route::new("identity", "POST", "/privacy", Auth::Workload),
    Route::new("identity", "POST", "/invitations", Auth::Workload),
    Route::new("identity", "POST", "/invite-pages", Auth::Workload),
    Route::new("identity", "GET", "/invite-page/enter", Auth::Invitation),
    Route::new("identity", "GET", "/invite-page/session", Auth::Invitation),
    Route::new("identity", "POST", "/invite-page/link", Auth::Invitation),
    Route::new(
        "identity",
        "POST",
        "/approvals/{id}/decision",
        Auth::Workload,
    ),
    Route::new("identity", "POST", "/approvals/{id}/cancel", Auth::Workload),
    Route::new("identity", "PUT", "/principals/{id}", Auth::Workload),
    Route::new("identity", "DELETE", "/principals/{id}", Auth::Workload),
    Route::new(
        "identity",
        "PUT",
        "/channels/{id}",
        Auth::WorkloadAndAdminLink,
    ),
    Route::new(
        "identity",
        "DELETE",
        "/channels/{id}",
        Auth::WorkloadAndAdminLink,
    ),
    Route::new("identity", "POST", "/deauth/{id}", Auth::Workload),
    Route::new("identity", "DELETE", "/bindings/{id}", Auth::Workload),
    Route::new("identity", "DELETE", "/invitations/{id}", Auth::Workload),
    Route::new(
        "identity",
        "POST",
        "/invitations/{id}/noticed",
        Auth::Workload,
    ),
    Route::new(
        "identity",
        "POST",
        "/onboarding/{id}/events",
        Auth::Workload,
    ),
    Route::new("identity", "POST", "/moderation/{id}/{id}", Auth::Workload),
    Route::new("identity", "POST", "/offboard/{id}", Auth::Workload),
    Route::new(
        "identity",
        "GET",
        "/broker-grants/context",
        Auth::BrowserSession,
    ),
    Route::new("identity", "POST", "/broker-grants", Auth::BrowserSession),
    Route::new("identity", "GET", "/unlink", Auth::BrowserSession),
    Route::new("identity", "POST", "/unlink", Auth::BrowserSession),
    Route::new("identity", "GET", "/broker-google", Auth::BrowserSession),
    Route::new(
        "identity",
        "POST",
        "/broker-google/start",
        Auth::BrowserSession,
    ),
    Route::new(
        "identity",
        "GET",
        "/broker-google/callback",
        Auth::BrowserSession,
    ),
    Route::new(
        "identity",
        "POST",
        "/broker-google/disconnect",
        Auth::BrowserSession,
    ),
    Route::new(
        "identity",
        "POST",
        "/internal/broker-session",
        Auth::Workload,
    ),
    Route::new("identity", "PUT", "/internal/credentials", Auth::Workload),
    Route::new("identity", "PATCH", "/internal/credentials", Auth::Workload),
    Route::new(
        "identity",
        "DELETE",
        "/internal/credentials",
        Auth::Workload,
    ),
    Route::new("identity", "POST", "/internal/credentials", Auth::Workload),
    Route::new("identity", "POST", "/internal/person", Auth::Workload),
    Route::new(
        "identity",
        "POST",
        "/internal/credentials/send",
        Auth::Workload,
    ),
    Route::new("identity", "GET", "/principals", Auth::Workload),
    Route::new("identity", "GET", "/changes", Auth::Workload),
    Route::new("identity", "GET", "/healthz", Auth::Public),
    Route::new("identity", "GET", "/jwks", Auth::Public),
    Route::new(
        "identity",
        "GET",
        "/internal/broker-authority",
        Auth::Workload,
    ),
    Route::new("identity", "GET", "/audit", Auth::Workload),
    Route::new("identity", "GET", "/command-access", Auth::Workload),
    Route::new("identity", "GET", "/invitations/redeemed", Auth::Workload),
];

/// SQLite files the control plane owns, relative to its data mounts.
pub const DATASTORES: &[(&str, &str)] = &[
    (
        "tickets (hash-chained work items)",
        "/data/docling/work/work.sqlite3",
    ),
    (
        "resource catalog, operations, imports, graph registry",
        "/data/docling/graphs/registry.sqlite3",
    ),
    (
        "identity: principals, bindings, task grants, approvals",
        "/data/link/bindings.sqlite",
    ),
];

/// Every environment variable the control plane reads (names only, never values).
pub const ENVIRONMENT: &[&str] = &[
    "AUTH_REVOCATIONS_FILE",
    "CONTROL_APPROVALS",
    "CONTROL_DISPATCH_WORKERS",
    "CONTROL_IDENTITY",
    "CONTROL_NATIVE_DS",
    "CONTROL_OPERATION_NOTIFY_TOKEN",
    "CONTROL_OPERATION_NOTIFY_TOKEN_FILE",
    "CONTROL_OPERATION_NOTIFY_URL",
    "CONTROL_READ_SLOTS",
    "CONTROL_RESOURCE_API",
    "CONTROL_GOALS_ENABLED",
    "CONTROL_RESOURCE_COLLECTIONS",
    "CONTROL_RESOURCE_POSTGRES",
    "CONTROL_RESOURCE_SHARING",
    "CONTROL_TICKET_API",
    "CONTROL_TICKET_STORE",
    "CONTROL_TOOL_CATALOG",
    "DS_AGENT_TOKEN_PUBLIC_KEY",
    "DS_QUEUE_WAIT_SECONDS",
    "DS_STATE_DIR",
    "DS_WORKSPACE_DIR",
    "GRAPH_RESOLVER_URL",
    "INGEST_AGENT_TOKEN_PUBLIC_KEY",
    "INGEST_DATA_DIR",
    "INGEST_GRAPH_OWNER_LIMIT",
    "INGEST_GRAPH_STORE_LIMIT",
    "LINK_ALLOWED_CHANNELS",
    "LINK_BROKER_AUTHORITY_TOKEN_FILE",
    "LINK_BROKER_GOOGLE_CLIENT_FILE",
    "LINK_BROKER_GOOGLE_TOKEN_KEY_FILE",
    "LINK_CREDENTIAL_KEY_FILE",
    "LINK_BROKER_GRAPH_OWNER",
    "LINK_BROKER_GRAPH_RESOURCE",
    "LINK_CF_ACCESS_AUD",
    "LINK_CF_ACCESS_TEAM_DOMAIN",
    "LINK_CF_ACCOUNT_ID",
    "LINK_CF_CLEANUP_TOKEN_FILE",
    "LINK_CF_INVITED_APP_IDS",
    "LINK_CF_INVITED_GROUP_ID",
    "LINK_CF_OFFBOARD_APP_IDS",
    "LINK_CF_OFFBOARD_GROUP_ID",
    "LINK_CF_REVOKE_TOKEN_FILE",
    "LINK_DASHBOARD_OWNER",
    "LINK_DATA_DIR",
    "LINK_EXEC_CHANNELS",
    "LINK_INFERENCE_ENABLED",
    "LINK_INFERENCE_MAX_TOKENS",
    "LINK_INFERENCE_MODEL",
    "LINK_INVITATION_TTL_HOURS",
    "LINK_ONBOARDING_URL",
    "LINK_PRINCIPALS",
    "LINK_PUBLIC_CORPUS_OWNER",
    "LINK_PUBLIC_URL",
    "LINK_ROSTER_PATH",
    "LINK_SELFTEST",
    "LINK_TICKETS_URL",
    "LINK_TOKEN_SIGNING_KEY",
    "LINK_TOKEN_SIGNING_KEYS",
    "LINK_TOKEN_TTL_SECONDS",
    "MINT_SVC",
    "RAG_MCP_ACTING_USER",
    "TICKETS_APP_PASSWORD",
    "TICKETS_DB_CA",
    "TICKETS_DB_HOST",
    "TICKETS_DB_PASSWORD",
    "TICKETS_DB_PORT",
    "TICKETS_DB_SCHEMA",
];

pub fn describe() -> Value {
    json!({
        "service": "control-plane",
        "routes": ROUTES.iter().map(|r| json!({"service": r.service, "method": r.method, "path": r.path, "auth": r.auth.label()})).collect::<Vec<_>>(),
        "datastores": DATASTORES.iter().map(|(name, path)| json!({"name": name, "path": path, "kind": "sqlite"})).collect::<Vec<_>>(),
        "environment": ENVIRONMENT,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn source(name: &str) -> String {
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(name))
            .unwrap()
    }

    /// (method, path) for every `.route("path", get(..).post(..))` in an axum router.
    fn axum_routes(src: &str) -> BTreeSet<(String, String)> {
        let start = regex::Regex::new(r#"\.route\(\s*"([^"]+)"\s*,"#).unwrap();
        let method = regex::Regex::new(r"\b(get|post|put|patch|delete)\(\w+\)").unwrap();
        let bytes = src.as_bytes();
        let mut out = BTreeSet::new();
        for m in start.captures_iter(src) {
            let whole = m.get(0).unwrap();
            let (mut depth, mut j) = (1i32, whole.end());
            while depth > 0 && j < bytes.len() {
                match bytes[j] {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => (),
                }
                j += 1;
            }
            for c in method.captures_iter(crate::safe::part(src, whole.end()..j - 1)) {
                out.insert((c[1].to_uppercase(), m[1].to_string()));
            }
        }
        out
    }

    /// (method, path) for the identity API's hand-written match arms.
    fn identity_routes() -> BTreeSet<(String, String)> {
        let literal =
            regex::Regex::new(r#"\(\s*"(GET|POST|PUT|PATCH|DELETE)"\s*,\s*"(/[^"]*)"\s*\)\s*=>"#)
                .unwrap();
        let pattern = regex::Regex::new(
            r#"\(\s*"(GET|POST|PUT|PATCH|DELETE)"\s*,\s*_\s*\)\s*if\s+([^=]*(?:==[^=]*)*?)=>"#,
        )
        .unwrap();
        let segment = regex::Regex::new(r#"parts\[(\d)\]\s*==\s*"([a-z-]+)""#).unwrap();
        let length = regex::Regex::new(r"parts\.len\(\)\s*==\s*(\d)").unwrap();
        let direct = regex::Regex::new(r#"method\s*==\s*Method::(GET|POST|PUT|PATCH|DELETE)\s*&&\s*uri\.path\(\)\s*==\s*"(/[^"]+)""#).unwrap();
        let read = regex::Regex::new(r#"(?m)^\s+"(/[a-z][^"]*)"\s*=>"#).unwrap();
        let mut out = BTreeSet::new();
        for file in [
            "identity_api.rs",
            "identity_google.rs",
            "identity_credentials.rs",
            "identity_invite_page.rs",
            "identity_unlink.rs",
        ] {
            let src = source(file);
            for c in literal.captures_iter(&src) {
                out.insert((c[1].to_string(), c[2].to_string()));
            }
            for c in pattern.captures_iter(&src) {
                let n = length
                    .captures(&c[2])
                    .map_or(3, |l| l[1].parse::<usize>().unwrap());
                let mut parts = vec!["{id}".to_string(); n - 1];
                for s in segment.captures_iter(&c[2]) {
                    parts[s[1].parse::<usize>().unwrap() - 1] = s[2].to_string();
                }
                out.insert((c[1].to_string(), format!("/{}", parts.join("/"))));
            }
            for c in direct.captures_iter(&src) {
                out.insert((c[1].to_string(), c[2].to_string()));
            }
        }
        for file in ["identity_reads.rs", "identity_ops.rs"] {
            for c in read.captures_iter(&source(file)) {
                out.insert(("GET".into(), c[1].to_string()));
            }
        }
        out
    }

    fn table(service: &str) -> BTreeSet<(String, String)> {
        ROUTES
            .iter()
            .filter(|r| r.service == service)
            .map(|r| (r.method.to_string(), r.path.to_string()))
            .collect()
    }

    #[test]
    fn route_table_matches_what_the_routers_mount() {
        for (service, file) in [
            ("resources", "api.rs"),
            ("tickets", "ticket/api.rs"),
            ("graphs", "graph_provisioner.rs"),
            ("collections", "collection_provisioner.rs"),
        ] {
            assert_eq!(
                table(service),
                axum_routes(&source(file)),
                "{service} routes drifted from describe.rs"
            );
        }
        assert_eq!(
            table("identity"),
            identity_routes(),
            "identity routes drifted from describe.rs"
        );
        assert!(ROUTES.iter().all(|r| !r.auth.label().is_empty()));
    }

    #[test]
    fn environment_list_matches_what_the_code_reads() {
        let read = regex::Regex::new(r#"(?:env::var|bounded_env)\("([A-Z_]+)""#).unwrap();
        let mut found = BTreeSet::new();
        let mut stack = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs")
                    && !path.ends_with("describe.rs")
                {
                    for c in read.captures_iter(&std::fs::read_to_string(&path).unwrap()) {
                        found.insert(c[1].to_string());
                    }
                }
            }
        }
        let listed: BTreeSet<String> = ENVIRONMENT.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            listed, found,
            "environment variables drifted from describe.rs"
        );
    }
}
