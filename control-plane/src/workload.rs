//! Service authentication for control-plane verifiers (docs/workload-credentials.md).
//!
//! Every place that once compared a static shared secret now accepts a workload
//! token for its own audience. A static secret is still honoured only while it is
//! configured, and each acceptance increments `static_service_credentials` so the
//! transition can be confirmed complete before the secrets are removed.
use crate::{Error, Result};
use axum::http::HeaderMap;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

/// Fixed verifier labels for the static-credential counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verifier {
    IdentityInternal,
    IdentityReadonly,
    DsSupervisor,
    Catalog,
    RagProvisioner,
    ManagedGraphResolver,
    CollectionProvisioner,
}
const LABELS: [&str; 7] = [
    "identity_internal",
    "identity_readonly",
    "ds_supervisor",
    "catalog",
    "rag_provisioner",
    "managed_graph_resolver",
    "collection_provisioner",
];
static STATIC: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

pub fn static_accepted(verifier: Verifier) {
    STATIC[verifier as usize].fetch_add(1, Relaxed);
}
/// `(label, count)` for every verifier, including the in-process graph gateway.
pub fn static_counts() -> Vec<(&'static str, u64)> {
    let mut counts: Vec<_> = LABELS
        .iter()
        .zip(STATIC.iter())
        .map(|(label, count)| (*label, count.load(Relaxed)))
        .collect();
    counts.push((
        "managed_graph_gateway",
        broker_authn::workload::GATEWAY_STATIC.load(Relaxed),
    ));
    counts
}

/// Who authenticated the service hop.
#[derive(Debug, PartialEq, Eq)]
pub enum Caller {
    Workload(String),
    Static(Verifier),
}
/// Workloads each verifier admits (contract table "Allowed `sub`"). The
/// acting-identity route admits only `rag-mcp` and is checked separately.
pub fn route_clients(audience: &str) -> &'static [&'static str] {
    match audience {
        "identity" | "ds-kernel" | "docling-ingest" => &["discord-bot"],
        "control-plane" | "managed-graph" | "rag-provisioner" => &["discord-bot", "docling-ingest"],
        // Workload-only routes (no task grant). The ticket feed serves docling's
        // indexer; tickets are public and the feed holds nothing ticket.read does not.
        TICKET_FEED => &["docling-ingest"],
        _ => &[],
    }
}
/// Route-table key for `GET /v1/tickets/feed` (audience `control-plane`, no grant).
pub const TICKET_FEED: &str = "control-plane:ticket-feed";
/// Workloads that may present a task grant minted for a different actor on an
/// audience: docling-ingest forwards the user's bot-minted grant to the catalog,
/// the graph broker and the provisioner. Fixed by design, never configurable.
pub fn forwarders(audience: &str) -> &'static [&'static str] {
    match audience {
        "control-plane" | "managed-graph" | "rag-provisioner" => &["docling-ingest"],
        _ => &[],
    }
}
impl Caller {
    /// A workload caller must be the grant's actor, or a declared forwarding
    /// workload for this audience. The caller's membership in the route's allowed
    /// set was already enforced at verification. A static secret predates workload
    /// identity and carries no name to compare.
    pub fn acts_as(&self, actor: &str, audience: &str) -> Result<()> {
        match self {
            Caller::Workload(sub)
                if sub != actor && !forwarders(audience).contains(&sub.as_str()) =>
            {
                Err(Error::Denied)
            }
            _ => Ok(()),
        }
    }
}

/// A static secret source, honoured only while present.
#[derive(Clone, Debug)]
pub enum Secret {
    Env(Option<String>),
    File(PathBuf),
}
impl Secret {
    /// An optional environment secret: unset or empty means not configured; set but
    /// shorter than `minimum` is a configuration error.
    pub fn env(name: &str, minimum: usize) -> Result<Self> {
        match std::env::var(name) {
            Ok(value) if !value.trim().is_empty() => {
                if value.trim().len() < minimum {
                    return Err(Error::Unavailable);
                }
                Ok(Secret::Env(Some(value.trim().to_owned())))
            }
            _ => Ok(Secret::Env(None)),
        }
    }
    pub fn file(path: impl AsRef<Path>) -> Self {
        Secret::File(path.as_ref().to_path_buf())
    }
    pub fn value(&self) -> Option<String> {
        match self {
            Secret::Env(value) => value.clone(),
            Secret::File(path) => std::fs::read_to_string(path)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| v.len() >= 32),
        }
    }
    pub fn configured(&self) -> bool {
        self.value().is_some()
    }
}

fn merge(into: &mut Vec<Value>, keys: &Value) {
    for key in keys["keys"].as_array().into_iter().flatten() {
        if !into.iter().any(|k| k["kid"] == key["kid"]) {
            into.push(key.clone());
        }
    }
}
/// Verification keys: the in-process task signer's published set (active and
/// retiring) plus any configured public JWKS, de-duplicated by `kid`.
pub fn verification_keys(extra: Option<&Value>) -> Value {
    let mut keys = Vec::new();
    if let Ok(signer) = crate::identity_signing::Signer::configured() {
        merge(&mut keys, &signer.jwks());
    }
    for name in [
        "WORKLOAD_TOKEN_PUBLIC_KEY",
        "AGENT_TOKEN_PUBLIC_KEY",
        "DS_AGENT_TOKEN_PUBLIC_KEY",
        "INGEST_AGENT_TOKEN_PUBLIC_KEY",
    ] {
        if let Some(value) = std::env::var(name)
            .ok()
            .and_then(|v| broker_authn::workload::keys_from(&v))
        {
            merge(&mut keys, &value);
        }
    }
    if let Some(extra) = extra {
        merge(&mut keys, extra);
    }
    json!({"keys":keys})
}

/// Authenticate one service hop from the single `header` value.
///
/// With `bearer`, the header carries `Bearer <credential>`. A JWT-shaped value is
/// verified as a workload token for `audience` with a subject in `allowed`; any
/// other value must equal one of the configured `statics`.
pub fn authenticate(
    headers: &HeaderMap,
    header: &str,
    bearer: bool,
    keys: &Value,
    audience: &str,
    allowed: &[&str],
    statics: &[(&Secret, Verifier)],
) -> Result<Caller> {
    if headers.get_all(header).iter().count() != 1 {
        return Err(Error::Denied);
    }
    let raw = headers
        .get(header)
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::Denied)?;
    let supplied = if bearer {
        raw.strip_prefix("Bearer ").ok_or(Error::Denied)?
    } else {
        raw
    };
    if broker_authn::workload::looks_like_token(supplied) {
        let revocations = std::env::var_os("AUTH_REVOCATIONS_FILE").map(std::path::PathBuf::from);
        return broker_authn::workload::verify_current(
            supplied,
            keys,
            audience,
            allowed,
            revocations.as_deref(),
        )
        .map(Caller::Workload)
        .map_err(|_| Error::Denied);
    }
    for (secret, verifier) in statics {
        if let Some(expected) = secret.value()
            && broker_authn::workload::static_matches(supplied, &expected)
        {
            static_accepted(*verifier);
            return Ok(Caller::Static(*verifier));
        }
    }
    Err(Error::Denied)
}

/// HMAC key for browser CSRF tokens. It must not depend on a service credential
/// that is being retired: `LINK_CSRF_KEY` when set, else the legacy internal token
/// while it still exists (so in-flight forms survive the transition), else one
/// random key per process (forms live at most minutes; a restart asks again).
// Without system randomness there is no key to make; stopping is the only safe answer.
#[allow(clippy::expect_used)]
pub fn csrf_key() -> &'static str {
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        for name in ["LINK_CSRF_KEY", "LINK_INTERNAL_TOKEN"] {
            if let Ok(value) = std::env::var(name)
                && value.trim().len() >= 32
            {
                return value.trim().to_owned();
            }
        }
        let mut seed = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
            .expect("system randomness");
        seed.iter().map(|v| format!("{v:02x}")).collect()
    })
}
