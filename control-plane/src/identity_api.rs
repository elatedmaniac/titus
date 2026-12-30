//! Native identity mutations and signing over the established authority tables.
use crate::{
    Error, Result,
    identity_database::IdentityDatabase,
    identity_signing::{Signer, now_ns},
    identity_writes::{audit, banned, hash, pending, present, privacy},
};
use axum::{
    Json,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

const LEGACY_TOKEN_AUDIENCES: [&str; 2] = ["docling-ingest", "ds-kernel"];
const ADMIN_LINK_AUDIENCE: &str = "discord-link";
const ADMIN_TOKEN_MAX_TTL: u64 = 60;

/// Validate `POST /tokens` audiences against the caller's live tier.
/// Returns `Ok(true)` when minting a short-lived `discord-link` admin token.
pub(crate) fn validate_token_audiences(audiences: &[String], tier: &str) -> Result<bool> {
    if audiences.is_empty() || audiences.len() > 8 {
        return Err(Error::Invalid);
    }
    let mut seen = BTreeSet::new();
    for aud in audiences {
        if aud.is_empty() || aud.len() > 128 || aud.chars().any(char::is_control) {
            return Err(Error::Invalid);
        }
        if !seen.insert(aud.as_str()) {
            return Err(Error::Invalid);
        }
    }
    if seen.contains(ADMIN_LINK_AUDIENCE) {
        if seen.len() != 1 {
            return Err(Error::Invalid);
        }
        if tier != "admin" {
            return Err(Error::Denied);
        }
        return Ok(true);
    }
    if seen.iter().any(|aud| !LEGACY_TOKEN_AUDIENCES.contains(aud)) {
        return Err(Error::Denied);
    }
    Ok(false)
}

pub(crate) fn verify_admin_token(
    db: &Connection,
    revocations: &std::path::Path,
    jwks: &Value,
    token: &str,
) -> Result<String> {
    let claims = broker_authn::delegation::signed_for(
        token,
        jwks,
        "strands+jwt",
        "discord-link",
        ADMIN_LINK_AUDIENCE,
    )
    .map_err(|_| Error::Denied)?;
    let who = email(claims["sub"].as_str().ok_or(Error::Denied)?)?;
    let issued = claims["issued_ns"].as_u64().ok_or(Error::Denied)?;
    let iat = claims["iat"].as_u64().ok_or(Error::Denied)?;
    let exp = claims["exp"].as_u64().ok_or(Error::Denied)?;
    if iat != issued / 1_000_000_000
        || exp <= iat
        || exp - iat > ADMIN_TOKEN_MAX_TTL
        || issued > now_ns()?
        || tier(db, &who)?.as_deref() != Some("admin")
        || banned(db, "email", &who)?
    {
        return Err(Error::Denied);
    }
    current(db, &[&who], issued)?;
    crate::task_auth::require_current(revocations, &[&who], issued)?;
    Ok(who)
}

pub struct IdentityApi {
    pub(crate) database: IdentityDatabase,
    pub(crate) signer: Signer,
    /// Transition only: the static internal bearer, honoured while configured.
    pub(crate) internal: crate::workload::Secret,
    /// Keys for workload tokens presented to this service.
    pub(crate) keys: Value,
    /// Workload client registry (`inference/clients.sqlite3`).
    workloads: IdentityDatabase,
    /// The one principal rag-mcp may act for; never caller-supplied.
    acting: Option<String>,
    pub(crate) owner: String,
    pub(crate) revocations: PathBuf,
    ttl: u64,
    invitation_ttl: u64,
    inference: Option<crate::identity_inference::Inference>,
    pub(crate) external: std::sync::Mutex<()>,
    pub(crate) google: crate::identity_google::Google,
    pub(crate) credentials: crate::identity_credentials::Credentials,
    dashboard: crate::identity_dashboard::Dashboards,
    /// Datastore tool catalog; `None` until `CONTROL_TOOL_CATALOG=true`.
    pub(crate) tools: Option<crate::tool_catalog::ToolCatalog>,
    /// How `/task-bundles` treats bundles naming a catalog tool (`CONTROL_APPROVALS`).
    pub(crate) approvals: crate::approvals::Mode,
    pub(crate) health: Value,
    pub(crate) broker: Option<crate::identity_ops::BrokerAuthority>,
}
pub(crate) struct Person {
    pub(crate) alias: String,
    pub(crate) principal: String,
    pub(crate) tier: String,
}
pub(crate) fn discord(value: &str) -> Result<&str> {
    if !(15..=21).contains(&value.len()) || !value.bytes().all(|v| v.is_ascii_digit()) {
        return Err(Error::Invalid);
    }
    Ok(value)
}
fn email(value: &str) -> Result<String> {
    let value = value.trim().to_lowercase();
    if value.len() > 254
        || !value
            .split_once('@')
            .is_some_and(|(a, b)| !a.is_empty() && b.contains('.') && !b.contains('@'))
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>\"';/\\".contains(c))
    {
        return Err(Error::Invalid);
    }
    Ok(value)
}
fn tier(db: &Connection, alias: &str) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT tier FROM auth_principals WHERE email=?",
            [alias],
            |r| r.get(0),
        )
        .optional()?)
}
pub(crate) fn current(db: &Connection, subjects: &[&str], issued: u64) -> Result<()> {
    for subject in subjects {
        if privacy(db, subject)?
            || present(
                db,
                "SELECT 1 FROM credential_revocation WHERE subject=? AND cutoff_ns>=?",
                params![hash(&subject.trim().to_lowercase()), issued],
            )?
        {
            return Err(Error::Denied);
        }
    }
    Ok(())
}
pub(crate) fn live(db: &Connection, id: &str) -> Result<Person> {
    if !present(db, "SELECT 1 FROM identity_migration WHERE singleton=1", [])? {
        return Err(Error::Denied);
    }
    let now = jsonwebtoken::get_current_timestamp();
    let row:Option<(String,String,String,String,String)>=db.query_row("SELECT b.google_email,s.id,s.issuer,s.external_subject,a.tier FROM binding b JOIN stable_principal s ON s.storage_alias=b.google_email AND s.discord_id=b.discord_id JOIN auth_principals a ON a.email=b.google_email WHERE b.discord_id=? AND b.reattest_by>?",params![id,now],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    let (alias, principal, issuer, subject, tier) = row.ok_or(Error::Denied)?;
    if issuer.is_empty()
        || subject.is_empty()
        || !["reader", "operator", "admin"].contains(&tier.as_str())
        || pending(db, id, &alias)?
    {
        return Err(Error::Denied);
    }
    for (kind, value) in [
        ("discord", id),
        ("email", alias.as_str()),
        ("principal", principal.as_str()),
        (
            "external",
            &serde_json::to_string(&[issuer, subject]).map_err(|_| Error::Invalid)?,
        ),
    ] {
        if banned(db, kind, value)? || privacy(db, value)? {
            return Err(Error::Denied);
        }
    }
    Ok(Person {
        alias,
        principal,
        tier,
    })
}
/// The configured acting principal's live binding: linked, unbanned, not privacy
/// blocked and not mid-offboarding. Revocation cutoffs are checked by the caller.
pub(crate) fn acting_person(db: &Connection, acting: &str) -> Result<(String, Person)> {
    let discord: String = db
        .query_row(
            "SELECT discord_id FROM binding WHERE google_email=?",
            [acting],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Error::Denied)?;
    let person = live(db, &discord)?;
    if person.alias != acting {
        return Err(Error::Denied);
    }
    Ok((discord, person))
}
pub(crate) fn known(
    db: &Connection,
    id: &str,
) -> Result<(Option<String>, Option<String>, Option<String>)> {
    if let Some((a,p,i,s))=db.query_row("SELECT storage_alias,id,issuer,external_subject FROM stable_principal WHERE discord_id=?",[id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?))).optional()? {return Ok((Some(a),Some(p),i.zip(s).map(|(i,s)|json!([i,s]).to_string())))}
    let alias=db.query_row("SELECT google_email FROM binding WHERE discord_id=? UNION ALL SELECT email FROM deauth_outbox WHERE discord_id=? LIMIT 1",params![id,id],|r|r.get(0)).optional()?;
    Ok((alias, None, None))
}
pub(crate) fn revoke(db: &Connection, alias: &str, cutoff: u64, jobs: bool) -> Result<()> {
    let principal: Option<String> = db
        .query_row(
            "SELECT id FROM stable_principal WHERE storage_alias=?",
            [alias],
            |r| r.get(0),
        )
        .optional()?;
    for value in std::iter::once(alias).chain(principal.as_deref()) {
        db.execute("INSERT INTO credential_revocation VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET cutoff_ns=max(cutoff_ns,excluded.cutoff_ns)",params![hash(value),cutoff])?;
    }
    if let Some(principal) = principal {
        db.execute(
            "DELETE FROM task_authorization WHERE principal_id=?",
            [principal],
        )?;
    }
    if jobs {
        db.execute("INSERT INTO job_revocation VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET cutoff_ns=max(cutoff_ns,excluded.cutoff_ns)",params![hash(alias),cutoff])?;
    }
    Ok(())
}
pub(crate) fn unlink(db: &Connection, id: &str) -> Result<Value> {
    let alias: Option<String> = db
        .query_row(
            "SELECT google_email FROM binding WHERE discord_id=?",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(alias) = &alias {
        let cutoff = now_ns()?;
        revoke(db, alias, cutoff, false)?;
        db.execute("INSERT INTO deauth_outbox VALUES (?,?,?,'pending') ON CONFLICT(discord_id) DO UPDATE SET email=excluded.email,cutoff_ns=max(cutoff_ns,excluded.cutoff_ns),cloudflare='pending'",params![id,alias,cutoff])?;
        db.execute("DELETE FROM nonce WHERE discord_id=?", [id])?;
        db.execute("DELETE FROM binding WHERE discord_id=?", [id])?;
        audit(
            db,
            id,
            Some(alias),
            "deauth",
            Some("credentials revoked; Cloudflare pending"),
            "",
        )?;
    }
    let state: Option<String> = db
        .query_row(
            "SELECT cloudflare FROM deauth_outbox WHERE discord_id=?",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(
        json!({"unlinked":alias.is_some(),"local":if state.is_some(){"revoked"}else{"not_linked"},"cloudflare":state.unwrap_or_else(||"not_applicable".into())}),
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest {
    discord_id: String,
    audiences: Vec<String>,
    #[serde(default)]
    rid: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tier {
    tier: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Channel {
    #[serde(default)]
    label: String,
    #[serde(default)]
    exec: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    discord_id: String,
    #[serde(default = "reader")]
    tier: String,
    notify_discord_id: Option<String>,
    guild_id: Option<String>,
    channel_id: Option<String>,
    /// Google address the invitee must sign in with. Set, the first link completes
    /// on sign-in for that address alone; unset, the browser asks for confirmation.
    email: Option<String>,
}
fn reader() -> String {
    "reader".into()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reason {
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    event: String,
}
fn body<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
    serde_json::from_slice(bytes).map_err(|_| Error::Invalid)
}
impl IdentityApi {
    pub fn from_environment() -> Result<Self> {
        let internal = crate::workload::Secret::env("LINK_INTERNAL_TOKEN", 32)?;
        let data =
            PathBuf::from(std::env::var("LINK_DATA_DIR").unwrap_or_else(|_| "/data/link".into()));
        let acting = match std::env::var("RAG_MCP_ACTING_USER") {
            Ok(value) if !value.trim().is_empty() => Some(email(&value)?),
            _ => None,
        };
        let ttl = std::env::var("LINK_TOKEN_TTL_SECONDS")
            .unwrap_or_else(|_| "900".into())
            .parse()
            .map_err(|_| Error::Unavailable)?;
        let hours: u64 = std::env::var("LINK_INVITATION_TTL_HOURS")
            .unwrap_or_else(|_| "48".into())
            .parse()
            .map_err(|_| Error::Unavailable)?;
        if !(1..=3600).contains(&ttl) || !(1..=720).contains(&hours) {
            return Err(Error::Unavailable);
        }
        let signer = Signer::configured()?;
        let signer_jwks = signer.jwks();
        let revocations =
            PathBuf::from(std::env::var("AUTH_REVOCATIONS_FILE").map_err(|_| Error::Unavailable)?);
        let mode = std::env::var("LINK_SELFTEST").unwrap_or_else(|_| "require".into());
        let mode = match mode.trim().to_lowercase().as_str() {
            "" | "require" => "require",
            "warn" => "warn",
            "off" | "0" | "false" | "no" => "off",
            _ => return Err(Error::Unavailable),
        };
        let health = crate::identity_ops::selftest(&signer, ttl, &revocations, mode);
        if mode == "require" && !crate::selftest::healthy(&health) {
            eprintln!("identity self-test failed: {health}");
            return Err(Error::Unavailable);
        }
        Ok(Self {
            database: IdentityDatabase::writer(
                PathBuf::from(
                    std::env::var("LINK_DATA_DIR").unwrap_or_else(|_| "/data/link".into()),
                )
                .join("bindings.sqlite"),
            )?,
            signer,
            health,
            broker: crate::identity_ops::BrokerAuthority::configured(),
            internal,
            keys: crate::workload::verification_keys(Some(&signer_jwks)),
            workloads: crate::identity_workload::registry(&data)?,
            acting,
            owner: std::env::var("LINK_DASHBOARD_OWNER")
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            revocations,
            ttl,
            invitation_ttl: hours * 3600,
            external: std::sync::Mutex::new(()),
            google: crate::identity_google::Google::open()?,
            credentials: crate::identity_credentials::Credentials::open(),
            dashboard: crate::identity_dashboard::Dashboards::open()?,
            approvals: crate::approvals::Mode::from_environment()?,
            tools: if std::env::var("CONTROL_TOOL_CATALOG").as_deref() == Ok("true") {
                Some(crate::tool_catalog::ToolCatalog::open()?)
            } else {
                None
            },
            inference: if std::env::var("LINK_INFERENCE_ENABLED").as_deref() == Ok("true") {
                Some(crate::identity_inference::Inference::open(&PathBuf::from(
                    std::env::var("LINK_DATA_DIR").unwrap_or_else(|_| "/data/link".into()),
                ))?)
            } else {
                None
            },
        })
    }
    /// Render the roster and revocation projection from the current tables.
    pub(crate) fn publish(&self) -> Result<()> {
        crate::identity_projection::publish(&self.database)
    }
    pub(crate) fn maintenance(&self) -> Result<()> {
        if let Some(inference) = &self.inference {
            inference.reconcile()?;
        }
        Ok(())
    }
    pub fn matches(method: &Method, uri: &Uri) -> bool {
        let p = uri.path();
        if p.starts_with("/dashboard-auth/") {
            return true;
        }
        if crate::identity_google::Google::matches(p)
            || crate::identity_credentials::Credentials::matches(p)
        {
            return true;
        }
        if p.starts_with("/oauth/inference/") || p.starts_with("/oauth/workload/") {
            return true;
        }
        if p == "/workload/acting-token" {
            return true;
        }
        if method == Method::POST && (p == "/approvals" || p.starts_with("/approvals/")) {
            return true;
        }
        (method == Method::POST
            && matches!(
                p,
                "/tokens" | "/task-bundles" | "/tools/catalog" | "/invitations" | "/privacy"
            ))
            || (matches!(*method, Method::PUT | Method::DELETE)
                && (p.starts_with("/principals/") || p.starts_with("/channels/")))
            || (method == Method::DELETE
                && (p.starts_with("/bindings/") || p.starts_with("/invitations/")))
            || (method == Method::POST
                && (p.starts_with("/deauth/")
                    || p.starts_with("/moderation/")
                    || (p.starts_with("/invitations/") && p.ends_with("/noticed"))
                    || (p.starts_with("/onboarding/") && p.ends_with("/events"))
                    || p.starts_with("/offboard/")))
    }
    /// The agent's service hop: a workload token for `identity`, or (transition
    /// only) the static internal bearer while it is configured.
    pub(crate) fn internal_caller(&self, headers: &HeaderMap) -> Result<crate::workload::Caller> {
        crate::workload::authenticate(
            headers,
            "authorization",
            true,
            &self.keys,
            "identity",
            crate::workload::route_clients("identity"),
            &[(&self.internal, crate::workload::Verifier::IdentityInternal)],
        )
    }
    /// `POST /workload/acting-token`: rag-mcp receives a docling-ingest task grant
    /// (actor `rag-mcp`) for the one configured operator; it never names a principal.
    fn acting_token(&self, headers: &HeaderMap, bytes: &[u8]) -> Result<Value> {
        crate::workload::authenticate(
            headers,
            "authorization",
            true,
            &self.keys,
            "identity",
            &["rag-mcp"],
            &[],
        )?;
        let request = broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
        if request.as_object().is_none_or(|m| m.len() != 1)
            || request["audience"] != "docling-ingest"
        {
            return Err(Error::Invalid);
        }
        let acting = self.acting.as_deref().ok_or(Error::Unavailable)?;
        let mut db = self.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (discord, person) = acting_person(&tx, acting)?;
        let ns = now_ns()?;
        current(&tx, &[&person.alias, &person.principal], ns)?;
        crate::task_auth::require_current(
            &self.revocations,
            &[&person.alias, &person.principal],
            ns,
        )?;
        let issued = self.acting_grant(&tx, &discord, &person, ns)?;
        audit(
            &tx,
            &discord,
            Some(&person.alias),
            "acting-token",
            issued["task_id"].as_str(),
            "rag-mcp",
        )?;
        tx.commit()?;
        Ok(issued)
    }
    pub(crate) fn admin(&self, db: &Connection, headers: &HeaderMap) -> Result<String> {
        if headers.get_all("x-agent-token").iter().count() != 1 {
            return Err(Error::Denied);
        }
        let token = headers["x-agent-token"]
            .to_str()
            .map_err(|_| Error::Denied)?
            .strip_prefix("Bearer ")
            .ok_or(Error::Denied)?;
        verify_admin_token(db, &self.revocations, &self.signer.jwks(), token)
    }
    pub async fn respond(
        self: Arc<Self>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        bytes: Vec<u8>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Response {
        if uri.path().starts_with("/dashboard-auth/") {
            let _permit = permit;
            let result = if method == Method::GET {
                self.dashboard
                    .authorize(
                        &self,
                        uri.path().strip_prefix("/dashboard-auth/").unwrap_or(""),
                        &headers,
                    )
                    .await
            } else {
                Err(Error::Denied)
            };
            return match result {
                Ok(response) => response,
                Err(_) => (
                    StatusCode::FORBIDDEN,
                    Json(json!({"detail":"Dashboard admission refused"})),
                )
                    .into_response(),
            };
        }
        if crate::identity_google::Google::matches(uri.path()) {
            return crate::identity_google::Google::respond(
                self, method, uri, headers, bytes, permit,
            )
            .await;
        }
        if crate::identity_credentials::Credentials::matches(uri.path()) {
            return crate::identity_credentials::Credentials::respond(
                self, method, uri, headers, bytes, permit,
            )
            .await;
        }
        if uri.path() == "/oauth/workload/token" {
            let api = self.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                if method != Method::POST {
                    return Err(crate::identity_workload::Refusal::Unauthenticated);
                }
                crate::identity_workload::token(&api.workloads, &api.signer, &bytes)
            })
            .await;
            use crate::identity_workload::Refusal;
            let mut response = match result {
                Ok(Ok(value)) => Json(value).into_response(),
                Ok(Err(Refusal::Forbidden)) => (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error":"access_denied"})),
                )
                    .into_response(),
                Ok(Err(Refusal::Unauthenticated)) => (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error":"invalid_client"})),
                )
                    .into_response(),
                _ => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"error":"temporarily_unavailable"})),
                )
                    .into_response(),
            };
            response.headers_mut().insert(
                "cache-control",
                axum::http::HeaderValue::from_static("no-store"),
            );
            return response;
        }
        let oauth_token = uri.path() == "/oauth/inference/token";
        let oauth_keys =
            uri.path() == "/oauth/inference/keys" || uri.path() == "/oauth/workload/keys";
        let jwks = uri.path() == "/oauth/inference/jwks";
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            self.value(&method, &uri, &headers, &bytes)
        })
        .await;
        let mut response = match result {
            Ok(Ok(v)) => Json(v).into_response(),
            value => {
                let status = match value {
                    Ok(Err(_)) if oauth_token || oauth_keys => StatusCode::UNAUTHORIZED,
                    Ok(Err(Error::Invalid)) => StatusCode::BAD_REQUEST,
                    Ok(Err(Error::Denied)) => StatusCode::FORBIDDEN,
                    Ok(Err(Error::Missing)) => StatusCode::NOT_FOUND,
                    Ok(Err(Error::Conflict)) => StatusCode::CONFLICT,
                    Ok(Err(Error::Busy)) => StatusCode::TOO_MANY_REQUESTS,
                    _ => StatusCode::SERVICE_UNAVAILABLE,
                };
                let error = if oauth_token {
                    json!({"error":"invalid_grant"})
                } else {
                    json!({"detail":"Identity request refused"})
                };
                (status, Json(error)).into_response()
            }
        };
        let cache = if jwks && response.status().is_success() {
            "public, max-age=60"
        } else {
            "no-store"
        };
        response
            .headers_mut()
            .insert("cache-control", axum::http::HeaderValue::from_static(cache));
        response
    }
    fn value(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        bytes: &[u8],
    ) -> Result<Value> {
        if uri.path().starts_with("/oauth/inference/") {
            return self.inference.as_ref().ok_or(Error::Unavailable)?.value(
                method,
                uri.path(),
                headers,
                bytes,
            );
        }
        if uri.path() == "/oauth/workload/keys" {
            if method != Method::POST {
                return Err(Error::Invalid);
            }
            if bytes.len() > 16384 {
                return Err(Error::Invalid);
            }
            return crate::identity_workload::update_keys(
                &self.workloads,
                bytes,
                crate::identity_workload::KEYS_AUDIENCE,
                None,
            );
        }
        if uri.path() == "/workload/acting-token" {
            if method != Method::POST {
                return Err(Error::Invalid);
            }
            return self.acting_token(headers, bytes);
        }
        self.internal_caller(headers)?;
        let _external = if uri.path().starts_with("/offboard/")
            || uri.path().starts_with("/moderation/")
            || uri.path().starts_with("/deauth/")
            || (method == Method::DELETE && uri.path().starts_with("/bindings/"))
        {
            Some(self.external.lock().map_err(|_| Error::Unavailable)?)
        } else {
            None
        };
        if uri.path().starts_with("/offboard/")
            && uri.path().ends_with("/release")
            && method == Method::POST
        {
            let segments: Vec<_> = uri.path().split('/').collect();
            if segments.len() != 4 {
                return Err(Error::Invalid);
            }
            return self.release_cleanup(discord(segments[2])?, headers);
        }
        let mut db = self.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let path = uri.path();
        let parts: Vec<_> = path.split('/').collect();
        let now = jsonwebtoken::get_current_timestamp();
        let mut publish = false;
        let value = match (method.as_str(), path) {
            ("POST", "/tokens") => {
                let request: TokenRequest = body(bytes)?;
                if request.discord_id.is_empty()
                    || request.discord_id.len() > 32
                    || !request.discord_id.bytes().all(|c| c.is_ascii_digit())
                    || request.rid.len() > 32
                {
                    return Err(Error::Invalid);
                }
                let person = live(&tx, &request.discord_id)?;
                let is_admin_link = validate_token_audiences(&request.audiences, &person.tier)?;
                let ttl = if is_admin_link {
                    self.ttl.min(ADMIN_TOKEN_MAX_TTL)
                } else {
                    self.ttl
                };
                let ns = now_ns()?;
                current(&tx, &[&person.alias, &person.principal], ns)?;
                crate::task_auth::require_current(
                    &self.revocations,
                    &[&person.alias, &person.principal],
                    ns,
                )?;
                let mut signed = serde_json::Map::new();
                for audience in request.audiences {
                    let mut claims = json!({"iss":"discord-link","sub":person.alias,"aud":audience,"iat":ns/1_000_000_000,"issued_ns":ns,"exp":ns/1_000_000_000+ttl,"jti":uuid::Uuid::new_v4().simple().to_string()});
                    if !request.rid.is_empty() {
                        claims["rid"] = request.rid.clone().into();
                    }
                    signed.insert(audience, self.signer.sign("strands+jwt", &claims)?.into());
                }
                audit(
                    &tx,
                    &request.discord_id,
                    Some(&person.alias),
                    "tokens",
                    Some(&request.rid),
                    "",
                )?;
                json!({"tokens":signed,"expires_at":ns/1_000_000_000+ttl})
            }
            ("POST", "/task-bundles") => self.bundle(&tx, bytes, None)?,
            ("POST", "/tools/catalog") => self.tool_catalog(&tx, bytes)?,
            ("POST", "/approvals") => self.approval_create(&tx, bytes)?,
            ("POST", "/approvals/list") => self.approval_list(&tx, bytes)?,
            ("POST", _)
                if parts.len() == 4 && parts[1] == "approvals" && parts[3] == "decision" =>
            {
                self.approval_decide(&tx, parts[2], bytes)?
            }
            ("POST", _) if parts.len() == 4 && parts[1] == "approvals" && parts[3] == "cancel" => {
                self.approval_cancel(&tx, parts[2], bytes)?
            }
            ("POST", "/privacy") => self.privacy_command(&tx, bytes)?,
            ("PUT", _) if parts.len() == 3 && parts[1] == "principals" => {
                let who = self.admin(&tx, headers)?;
                let target = email(
                    &percent_encoding::percent_decode_str(parts[2])
                        .decode_utf8()
                        .map_err(|_| Error::Invalid)?,
                )?;
                let request: Tier = body(bytes)?;
                let levels = ["reader", "operator", "admin"];
                let rank = levels
                    .iter()
                    .position(|v| *v == request.tier)
                    .ok_or(Error::Invalid)?;
                let old = tier(&tx, &target)?;
                if (target == self.owner && request.tier != "admin")
                    || (who != self.owner
                        && (request.tier == "admin" || old.as_deref() == Some("admin")))
                    || banned(&tx, "email", &target)?
                    || privacy(&tx, &target)?
                {
                    return Err(Error::Denied);
                }
                if old
                    .as_deref()
                    .and_then(|v| levels.iter().position(|x| *x == v))
                    .is_some_and(|r| rank < r)
                {
                    tx.execute("INSERT INTO job_revocation VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET cutoff_ns=max(cutoff_ns,excluded.cutoff_ns)",params![hash(&target),now_ns()?])?;
                }
                tx.execute("INSERT INTO auth_principals VALUES (?,?,?) ON CONFLICT(email) DO UPDATE SET tier=excluded.tier",params![target,request.tier,now_ns()?/1_000_000])?;
                tx.execute(
                    "INSERT INTO auth_changes(email,at,actor,old_tier,new_tier) VALUES (?,?,?,?,?)",
                    params![target, now_ns()? / 1_000_000, who, old, request.tier],
                )?;
                audit(
                    &tx,
                    "",
                    Some(&target),
                    "tier",
                    Some(&format!(
                        "{} -> {} by {who}",
                        old.as_deref().unwrap_or("none"),
                        request.tier
                    )),
                    "",
                )?;
                publish = true;
                json!({"email":target,"from":old,"to":request.tier})
            }
            ("DELETE", _) if parts.len() == 3 && parts[1] == "principals" => {
                let who = self.admin(&tx, headers)?;
                let target = email(
                    &percent_encoding::percent_decode_str(parts[2])
                        .decode_utf8()
                        .map_err(|_| Error::Invalid)?,
                )?;
                if target == who
                    || target == self.owner
                    || (tier(&tx, &target)?.as_deref() == Some("admin") && who != self.owner)
                {
                    return Err(Error::Conflict);
                }
                tx.execute("INSERT INTO job_revocation VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET cutoff_ns=max(cutoff_ns,excluded.cutoff_ns)",params![hash(&target),now_ns()?])?;
                let removed =
                    tx.execute("DELETE FROM auth_principals WHERE email=?", [&target])? > 0;
                if removed {
                    audit(
                        &tx,
                        "",
                        Some(&target),
                        "remove",
                        Some(&format!("by {who}")),
                        "",
                    )?;
                }
                publish = true;
                json!({"email":target,"removed":removed})
            }
            // The channel registry: where the bot answers, and where Python runs without an
            // approval card. Admin-only, audited, and rendered to /roster/channels on commit.
            ("PUT", _) if parts.len() == 3 && parts[1] == "channels" => {
                let who = self.admin(&tx, headers)?;
                let id = discord(parts[2])?;
                let request: Channel = body(bytes)?;
                if request.label.chars().count() > 80 || request.label.chars().any(char::is_control)
                {
                    return Err(Error::Invalid);
                }
                let old: Option<i64> = tx
                    .query_row(
                        "SELECT exec FROM allowed_channel WHERE channel_id=?",
                        [id],
                        |r| r.get(0),
                    )
                    .optional()?;
                tx.execute(
                    "INSERT INTO allowed_channel(channel_id,label,exec,registered_by,since) VALUES (?,?,?,?,?) ON CONFLICT(channel_id) DO UPDATE SET label=excluded.label,exec=excluded.exec",
                    params![id, request.label.trim(), request.exec as i64, who, now_ns()? / 1_000_000],
                )?;
                audit(
                    &tx,
                    "",
                    Some(&who),
                    "channel",
                    Some(&format!(
                        "{id} {} -> {} by {who}",
                        match old {
                            None => "none",
                            Some(1) => "exec",
                            Some(_) => "chat",
                        },
                        if request.exec { "exec" } else { "chat" }
                    )),
                    "",
                )?;
                publish = true;
                json!({"channel_id":id,"was":old.map(|v| v == 1),"exec":request.exec,"label":request.label.trim()})
            }
            ("DELETE", _) if parts.len() == 3 && parts[1] == "channels" => {
                let who = self.admin(&tx, headers)?;
                let id = discord(parts[2])?;
                let removed =
                    tx.execute("DELETE FROM allowed_channel WHERE channel_id=?", [id])? > 0;
                if removed {
                    audit(
                        &tx,
                        "",
                        Some(&who),
                        "channel-remove",
                        Some(&format!("{id} by {who}")),
                        "",
                    )?;
                }
                publish = true;
                json!({"channel_id":id,"removed":removed})
            }
            ("POST", _) if parts.len() == 3 && parts[1] == "deauth" => {
                publish = true;
                unlink(&tx, discord(parts[2])?)?
            }
            ("DELETE", _) if parts.len() == 3 && parts[1] == "bindings" => {
                publish = true;
                unlink(&tx, discord(parts[2])?)?
            }
            ("POST", "/invitations") => {
                let who = self.admin(&tx, headers)?;
                let req: Invite = body(bytes)?;
                let id = discord(&req.discord_id)?;
                for v in [&req.notify_discord_id, &req.guild_id, &req.channel_id]
                    .into_iter()
                    .flatten()
                {
                    discord(v)?;
                }
                let (alias, principal, external) = known(&tx, id)?;
                if !["reader", "operator"].contains(&req.tier.as_str()) {
                    return Err(Error::Invalid);
                }
                let expected = req
                    .email
                    .as_deref()
                    .filter(|v| !v.trim().is_empty())
                    .map(email)
                    .transpose()?;
                if expected
                    .as_deref()
                    .is_some_and(|v| banned(&tx, "email", v).unwrap_or(true))
                {
                    return Err(Error::Denied);
                }
                for (kind, value) in [
                    ("discord", Some(id)),
                    ("email", alias.as_deref()),
                    ("principal", principal.as_deref()),
                    ("external", external.as_deref()),
                ] {
                    if value.is_some_and(|v| banned(&tx, kind, v).unwrap_or(true)) {
                        return Err(Error::Denied);
                    }
                }
                if privacy(&tx, id)?
                    || present(
                        &tx,
                        "SELECT 1 FROM access_cleanup WHERE discord_id=? AND phase!='released'",
                        [id],
                    )?
                    || present(
                        &tx,
                        "SELECT 1 FROM binding b JOIN auth_principals a ON a.email=b.google_email WHERE b.discord_id=? AND b.reattest_by>?",
                        params![id, now],
                    )?
                {
                    return Err(Error::Conflict);
                }
                tx.execute("UPDATE invitation_record SET superseded_at=? WHERE invitation_id IN (SELECT invitation_id FROM invitation WHERE discord_id=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?)",params![now,id,now])?;
                let ident = uuid::Uuid::new_v4().simple().to_string();
                let expires = now + self.invitation_ttl;
                tx.execute("INSERT INTO invitation(discord_id,tier,invited_by,created_at,expires_at,notify_discord_id,invitation_id,guild_id,channel_id,email) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(discord_id) DO UPDATE SET tier=excluded.tier,invited_by=excluded.invited_by,created_at=excluded.created_at,expires_at=excluded.expires_at,notify_discord_id=excluded.notify_discord_id,invitation_id=excluded.invitation_id,guild_id=excluded.guild_id,channel_id=excluded.channel_id,email=excluded.email,consumed_at=NULL,consumed_email=NULL,revoked_at=NULL,notified_at=NULL,delivery_status=NULL,delivery_at=NULL,page_token_sha256=NULL,page_tag=NULL",params![id,req.tier,who,now,expires,req.notify_discord_id,ident,req.guild_id,req.channel_id,expected])?;
                tx.execute("INSERT INTO invitation_record(invitation_id,discord_id,tier,invited_by,guild_id,channel_id,created_at,expires_at,email) VALUES (?,?,?,?,?,?,?,?,?)",params![ident,id,req.tier,who,req.guild_id,req.channel_id,now,expires,expected])?;
                audit(
                    &tx,
                    id,
                    None,
                    "invite",
                    Some(&format!("{} by {who}", req.tier)),
                    "",
                )?;
                invitation(&tx, id, now)?
            }
            ("DELETE", _) if parts.len() == 3 && parts[1] == "invitations" => {
                let who = self.admin(&tx, headers)?;
                let id = discord(parts[2])?;
                let revoked=tx.execute("UPDATE invitation SET revoked_at=? WHERE discord_id=? AND consumed_at IS NULL AND revoked_at IS NULL",params![now,id])?>0;
                if revoked {
                    audit(
                        &tx,
                        id,
                        None,
                        "invite_revoke",
                        Some(&format!("by {who}")),
                        "",
                    )?;
                }
                json!({"discord_id":id,"revoked":revoked})
            }
            ("POST", _)
                if parts.len() == 4 && parts[1] == "invitations" && parts[3] == "noticed" =>
            {
                let id = discord(parts[2])?;
                let changed=tx.execute("UPDATE invitation SET notified_at=? WHERE discord_id=? AND notified_at IS NULL AND consumed_at IS NOT NULL",params![now,id])?>0;
                json!({"discord_id":id,"noticed":changed})
            }
            ("POST", _) if parts.len() == 4 && parts[1] == "onboarding" && parts[3] == "events" => {
                let id = discord(parts[2])?;
                let req: Event = body(bytes)?;
                if !["dm_delivered", "dm_unavailable", "setup_requested"]
                    .contains(&req.event.as_str())
                {
                    return Err(Error::Invalid);
                }
                if req.event != "setup_requested" {
                    tx.execute(
                        "UPDATE invitation SET delivery_status=?,delivery_at=? WHERE discord_id=?",
                        params![req.event, now, id],
                    )?;
                }
                audit(&tx, id, None, &req.event, None, "")?;
                json!({"recorded":true})
            }
            ("POST", _) if parts.len() == 4 && parts[1] == "moderation" => {
                let who = self.admin(&tx, headers)?;
                let id = discord(parts[2])?;
                let ban = match parts[3] {
                    "ban" => true,
                    "unban" => false,
                    _ => return Err(Error::Missing),
                };
                let req: Reason = body(bytes)?;
                let reason = req.reason.trim();
                if reason.is_empty() || reason.chars().count() > 500 {
                    return Err(Error::Invalid);
                }
                let (alias, principal, external) = known(&tx, id)?;
                let target = alias.as_deref().unwrap_or("");
                let was_admin = tier(&tx, target)?.as_deref() == Some("admin")
                    || present(
                        &tx,
                        "SELECT 1 FROM account_ban WHERE discord_id=? AND was_admin=1",
                        [id],
                    )?;
                if !target.is_empty()
                    && (target == who || target == self.owner || (was_admin && who != self.owner))
                {
                    return Err(Error::Denied);
                }
                let cutoff = now_ns()?;
                tx.execute("INSERT INTO account_ban VALUES (?,?,?,?) ON CONFLICT(discord_id) DO UPDATE SET active=excluded.active,was_admin=excluded.was_admin,changed_ns=excluded.changed_ns",params![id,ban,was_admin,cutoff])?;
                if ban {
                    for (kind, value) in [
                        ("discord", Some(id)),
                        ("email", alias.as_deref()),
                        ("principal", principal.as_deref()),
                        ("external", external.as_deref()),
                    ] {
                        if let Some(value) = value {
                            tx.execute(
                                "INSERT OR IGNORE INTO ban_key VALUES (?,?,?)",
                                params![id, kind, hash(value)],
                            )?;
                        }
                    }
                    tx.execute("DELETE FROM nonce WHERE discord_id=?", [id])?;
                    tx.execute(
                        "UPDATE invitation SET revoked_at=? WHERE discord_id=?",
                        params![now, id],
                    )?;
                    if !target.is_empty() {
                        revoke(&tx, target, cutoff, true)?;
                        tx.execute("INSERT INTO deauth_outbox VALUES (?,?,?,'pending') ON CONFLICT(discord_id) DO UPDATE SET email=excluded.email,cutoff_ns=excluded.cutoff_ns,cloudflare='pending'",params![id,target,cutoff])?;
                        tx.execute("DELETE FROM auth_principals WHERE email=?", [target])?;
                    }
                    tx.execute("DELETE FROM binding WHERE discord_id=?", [id])?;
                }
                tx.execute("INSERT INTO moderation_event(discord_id,action,actor,reason,at_ns) VALUES (?,?,?,?,?)",params![id,parts[3],who,reason,cutoff])?;
                audit(&tx, id, None, parts[3], Some(&format!("by {who}")), "")?;
                publish = true;
                json!({"banned":ban,"cloudflare":if ban && !target.is_empty(){"pending"}else{"not_applicable"},"roles":"reconciliation_pending","restored_access":false})
            }
            ("POST", _) if parts.len() == 3 && parts[1] == "offboard" => {
                let who = self.admin(&tx, headers)?;
                let id = discord(parts[2])?;
                let query: std::collections::HashMap<String, String> =
                    serde_urlencoded::from_str(uri.query().unwrap_or(""))
                        .map_err(|_| Error::Invalid)?;
                if query
                    .get("remove_identity")
                    .is_some_and(|v| v != "false" && v != "0")
                {
                    let result = self.begin_cleanup(
                        &tx,
                        id,
                        &who,
                        query.get("mfa_devices").map(String::as_str),
                    )?;
                    tx.commit()?;
                    drop(db);
                    crate::identity_projection::publish(&self.database)?;
                    return Ok(result);
                }
                let (alias, _, _) = known(&tx, id)?;
                if alias.as_deref().is_some_and(|a| {
                    a == who || tier(&tx, a).ok().flatten().as_deref() == Some("admin")
                }) {
                    return Err(Error::Conflict);
                }
                if tx.execute("UPDATE invitation SET revoked_at=? WHERE discord_id=? AND consumed_at IS NULL AND revoked_at IS NULL",params![now,id])? > 0 {
                    audit(&tx, id, None, "invite_revoke", Some(&format!("by {who}")), "")?;
                }
                let mut removed = false;
                if let Some(alias) = &alias {
                    tx.execute("INSERT INTO job_revocation VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET cutoff_ns=max(cutoff_ns,excluded.cutoff_ns)",params![hash(alias),now_ns()?])?;
                    removed = tx.execute("DELETE FROM auth_principals WHERE email=?", [alias])? > 0;
                }
                let mut result = unlink(&tx, id)?;
                result["discord_id"] = id.into();
                result["email"] = json!(alias);
                result["removed"] = removed.into();
                audit(
                    &tx,
                    id,
                    alias.as_deref(),
                    "offboard",
                    Some(&format!("by {who}")),
                    "",
                )?;
                publish = true;
                result
            }
            _ => return Err(Error::Invalid),
        };
        tx.commit()?;
        drop(db);
        if publish {
            crate::identity_projection::publish(&self.database)?;
        }
        Ok(value)
    }
}
pub(crate) fn invitation(db: &Connection, id: &str, now: u64) -> Result<Value> {
    let mut stmt=db.prepare("SELECT * FROM invitation_record WHERE discord_id=? ORDER BY created_at DESC,rowid DESC LIMIT 10")?;
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let records = stmt
        .query_map([id], |row| {
            let mut v = serde_json::Map::new();
            for (i, n) in names.iter().enumerate() {
                let value = match row.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => Value::Null,
                    rusqlite::types::ValueRef::Integer(n) => json!(n),
                    rusqlite::types::ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                    _ => Value::Null,
                };
                v.insert(n.clone(), value);
            }
            Ok(Value::Object(v))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let records: Vec<Value> = records
        .into_iter()
        .map(|mut row| {
            row["status"] = if !row["superseded_at"].is_null() {
                "superseded"
            } else if !row["revoked_at"].is_null() {
                "revoked"
            } else if !row["consumed_at"].is_null() {
                "used"
            } else if row["expires_at"].as_u64().unwrap_or(0) <= now {
                "expired"
            } else {
                "valid"
            }
            .into();
            row
        })
        .collect();
    let mut result = records
        .first()
        .cloned()
        .unwrap_or_else(|| json!({"discord_id":id,"status":"none"}));
    result["records"] = json!(records);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_writes_reach_the_admin_checked_handler() {
        let uri = "/channels/123456789012345678".parse().unwrap();
        for method in [Method::PUT, Method::DELETE] {
            assert!(IdentityApi::matches(&method, &uri));
        }
        for method in [Method::GET, Method::POST, Method::PATCH] {
            assert!(!IdentityApi::matches(&method, &uri));
        }
        assert!(!IdentityApi::matches(
            &Method::PUT,
            &"/channels-other/123".parse().unwrap()
        ));
    }

    #[test]
    #[ignore = "requires private backups of actual identity and signing stores at /probe"]
    fn actual_identity_api_copy_enforces_issuance_and_revocation() {
        assert_eq!(std::env::var("LINK_DATA_DIR").unwrap(), "/probe");
        let api = IdentityApi::from_environment().unwrap();
        let (id, alias): (String, String) = api.database.lock().unwrap().query_row(
            "SELECT b.discord_id,b.google_email FROM binding b JOIN auth_principals a ON a.email=b.google_email WHERE a.tier='admin' AND b.reattest_by>? LIMIT 1",
            [jsonwebtoken::get_current_timestamp()], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            format!(
                "Bearer {}",
                api.internal.value().expect("static internal credential")
            )
            .parse()
            .unwrap(),
        );
        let call = |method: Method, path: &str, headers: &HeaderMap, body: Value| {
            api.value(
                &method,
                &path.parse().unwrap(),
                headers,
                &serde_json::to_vec(&body).unwrap(),
            )
        };
        let request =
            json!({"discord_id":id,"audiences":["discord-link"],"rid":"native-copy-check"});
        assert!(call(Method::POST, "/tokens", &HeaderMap::new(), request.clone()).is_err());
        let issued = call(Method::POST, "/tokens", &headers, request.clone()).unwrap();
        let token = issued["tokens"]["discord-link"].as_str().unwrap();
        let _downstream = call(
            Method::POST,
            "/tokens",
            &headers,
            json!({"discord_id":id,"audiences":["docling-ingest"],"rid":"native-copy-check"}),
        )
        .unwrap();
        let claims = broker_authn::delegation::signed_for(
            token,
            &api.signer.jwks(),
            "strands+jwt",
            "discord-link",
            "discord-link",
        )
        .unwrap();
        assert_eq!(claims["sub"], alias);
        assert!(
            broker_authn::delegation::signed_for(
                token,
                &api.signer.jwks(),
                "strands+jwt",
                "discord-link",
                "docling"
            )
            .is_err()
        );
        let mut admin = headers.clone();
        admin.insert("x-agent-token", format!("Bearer {token}").parse().unwrap());
        assert!(api.admin(&api.database.lock().unwrap(), &admin).is_ok());
        assert!(
            call(
                Method::PUT,
                &format!("/principals/{alias}"),
                &headers,
                json!({"tier":"admin"})
            )
            .is_err()
        );
        assert!(
            call(
                Method::PUT,
                &format!("/principals/{alias}"),
                &admin,
                json!({"tier":"admin"})
            )
            .is_ok()
        );
        assert!(
            call(
                Method::POST,
                &format!("/moderation/{id}/ban"),
                &admin,
                json!({"reason":"copy check"})
            )
            .is_err()
        );
        assert!(call(Method::POST, &format!("/offboard/{id}"), &admin, json!({})).is_err());
        assert!(
            api.value(
                &Method::POST,
                &"/tokens".parse().unwrap(),
                &headers,
                b"{\"discord_id\":\"1\",\"discord_id\":\"2\"}"
            )
            .is_err()
        );
        let bundle_request = json!({"discord_id":id,"capabilities":["research.read"]});
        let bundle = call(
            Method::POST,
            "/task-bundles",
            &headers,
            bundle_request.clone(),
        )
        .unwrap();
        let mut renewal = bundle_request.clone();
        renewal["task_id"] = bundle["task_id"].clone();
        assert!(call(Method::POST, "/task-bundles", &headers, renewal.clone()).is_ok());
        renewal["capabilities"] = json!(["research.write"]);
        assert!(call(Method::POST, "/task-bundles", &headers, renewal).is_err());
        assert!(
            call(
                Method::POST,
                "/task-bundles",
                &headers,
                json!({"discord_id":id,"capabilities":["research.read","research.read"]})
            )
            .is_err()
        );
        // A retained principal must not bypass the explicit migration activation marker.
        {
            let mut db = api.database.lock().unwrap();
            let tx = db.transaction().unwrap();
            tx.execute("DELETE FROM identity_migration", []).unwrap();
            assert!(live(&tx, &id).is_err());
            tx.rollback().unwrap();
        }
        // Export only into the private disposable mount for independent Python verification.
        std::fs::write(
            "/probe/native-tokens.json",
            serde_json::to_vec(&json!({"legacy":issued,"bundle":bundle})).unwrap(),
        )
        .unwrap();
        assert!(call(Method::POST, &format!("/deauth/{id}"), &headers, json!({})).is_ok());
        assert!(call(Method::POST, "/tokens", &headers, request).is_err());
        assert!(call(Method::POST, "/task-bundles", &headers, bundle_request).is_err());
        assert!(api.admin(&api.database.lock().unwrap(), &admin).is_err());
        assert!(
            present(
                &api.database.lock().unwrap(),
                "SELECT 1 FROM deauth_outbox WHERE discord_id=? AND cloudflare='pending'",
                [&id]
            )
            .unwrap()
        );
    }

    #[test]
    fn token_audiences_are_allowlisted_and_admin_link_is_isolated() {
        let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        // Allowed legacy downstream audiences for any tier.
        for tier in ["reader", "operator", "admin"] {
            assert!(!validate_token_audiences(&s(&["docling-ingest"]), tier).unwrap());
            assert!(!validate_token_audiences(&s(&["ds-kernel"]), tier).unwrap());
            assert!(!validate_token_audiences(&s(&["docling-ingest", "ds-kernel"]), tier).unwrap());
        }
        // Admin-link token is only for admins and never bundled with other audiences.
        assert!(validate_token_audiences(&s(&["discord-link"]), "admin").unwrap());
        for tier in ["reader", "operator", ""] {
            assert!(matches!(
                validate_token_audiences(&s(&["discord-link"]), tier),
                Err(Error::Denied)
            ));
        }
        assert!(matches!(
            validate_token_audiences(&s(&["discord-link", "docling-ingest"]), "admin"),
            Err(Error::Invalid)
        ));
        // Empty and duplicate lists are invalid.
        assert!(matches!(
            validate_token_audiences(&s(&[]), "admin"),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            validate_token_audiences(&s(&["docling-ingest", "docling-ingest"]), "admin"),
            Err(Error::Invalid)
        ));
        // Arbitrary audiences are refused even for admins.
        for aud in [
            "control-plane",
            "rag-provisioner",
            "managed-graph",
            "qdrant-dashboard",
            "docling",
            "anything",
        ] {
            assert!(
                matches!(
                    validate_token_audiences(&s(&[aud]), "admin"),
                    Err(Error::Denied)
                ),
                "expected deny for {aud}"
            );
        }
    }

    #[test]
    fn admin_token_requires_live_admin_and_short_ttl() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::identity_startup::migrate(&mut db).unwrap();
        db.execute_batch(
            "INSERT INTO auth_principals VALUES ('admin@example.com','admin',1);
             INSERT INTO auth_principals VALUES ('op@example.com','operator',1);",
        )
        .unwrap();
        let rev_path =
            std::env::temp_dir().join(format!("admin-rev-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&rev_path, r#"{"version":1,"cutoffs":{}}"#).unwrap();
        let signer = Signer::seed(&[5; 32], 16).unwrap();
        let jwks = signer.jwks();
        let ns = now_ns().unwrap();
        let now = ns / 1_000_000_000;
        let mint = |sub: &str, aud: &str, ttl: u64| {
            signer
                .sign(
                    "strands+jwt",
                    &json!({
                        "iss": "discord-link",
                        "sub": sub,
                        "aud": aud,
                        "iat": now,
                        "issued_ns": ns,
                        "exp": now + ttl,
                        "jti": uuid::Uuid::new_v4().simple().to_string(),
                    }),
                )
                .unwrap()
        };

        // Valid short-lived admin token succeeds.
        assert_eq!(
            verify_admin_token(
                &db,
                &rev_path,
                &jwks,
                &mint("admin@example.com", "discord-link", ADMIN_TOKEN_MAX_TTL)
            )
            .unwrap(),
            "admin@example.com"
        );
        // Tokens longer than ADMIN_TOKEN_MAX_TTL are refused.
        for ttl in [ADMIN_TOKEN_MAX_TTL + 1, 900] {
            assert!(
                matches!(
                    verify_admin_token(
                        &db,
                        &rev_path,
                        &jwks,
                        &mint("admin@example.com", "discord-link", ttl)
                    ),
                    Err(Error::Denied)
                ),
                "expected deny for ttl={ttl}"
            );
        }
        // Wrong audience and non-admin tier are refused.
        assert!(matches!(
            verify_admin_token(
                &db,
                &rev_path,
                &jwks,
                &mint("admin@example.com", "docling-ingest", 60)
            ),
            Err(Error::Denied)
        ));
        assert!(matches!(
            verify_admin_token(
                &db,
                &rev_path,
                &jwks,
                &mint("op@example.com", "discord-link", 60)
            ),
            Err(Error::Denied)
        ));
        // Revoked admin is refused.
        db.execute(
            "INSERT INTO credential_revocation VALUES (?,?)",
            params![hash("admin@example.com"), ns],
        )
        .unwrap();
        assert!(matches!(
            verify_admin_token(
                &db,
                &rev_path,
                &jwks,
                &mint("admin@example.com", "discord-link", 60)
            ),
            Err(Error::Denied)
        ));
        // Banned admin is refused even without credential_revocation.
        db.execute("DELETE FROM credential_revocation", []).unwrap();
        db.execute_batch(&format!(
            "INSERT INTO account_ban VALUES ('123456789012345678',1,1,1);
             INSERT INTO ban_key VALUES ('123456789012345678','email','{}');",
            hash("admin@example.com")
        ))
        .unwrap();
        assert!(matches!(
            verify_admin_token(
                &db,
                &rev_path,
                &jwks,
                &mint("admin@example.com", "discord-link", 60)
            ),
            Err(Error::Denied)
        ));
        let _ = std::fs::remove_file(rev_path);
    }
}
