//! The last identity routes that still ran in Python: health, retired graph
//! admission, audit and onboarding reads, the bot's role projection, and the
//! private broker authority document. Plus the native startup self-test.
use crate::{
    Error, Result,
    identity_api::{IdentityApi, discord, invitation, known, live},
    identity_signing::Signer,
    identity_writes::{banned, present, privacy},
};
use axum::{
    Json,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Arc};

pub(crate) const VERSION: &str = "0.1.0";
const SELFTEST_FLOOR: u64 = 900;
const SELFTEST_CEILING: u64 = 3600;

type Reply = std::result::Result<Value, (StatusCode, &'static str)>;
type Check<'a> = (&'a str, Box<dyn Fn() -> Option<String> + 'a>);

fn refused(status: StatusCode, detail: &'static str) -> (StatusCode, &'static str) {
    (status, detail)
}
fn sqlite(_: rusqlite::Error) -> (StatusCode, &'static str) {
    refused(
        StatusCode::SERVICE_UNAVAILABLE,
        "Identity storage unavailable",
    )
}
fn internal(_: Error) -> (StatusCode, &'static str) {
    refused(StatusCode::SERVICE_UNAVAILABLE, "Identity request refused")
}
fn bad_id(_: Error) -> (StatusCode, &'static str) {
    refused(StatusCode::BAD_REQUEST, "Not a Discord id.")
}

/// Apply the retired service's blanket security headers wherever a handler set none.
pub(crate) fn secured(mut response: Response, google_connection: bool) -> Response {
    let (form, referrer) = if google_connection {
        ("'self' https://accounts.google.com", "same-origin")
    } else {
        ("'self'", "no-referrer")
    };
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action {form}; frame-ancestors 'none'; base-uri 'none'"
    );
    let headers = response.headers_mut();
    for (name, value) in [
        ("content-security-policy", csp.as_str()),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", referrer),
        ("cache-control", "no-store"),
    ] {
        if !headers.contains_key(name)
            && let Ok(value) = HeaderValue::from_str(value)
        {
            headers.insert(name, value);
        }
    }
    response
}

/// Startup invariants the retired service refused to serve without.
pub(crate) fn selftest(signer: &Signer, ttl: u64, revocations: &Path, mode: &str) -> Value {
    if mode == "off" {
        return json!({"status":"off","mode":mode,"passed":0,"failed":0,"suites":{}});
    }
    let started = std::time::Instant::now();
    let claims = |audience: &str| {
        let now = jsonwebtoken::get_current_timestamp();
        json!({"iss":"discord-link","sub":"selfcheck@invalid","aud":audience,"iat":now,"issued_ns":now*1_000_000_000,"exp":now+60,"jti":uuid::Uuid::new_v4().simple().to_string()})
    };
    let keys = signer.jwks();
    let checks: [Check; 5] = [
        (
            "identity token round trip",
            Box::new(
                || match signer.sign("strands+jwt", &claims("discord-link")) {
                    Ok(token) => match broker_authn::delegation::signed_for(
                        &token,
                        &keys,
                        "strands+jwt",
                        "discord-link",
                        "discord-link",
                    ) {
                        Ok(c) if c["sub"] == "selfcheck@invalid" => None,
                        Ok(_) => Some("round trip returned the wrong subject".into()),
                        Err(_) => Some("round trip failed".into()),
                    },
                    Err(_) => Some("could not mint a probe token".into()),
                },
            ),
        ),
        (
            "audience binding refuses another service's token",
            Box::new(
                || match signer.sign("strands+jwt", &claims("docling-ingest")) {
                    Ok(token) => broker_authn::delegation::signed_for(
                        &token,
                        &keys,
                        "strands+jwt",
                        "discord-link",
                        "discord-link",
                    )
                    .is_ok()
                    .then(|| {
                        "a token minted for docling-ingest verified as one for this service".into()
                    }),
                    Err(_) => Some("could not mint a probe token".into()),
                },
            ),
        ),
        (
            "token ttl outlives a run budget",
            Box::new(|| {
                (ttl < SELFTEST_FLOOR).then(|| {
                    format!("token_ttl_seconds={ttl} is below the {SELFTEST_FLOOR}s floor")
                })
            }),
        ),
        (
            "token ttl is bounded",
            Box::new(|| {
                (ttl > SELFTEST_CEILING).then(|| {
                    format!("token_ttl_seconds={ttl} exceeds the {SELFTEST_CEILING}s ceiling")
                })
            }),
        ),
        (
            "the revocation projection is configured",
            Box::new(|| {
                (!revocations.is_absolute())
                    .then(|| "AUTH_REVOCATIONS_FILE must be an absolute path".into())
            }),
        ),
    ];
    let mut suites = serde_json::Map::new();
    let (mut passed, mut failed) = (0u64, 0u64);
    for (name, check) in &checks {
        let problem = check();
        let ok = problem.is_none();
        if ok {
            passed += 1;
        } else {
            failed += 1;
        }
        let mut entry = json!({"ok":ok,"passed":u8::from(ok),"failed":u8::from(!ok),"seconds":0.0});
        if let Some(problem) = problem {
            entry["problem"] = problem.into();
        }
        suites.insert((*name).to_owned(), entry);
    }
    json!({
        "status": if failed == 0 {"ok"} else {"fail"},
        "mode": mode,
        "passed": passed,
        "failed": failed,
        "seconds": (started.elapsed().as_secs_f64() * 10.0).round() / 10.0,
        "suites": suites,
    })
}
pub(crate) fn healthy(status: &Value) -> bool {
    status["status"] == "ok" || status["status"] == "off" || status["mode"] == "warn"
}

fn optional_text(
    db: &Connection,
    sql: &str,
    args: impl rusqlite::Params,
) -> Result<Option<String>> {
    Ok(db.query_row(sql, args, |r| r.get(0)).optional()?)
}

pub(crate) fn audit_rows(db: &Connection, limit: u64) -> Result<Value> {
    let mut stmt = db.prepare("SELECT at,discord_id,google_email,action,detail,attempt_id FROM audit ORDER BY at DESC, rowid DESC LIMIT ?")?;
    let rows = stmt
        .query_map([limit], |r| {
            Ok(json!({"at":r.get::<_,i64>(0)?,"discord_id":r.get::<_,Option<String>>(1)?,"google_email":r.get::<_,Option<String>>(2)?,"action":r.get::<_,String>(3)?,"detail":r.get::<_,Option<String>>(4)?,"attempt_id":r.get::<_,Option<String>>(5)?}))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(Value::Array(rows))
}

/// The bot's minimal role projection; one row per Discord account the service has seen.
pub(crate) fn command_access(db: &Connection, owner: &str, now: u64) -> Result<Value> {
    let mut stmt = db.prepare("SELECT discord_id FROM invitation UNION SELECT discord_id FROM binding UNION SELECT discord_id FROM stable_principal WHERE discord_id IS NOT NULL UNION SELECT discord_id FROM account_ban UNION SELECT discord_id FROM deauth_outbox")?;
    let ids = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let owner = owner.trim().to_lowercase();
    let mut rows = Vec::with_capacity(ids.len());
    for id in ids {
        let (alias, principal, external) = known(db, &id)?;
        let email = alias.unwrap_or_default();
        let denied = banned(db, "discord", &id)?
            || banned(db, "email", &email)?
            || banned(db, "principal", principal.as_deref().unwrap_or(""))?
            || banned(db, "external", external.as_deref().unwrap_or(""))?
            || privacy(db, &id)?
            || (!email.is_empty() && privacy(db, &email)?);
        let tier = if email.is_empty() {
            None
        } else {
            optional_text(
                db,
                "SELECT tier FROM auth_principals WHERE email=?",
                [&email],
            )?
        };
        let invited = present(
            db,
            "SELECT 1 FROM invitation WHERE discord_id=? AND revoked_at IS NULL AND consumed_at IS NULL AND expires_at>?",
            params![id, now],
        )?;
        let visible = if denied { None } else { tier.clone() };
        rows.push(json!({
            "discord_id": id,
            "tier": visible,
            "eligible": !denied && (tier.is_some() || invited),
            "owner": !denied && tier.as_deref() == Some("admin") && email == owner,
        }));
    }
    Ok(Value::Array(rows))
}

/// Redeemed invitations whose inviting admin has not been told yet.
pub(crate) fn unnoticed(db: &Connection) -> Result<Value> {
    let mut stmt = db.prepare("SELECT discord_id, tier, invited_by, consumed_at, consumed_email, notify_discord_id FROM invitation WHERE consumed_at IS NOT NULL AND notified_at IS NULL AND notify_discord_id IS NOT NULL ORDER BY consumed_at LIMIT 20")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(json!({"discord_id":r.get::<_,String>(0)?,"tier":r.get::<_,String>(1)?,"invited_by":r.get::<_,String>(2)?,"consumed_at":r.get::<_,i64>(3)?,"consumed_email":r.get::<_,Option<String>>(4)?,"notify_discord_id":r.get::<_,String>(5)?}))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(Value::Array(rows))
}

fn cleanup_status(db: &Connection, id: &str) -> Result<Value> {
    let row = db
        .query_row(
            "SELECT phase,attempts,retry_at,error,updated_at,steps,mfa_ids FROM access_cleanup WHERE discord_id=?",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            },
        )
        .optional()?;
    Ok(match row {
        None => Value::Null,
        Some((phase, attempts, retry_at, error, updated_at, steps, mfa)) => {
            let steps: Value = serde_json::from_str(&steps).unwrap_or(Value::Null);
            json!({"phase":phase,"attempts":attempts,"retry_at":retry_at,"error":error,"updated_at":updated_at,"steps":steps,"needs_mfa_inventory":mfa.is_none() && phase != "released"})
        }
    })
}

/// A bounded timeline plus the latest attempt's durable outcome.
pub(crate) fn onboarding_history(db: &Connection, id: &str) -> Result<Value> {
    let blank = |v: Option<String>| v.filter(|s| !s.is_empty());
    let mut stmt = db.prepare("SELECT at, action, detail, attempt_id FROM audit WHERE discord_id=? ORDER BY at DESC, rowid DESC LIMIT 8")?;
    let events = stmt
        .query_map([id], |r| {
            Ok(json!({"at":r.get::<_,i64>(0)?,"action":r.get::<_,String>(1)?,"detail":r.get::<_,Option<String>>(2)?,"attempt_id":blank(r.get::<_,Option<String>>(3)?)}))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let latest = optional_text(
        db,
        "SELECT attempt_id FROM audit WHERE discord_id=? AND attempt_id IS NOT NULL AND attempt_id!='' GROUP BY attempt_id ORDER BY min(rowid) DESC LIMIT 1",
        [id],
    )?;
    let attempt = match latest {
        None => Value::Null,
        Some(attempt) => {
            let mut stmt =
                db.prepare("SELECT action FROM audit WHERE discord_id=? AND attempt_id=?")?;
            let actions = stmt
                .query_map(params![id, attempt], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let has = |names: &[&str]| actions.iter().any(|a| names.contains(&a.as_str()));
            let outcome = if has(&["link", "relink"]) {
                "linked"
            } else if has(&["refuse", "confirmation_unavailable", "confirmation_invalid"]) {
                "refused"
            } else {
                "completion not observed"
            };
            json!({"id":attempt,"outcome":outcome})
        }
    };
    let banned = db
        .query_row(
            "SELECT active FROM account_ban WHERE discord_id=?",
            [id],
            |r| r.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false);
    Ok(
        json!({"events":events,"latest_attempt":attempt,"cleanup":cleanup_status(db,id)?,"banned":banned,"access_group":crate::identity_access_sync::status(db)?}),
    )
}

/// The published revocation projection, verified the way every consumer verifies it.
fn revocation_snapshot(path: &Path) -> Result<BTreeMap<String, u64>> {
    // `path` is the projection file named in this service's configuration, not request input.
    // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
    let bytes = std::fs::read(path).map_err(|_| Error::Unavailable)?;
    let data = broker_authn::strict::parse(&bytes).map_err(|_| Error::Unavailable)?;
    let entries = data["cutoffs"].as_object().ok_or(Error::Unavailable)?;
    if data["version"] != 1 {
        return Err(Error::Unavailable);
    }
    entries
        .iter()
        .map(|(k, v)| {
            if k.len() != 64 {
                return Err(Error::Unavailable);
            }
            Ok((k.clone(), v.as_u64().ok_or(Error::Unavailable)?))
        })
        .collect()
}
fn subject_key(value: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(value.trim().to_lowercase().as_bytes())
    )
}

pub(crate) struct BrokerAuthority {
    pub(crate) resource: String,
    pub(crate) owner: String,
    pub(crate) token_file: std::path::PathBuf,
}
impl BrokerAuthority {
    pub(crate) fn configured() -> Option<Self> {
        let resource = std::env::var("LINK_BROKER_GRAPH_RESOURCE").unwrap_or_default();
        let owner = std::env::var("LINK_BROKER_GRAPH_OWNER").unwrap_or_default();
        let valid = resource.strip_prefix("graph:").is_some_and(|rest| {
            (1..=128).contains(&rest.len())
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        });
        if !valid || owner.is_empty() {
            return None;
        }
        Some(Self {
            resource,
            owner,
            token_file: std::env::var("LINK_BROKER_AUTHORITY_TOKEN_FILE")
                .unwrap_or_else(|_| "/run/broker-authority/token".into())
                .into(),
        })
    }
}

/// Private, uncached broker authority from current identity-service state.
pub(crate) fn broker_authority(
    db: &Connection,
    authority: &BrokerAuthority,
    signer: &Signer,
    revocations: &Path,
    now: u64,
) -> Result<Value> {
    if !present(db, "SELECT 1 FROM identity_migration WHERE singleton=1", [])? {
        return Err(Error::Unavailable);
    }
    let cutoffs = revocation_snapshot(revocations)?;
    let mut stmt = db.prepare("SELECT subject,cutoff_ns FROM job_revocation")?;
    let jobs: BTreeMap<String, u64> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    let mut stmt = db.prepare("SELECT s.id,s.discord_id,s.storage_alias,a.tier FROM stable_principal s JOIN auth_principals a ON a.email=s.storage_alias")?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut people = serde_json::Map::new();
    let mut credential_cutoffs = BTreeMap::new();
    for (id, discord_id, alias, tier) in rows {
        let Some(discord_id) = discord_id else {
            continue;
        };
        if !live(db, &discord_id).is_ok_and(|p| p.principal == id) {
            continue;
        }
        let keys = [subject_key(&id), subject_key(&alias)];
        let credential = keys
            .iter()
            .map(|k| cutoffs.get(k).copied().unwrap_or(0))
            .max()
            .unwrap_or(0);
        let revoked = keys
            .iter()
            .flat_map(|k| [cutoffs.get(k).copied(), jobs.get(k).copied()])
            .flatten()
            .max()
            .unwrap_or(0);
        credential_cutoffs.insert(id.clone(), credential);
        people.insert(
            id,
            json!({"enabled":true,"tier":tier,"revoked_before_ns":revoked}),
        );
    }
    let mut stmt =
        db.prepare("SELECT principal,google_subject,connected_ns FROM broker_google_session")?;
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, u64>(2)?,
        ))
    })? {
        let (principal, subject, connected) = row?;
        if let Some(person) = people.get_mut(&principal)
            && connected > credential_cutoffs.get(&principal).copied().unwrap_or(0)
        {
            person["google_subject"] = subject.into();
        }
    }
    if !people.contains_key(&authority.owner) {
        return Err(Error::Unavailable);
    }
    let mut resource = json!({"kind":"graph","owner":authority.owner});
    if authority.resource == "graph:fincen" {
        resource["dataset"] = "fincen".into();
    }
    let payload = json!({
        "issued_at": now,
        "valid_until": now + 5,
        "principals": people,
        "grant_jwks": signer.jwks(),
        "resources": {authority.resource.clone(): resource},
    });
    if serde_json::to_vec(&payload)
        .map_err(|_| Error::Unavailable)?
        .len()
        > 65536
    {
        return Err(Error::Unavailable);
    }
    Ok(payload)
}

fn query_limit(uri: &Uri, default: u64, maximum: u64) -> std::result::Result<u64, ()> {
    let mut limit = default;
    for (key, value) in
        serde_urlencoded::from_str::<Vec<(String, String)>>(uri.query().unwrap_or(""))
            .map_err(|_| ())?
    {
        if key == "limit" {
            limit = value.parse().map_err(|_| ())?;
        }
    }
    if !(1..=maximum).contains(&limit) {
        return Err(());
    }
    Ok(limit)
}

impl IdentityApi {
    pub fn ops_matches(method: &Method, uri: &Uri) -> bool {
        if method != Method::GET {
            return false;
        }
        let p = uri.path();
        matches!(
            p,
            "/healthz"
                | "/audit"
                | "/command-access"
                | "/invitations/redeemed"
                | "/jwks"
                | "/internal/broker-authority"
        ) || p.starts_with("/graph-auth/")
            || p.strip_prefix("/invitations/")
                .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
            || (p.starts_with("/onboarding/") && p.ends_with("/history"))
    }
    fn require_internal(
        &self,
        headers: &HeaderMap,
    ) -> std::result::Result<(), (StatusCode, &'static str)> {
        self.internal_caller(headers).map(|_| ()).map_err(|_| {
            refused(
                StatusCode::UNAUTHORIZED,
                "Internal API requires a bearer token.",
            )
        })
    }
    fn ops_value(&self, uri: &Uri, headers: &HeaderMap) -> Reply {
        let path = uri.path();
        let now = jsonwebtoken::get_current_timestamp();
        match path {
            "/healthz" => {
                let ok = healthy(&self.health);
                let body = json!({"status":if ok {"ok"} else {"unhealthy"},"version":VERSION,"selftest":self.health,"selftest_live":Value::Null});
                return if ok {
                    Ok(body)
                } else {
                    Err(refused(StatusCode::SERVICE_UNAVAILABLE, "unhealthy"))
                };
            }
            "/jwks" => return Ok(self.signer.jwks()),
            _ if path.starts_with("/graph-auth/") => {
                return Err(refused(
                    StatusCode::GONE,
                    "retired_route: fixed-graph admission moved to the managed graph control plane",
                ));
            }
            "/internal/broker-authority" => return self.broker_authority_value(headers, now),
            _ => {}
        }
        self.require_internal(headers)?;
        let db = self.database.lock().map_err(internal)?;
        let tx = db.unchecked_transaction().map_err(sqlite)?;
        let parts: Vec<_> = path.split('/').collect();
        let value = match path {
            "/audit" => {
                let limit = query_limit(uri, 50, 500).map_err(|_| {
                    refused(StatusCode::UNPROCESSABLE_ENTITY, "limit must be 1..500")
                })?;
                audit_rows(&tx, limit).map_err(internal)?
            }
            "/command-access" => command_access(&tx, &self.owner, now).map_err(internal)?,
            "/invitations/redeemed" => unnoticed(&tx).map_err(internal)?,
            _ if parts.len() == 3 && parts[1] == "invitations" => {
                let id = discord(parts[2]).map_err(bad_id)?;
                invitation(&tx, id, now).map_err(internal)?
            }
            _ if parts.len() == 4 && parts[1] == "onboarding" && parts[3] == "history" => {
                if headers.get("x-agent-token").is_none() {
                    return Err(refused(
                        StatusCode::UNAUTHORIZED,
                        "Writes need a signed identity token in Authorization: Bearer.",
                    ));
                }
                self.admin(&tx, headers)
                    .map_err(|_| refused(StatusCode::FORBIDDEN, "Admin identity required."))?;
                let id = discord(parts[2]).map_err(bad_id)?;
                onboarding_history(&tx, id).map_err(internal)?
            }
            _ => return Err(refused(StatusCode::NOT_FOUND, "Not Found")),
        };
        Ok(value)
    }
    fn broker_authority_value(&self, headers: &HeaderMap, now: u64) -> Reply {
        let unconfigured = refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Broker authority is not configured",
        );
        let authority = self.broker.as_ref().ok_or(unconfigured)?;
        let secret = std::fs::read_to_string(&authority.token_file).map_err(|_| unconfigured)?;
        let secret = secret.trim();
        if secret.len() < 32 {
            return Err(unconfigured);
        }
        crate::task_auth::credential(headers, "authorization", &format!("Bearer {secret}"))
            .map_err(|_| refused(StatusCode::UNAUTHORIZED, "Broker credential required"))?;
        let mut db = self.database.lock().map_err(internal)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite)?;
        let value = broker_authority(&tx, authority, &self.signer, &self.revocations, now)
            .map_err(|_| {
                refused(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Broker authority unavailable",
                )
            })?;
        tx.commit().map_err(sqlite)?;
        Ok(value)
    }
    pub async fn ops_respond(
        self: Arc<Self>,
        uri: Uri,
        headers: HeaderMap,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Response {
        let jwks = uri.path() == "/jwks";
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            self.ops_value(&uri, &headers)
        })
        .await;
        let mut response = match result {
            Ok(Ok(value)) => Json(value).into_response(),
            Ok(Err((status, detail))) => (status, Json(json!({"detail":detail}))).into_response(),
            Err(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail":"Identity request refused"})),
            )
                .into_response(),
        };
        let cache = if jwks && response.status().is_success() {
            "public, max-age=60"
        } else {
            "no-store"
        };
        response
            .headers_mut()
            .insert("cache-control", HeaderValue::from_static(cache));
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_writes::audit;
    fn database() -> Connection {
        let dir = std::env::temp_dir().join(format!("identity-ops-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = crate::identity_startup::open(&dir.join("bindings.sqlite")).unwrap();
        crate::identity_startup::migrate(&mut db).unwrap();
        db
    }
    #[test]
    fn selftest_reports_each_invariant() {
        let signer = Signer::seeds(
            &[base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                [7u8; 32],
            )],
            16,
        )
        .unwrap();
        let ok = selftest(
            &signer,
            900,
            Path::new("/roster/revocations.json"),
            "require",
        );
        assert_eq!(ok["status"], "ok");
        assert_eq!(ok["passed"], 5);
        assert!(healthy(&ok));
        let bad = selftest(&signer, 60, Path::new("relative"), "require");
        assert_eq!(bad["status"], "fail");
        assert_eq!(bad["failed"], 2);
        assert!(!healthy(&bad));
        assert!(healthy(&selftest(
            &signer,
            60,
            Path::new("relative"),
            "warn"
        )));
        assert_eq!(
            selftest(&signer, 60, Path::new("x"), "off")["status"],
            "off"
        );
    }
    #[test]
    fn history_and_feeds_match_the_python_shapes() {
        let db = database();
        let id = "123456789012345";
        audit(&db, id, None, "invite", Some("reader by o@x.io"), "").unwrap();
        audit(
            &db,
            id,
            Some("p@x.io"),
            "confirmation_invalid",
            None,
            "attempt1",
        )
        .unwrap();
        audit(&db, id, Some("p@x.io"), "link", None, "attempt1").unwrap();
        let history = onboarding_history(&db, id).unwrap();
        assert_eq!(history["events"].as_array().unwrap().len(), 3);
        assert_eq!(history["events"][2]["attempt_id"], Value::Null);
        assert_eq!(history["latest_attempt"]["id"], "attempt1");
        assert_eq!(history["latest_attempt"]["outcome"], "linked");
        assert_eq!(history["cleanup"], Value::Null);
        assert_eq!(history["banned"], false);
        assert_eq!(audit_rows(&db, 2).unwrap().as_array().unwrap().len(), 2);
        assert_eq!(audit_rows(&db, 50).unwrap()[0]["action"], "link");
        db.execute("INSERT INTO invitation(discord_id,tier,invited_by,created_at,expires_at,consumed_at,consumed_email,notify_discord_id,invitation_id) VALUES (?,'reader','o@x.io',1,2,3,'p@x.io','999999999999999','abc')",[id]).unwrap();
        let feed = unnoticed(&db).unwrap();
        assert_eq!(feed[0]["notify_discord_id"], "999999999999999");
        assert_eq!(feed[0]["consumed_email"], "p@x.io");
    }
    #[test]
    fn command_access_projects_tier_eligibility_and_ownership() {
        let db = database();
        let now = jsonwebtoken::get_current_timestamp();
        db.execute_batch(
            "INSERT INTO auth_principals VALUES ('owner@x.io','admin',1),('r@x.io','reader',1);
             INSERT INTO binding(discord_id,google_email,linked_at,reattest_by) VALUES ('100000000000001','owner@x.io',1,9999999999),('100000000000002','r@x.io',1,9999999999);
             INSERT INTO invitation(discord_id,tier,invited_by,created_at,expires_at,invitation_id) VALUES ('100000000000003','reader','owner@x.io',1,9999999999,'i3');
             INSERT INTO account_ban VALUES ('100000000000002',1,0,1);",
        )
        .unwrap();
        db.execute(
            "INSERT INTO ban_key VALUES ('100000000000002','discord',?)",
            [crate::identity_writes::hash("100000000000002")],
        )
        .unwrap();
        let rows = command_access(&db, "Owner@x.io", now).unwrap();
        let find = |id: &str| {
            rows.as_array()
                .unwrap()
                .iter()
                .find(|r| r["discord_id"] == id)
                .cloned()
                .unwrap()
        };
        let owner = find("100000000000001");
        assert_eq!(
            (
                owner["tier"].as_str(),
                owner["eligible"].as_bool(),
                owner["owner"].as_bool()
            ),
            (Some("admin"), Some(true), Some(true))
        );
        let banned = find("100000000000002");
        assert_eq!(
            (banned["tier"].clone(), banned["eligible"].as_bool()),
            (Value::Null, Some(false))
        );
        let invited = find("100000000000003");
        assert_eq!(
            (
                invited["tier"].clone(),
                invited["eligible"].as_bool(),
                invited["owner"].as_bool()
            ),
            (Value::Null, Some(true), Some(false))
        );
    }
    #[test]
    fn broker_authority_lists_only_live_principals_and_bounds_cutoffs() {
        let db = database();
        let dir = std::env::temp_dir().join(format!("identity-ops-rev-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let revocations = dir.join("revocations.json");
        let alias_key = subject_key("owner@x.io");
        std::fs::write(
            &revocations,
            json!({"version":1,"cutoffs":{alias_key:5},"job_cutoffs":{}}).to_string(),
        )
        .unwrap();
        db.execute_batch(
            "INSERT INTO identity_migration VALUES (1,1);
             INSERT INTO auth_principals VALUES ('owner@x.io','admin',1),('gone@x.io','reader',1);
             INSERT INTO stable_principal VALUES ('11111111-1111-1111-1111-111111111111','owner@x.io','100000000000001','https://accounts.google.com','sub-1');
             INSERT INTO stable_principal VALUES ('22222222-2222-2222-2222-222222222222','gone@x.io',NULL,NULL,NULL);
             INSERT INTO binding(discord_id,google_email,linked_at,reattest_by) VALUES ('100000000000001','owner@x.io',1,9999999999);
             INSERT INTO job_revocation VALUES (lower(hex(randomblob(32))),1);
             INSERT INTO broker_google_session VALUES ('11111111-1111-1111-1111-111111111111','g-sub',10,'gen','{}');",
        )
        .unwrap();
        db.execute(
            "INSERT INTO job_revocation VALUES (?,9)",
            [subject_key("11111111-1111-1111-1111-111111111111")],
        )
        .unwrap();
        let signer = Signer::seeds(
            &[base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                [9u8; 32],
            )],
            16,
        )
        .unwrap();
        let authority = BrokerAuthority {
            resource: "graph:fincen".into(),
            owner: "11111111-1111-1111-1111-111111111111".into(),
            token_file: dir.join("token"),
        };
        let doc = broker_authority(&db, &authority, &signer, &revocations, 1000).unwrap();
        let person = &doc["principals"]["11111111-1111-1111-1111-111111111111"];
        assert_eq!(person["tier"], "admin");
        assert_eq!(person["revoked_before_ns"], 9);
        assert_eq!(person["google_subject"], "g-sub");
        assert!(
            doc["principals"]
                .get("22222222-2222-2222-2222-222222222222")
                .is_none()
        );
        assert_eq!(doc["resources"]["graph:fincen"]["dataset"], "fincen");
        assert_eq!(doc["valid_until"], 1005);
        assert_eq!(doc["grant_jwks"]["keys"][0]["kid"], signer.kid);
        let other = BrokerAuthority {
            owner: "nobody".into(),
            ..authority
        };
        assert!(broker_authority(&db, &other, &signer, &revocations, 1000).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
