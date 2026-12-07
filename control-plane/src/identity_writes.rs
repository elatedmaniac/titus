//! Native nonce issuance and Access-confirmed identity binding over existing tables.
use crate::{
    Error, Result, browser_identity::BrowserIdentity, identity_database::IdentityDatabase,
};
use axum::{
    Json,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{Html, IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc};

pub struct IdentityWrites {
    pub(crate) database: IdentityDatabase,
    browser: BrowserIdentity,
    /// Transition only: the static internal bearer, honoured while configured.
    internal: crate::workload::Secret,
    keys: Value,
    pub(crate) public_url: String,
    /// The onboarding page's origin (`LINK_ONBOARDING_URL`); unset, the page is off.
    pub(crate) onboarding_url: Option<String>,
    nonce_ttl: u64,
    binding_ttl: u64,
    nonce_limit: u64,
    revocations: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceRequest {
    discord_id: String,
    discord_tag: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkForm {
    t: String,
    #[serde(default)]
    csrf: String,
}
struct Nonce {
    discord: String,
    tag: String,
    attempt: String,
    consumed: Option<u64>,
    expires: u64,
}
pub(crate) fn hash(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}
pub(crate) fn random() -> Result<String> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
pub(crate) fn present(db: &Connection, sql: &str, args: impl rusqlite::Params) -> Result<bool> {
    Ok(db.query_row(sql, args, |_| Ok(())).optional()?.is_some())
}
pub(crate) fn privacy(db: &Connection, value: &str) -> Result<bool> {
    present(
        db,
        "SELECT 1 FROM privacy_blocks WHERE digest=?",
        [hash(&value.trim().to_lowercase())],
    )
}
pub(crate) fn banned(db: &Connection, kind: &str, value: &str) -> Result<bool> {
    if value.is_empty() {
        return Ok(false);
    };
    present(
        db,
        "SELECT 1 FROM ban_key k JOIN account_ban b USING(discord_id) WHERE b.active=1 AND k.kind=? AND k.digest=? LIMIT 1",
        params![kind, hash(value)],
    )
}
pub(crate) fn pending(db: &Connection, discord: &str, email: &str) -> Result<bool> {
    Ok(present(
        db,
        "SELECT 1 FROM deauth_outbox WHERE cloudflare!='complete' AND (discord_id=? OR email=?)",
        params![discord, email],
    )? || present(
        db,
        "SELECT 1 FROM access_cleanup WHERE phase!='released' AND (discord_id=? OR email=?)",
        params![discord, email],
    )?)
}
fn rostered(db: &Connection, email: &str) -> Result<bool> {
    present(db, "SELECT 1 FROM auth_principals WHERE email=?", [email])
}
fn nonce(db: &Connection, token: &str) -> Result<Option<Nonce>> {
    Ok(db.query_row("SELECT discord_id,discord_tag,attempt_id,consumed_at,expires_at FROM nonce WHERE token_sha256=?",[hash(token)], |r| Ok(Nonce {discord:r.get(0)?,tag:r.get(1)?,attempt:r.get(2)?,consumed:r.get(3)?,expires:r.get(4)?})).optional()?)
}
pub(crate) fn audit(
    db: &Connection,
    discord: &str,
    email: Option<&str>,
    action: &str,
    detail: Option<&str>,
    attempt: &str,
) -> Result<()> {
    db.execute("INSERT INTO audit(at,discord_id,google_email,action,detail,attempt_id) VALUES (?,?,?,?,?,?)",params![jsonwebtoken::get_current_timestamp(),discord,email,action,detail,attempt])?;
    Ok(())
}
pub(crate) fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
/// An address as page text. Cloudflare's email obfuscation rewrites any address in a proxied
/// page into a script-decoded placeholder, and these pages allow no script, so the person
/// would read "[email protected]" where the page is telling them which account is signed
/// in. The comments switch that rewriting off for the span.
pub(crate) fn address(email: &str) -> String {
    format!("<!--email_off-->{}<!--/email_off-->", escape(email))
}
/// The referrer policy of every page and response here; see `secured`.
const REFERRER_POLICY: &str = "same-origin";
pub(crate) fn page(heading: &str, body: &str) -> Response {
    Html(format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"referrer\" content=\"same-origin\"><title>{}</title><style>body{{font:16px/1.6 system-ui;margin:3rem auto;padding:1rem;max-width:32rem}}button{{padding:.8rem;font:inherit}}dt{{font-weight:bold}}dd{{overflow-wrap:anywhere}}</style><main><h1>{}</h1>{body}</main></html>",escape(heading),escape(heading))).into_response()
}
pub(crate) fn secured(mut response: Response) -> Response {
    for (k, v) in [
        ("cache-control", "no-store"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        // Not `no-referrer`: under it a browser sends `Origin: null` on the confirmation
        // form's POST, which the origin check in `link` refuses. `same-origin` keeps the
        // real origin on that POST and still sends no referrer (the link's address
        // carries its token) to any other site.
        ("referrer-policy", REFERRER_POLICY),
        (
            "content-security-policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    ] {
        response
            .headers_mut()
            .insert(k, axum::http::HeaderValue::from_static(v));
    }
    response
}
/// `value` as an origin: https, a host, and nothing after it but an optional slash.
fn https_origin(value: &str) -> Result<String> {
    let origin = value.trim().trim_end_matches('/').to_owned();
    let url = reqwest::Url::parse(&origin).map_err(|_| Error::Unavailable)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(Error::Unavailable);
    }
    Ok(origin)
}
impl IdentityWrites {
    pub fn from_environment() -> Result<Self> {
        let number = |key: &str, default: u64, maximum: u64| -> Result<u64> {
            let v = std::env::var(key)
                .unwrap_or_else(|_| default.to_string())
                .parse()
                .map_err(|_| Error::Unavailable)?;
            if v == 0 || v > maximum {
                Err(Error::Unavailable)
            } else {
                Ok(v)
            }
        };
        let internal = crate::workload::Secret::env("LINK_INTERNAL_TOKEN", 32)?;
        let public_url =
            https_origin(&std::env::var("LINK_PUBLIC_URL").map_err(|_| Error::Unavailable)?)?;
        let onboarding_url = match std::env::var("LINK_ONBOARDING_URL") {
            Ok(value) if !value.trim().is_empty() => Some(https_origin(&value)?),
            _ => None,
        };
        Ok(Self {
            database: IdentityDatabase::writer(
                PathBuf::from(
                    std::env::var("LINK_DATA_DIR").unwrap_or_else(|_| "/data/link".into()),
                )
                .join("bindings.sqlite"),
            )?,
            browser: BrowserIdentity::from_environment()?,
            internal,
            keys: crate::workload::verification_keys(None),
            public_url,
            onboarding_url,
            nonce_ttl: number("LINK_NONCE_TTL_SECONDS", 3600, 86400)?,
            binding_ttl: number("LINK_BINDING_TTL_DAYS", 90, 365)? * 86400,
            nonce_limit: number("LINK_MAX_NONCES_PER_HOUR", 3, 100)?,
            revocations: PathBuf::from(
                std::env::var("AUTH_REVOCATIONS_FILE").map_err(|_| Error::Unavailable)?,
            ),
        })
    }
    /// The agent's service hop: a workload token for `identity`, or (transition only) the
    /// static internal bearer while it is configured.
    pub(crate) fn workload(&self, headers: &HeaderMap) -> bool {
        crate::workload::authenticate(
            headers,
            "authorization",
            true,
            &self.keys,
            "identity",
            crate::workload::route_clients("identity"),
            &[(&self.internal, crate::workload::Verifier::IdentityInternal)],
        )
        .is_ok()
    }
    /// The Cloudflare Access identity of a browser request.
    pub(crate) async fn verified(&self, headers: &HeaderMap) -> Result<Value> {
        self.browser.verify(headers).await
    }
    pub fn matches(method: &Method, uri: &Uri) -> bool {
        (uri.path() == "/nonces" && method == Method::POST)
            || (uri.path() == "/link" && [Method::GET, Method::POST].contains(method))
    }
    pub async fn respond(
        self: Arc<Self>,
        method: Method,
        headers: HeaderMap,
        uri: Uri,
        body: Vec<u8>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Response {
        let browser = uri.path() == "/link";
        let claims = if browser {
            match self.browser.verify(&headers).await { Ok(c)=>Some(c),Err(_)=>return secured((StatusCode::UNAUTHORIZED,Html("<h1>Sign-in required</h1><p>Sign in through Cloudflare Access and retry the link.</p>")).into_response()) }
        } else {
            None
        };
        if !browser && !self.workload(&headers) {
            return secured(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"detail":"Internal API requires a bearer token."})),
                )
                    .into_response(),
            );
        }
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if let Some(claims) = claims {
                self.link(method, headers, uri, body, claims)
            } else {
                self.mint(&body)
            }
        })
        .await;
        secured(match result {
            Ok(Ok(response)) => response,
            result => {
                let status = match result {
                    Ok(Err(Error::Denied)) => StatusCode::FORBIDDEN,
                    Ok(Err(Error::Invalid)) => StatusCode::UNPROCESSABLE_ENTITY,
                    Ok(Err(Error::Missing)) => StatusCode::GONE,
                    Ok(Err(Error::Conflict)) => StatusCode::CONFLICT,
                    _ => StatusCode::SERVICE_UNAVAILABLE,
                };
                if browser {
                    // One page per outcome. Expired/used and malformed links leak nothing
                    // (the token is already dead); every refusal stays one generic text.
                    let (heading, body) = match status {
                        StatusCode::GONE => (
                            "Link expired",
                            "<p>This setup link has expired or was already used. Run <strong>/login</strong> in Discord (or press <strong>Get started</strong>) for a fresh link and open it from the same browser you signed in with.</p>",
                        ),
                        StatusCode::UNPROCESSABLE_ENTITY => (
                            "Link incomplete",
                            "<p>This link is missing part of its address. Open it exactly as Discord sent it, or run <strong>/login</strong> for a fresh one.</p>",
                        ),
                        StatusCode::CONFLICT => (
                            "Link in progress",
                            "<p>Another change to this account is still pending. Wait a few minutes, then run <strong>/login</strong> again.</p>",
                        ),
                        StatusCode::FORBIDDEN => (
                            "Link refused",
                            "<p>This Google account cannot be linked to that Discord account right now. Check that you signed in with the invited Google account and that the invitation has not expired, then run <strong>/login</strong> again or ask the owner to review access.</p>",
                        ),
                        _ => (
                            "Link unavailable",
                            "<p>The identity service is temporarily unavailable. Try again in a few minutes; the link stays valid.</p>",
                        ),
                    };
                    let mut r = page(heading, body);
                    *r.status_mut() = status;
                    r
                } else {
                    (status, Json(json!({"detail":"Identity request refused."}))).into_response()
                }
            }
        })
    }
    fn mint(&self, body: &[u8]) -> Result<Response> {
        let request: NonceRequest = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
        if !(15..=21).contains(&request.discord_id.len())
            || !request.discord_id.bytes().all(|v| v.is_ascii_digit())
            || request.discord_tag.is_empty()
            || request.discord_tag.chars().count() > 128
        {
            return Err(Error::Invalid);
        }
        Ok(Json(self.mint_for(&request.discord_id, &request.discord_tag)?).into_response())
    }
    /// A single-use link for `discord_id`: `{"url", "expires_at"}`. `Conflict` for a banned
    /// or pending account and past the hourly limit.
    pub(crate) fn mint_for(&self, discord_id: &str, discord_tag: &str) -> Result<Value> {
        let request = NonceRequest {
            discord_id: discord_id.to_owned(),
            discord_tag: discord_tag.to_owned(),
        };
        let now = jsonwebtoken::get_current_timestamp();
        let mut db = self.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let known:Option<(String,String,Option<String>,Option<String>)>=tx.query_row("SELECT id,storage_alias,issuer,external_subject FROM stable_principal WHERE discord_id=?",[&request.discord_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        let fallback:Option<String>=tx.query_row("SELECT google_email FROM binding WHERE discord_id=? UNION ALL SELECT email FROM deauth_outbox WHERE discord_id=? LIMIT 1",params![request.discord_id,request.discord_id],|r|r.get(0)).optional()?;
        let email = known
            .as_ref()
            .map(|v| v.1.as_str())
            .or(fallback.as_deref())
            .unwrap_or("");
        if banned(&tx, "discord", &request.discord_id)?
            || banned(&tx, "email", email)?
            || privacy(&tx, &request.discord_id)?
            || pending(&tx, &request.discord_id, "")?
        {
            return Err(Error::Conflict);
        }
        if let Some((id, _, iss, sub)) = &known
            && (banned(&tx, "principal", id)?
                || (iss.is_some()
                    && sub.is_some()
                    && banned(&tx, "external", &json!([iss, sub]).to_string())?))
        {
            return Err(Error::Conflict);
        }
        tx.execute(
            "DELETE FROM nonce WHERE expires_at<?",
            [now.saturating_sub(3600)],
        )?;
        let recent: u64 = tx.query_row(
            "SELECT count(*) FROM nonce WHERE discord_id=? AND created_at>?",
            params![request.discord_id, now.saturating_sub(3600)],
            |r| r.get(0),
        )?;
        if recent >= self.nonce_limit {
            return Err(Error::Conflict);
        }
        let token = random()?;
        let expires = now + self.nonce_ttl;
        let attempt = uuid::Uuid::new_v4().simple().to_string();
        tx.execute("INSERT INTO nonce(token_sha256,discord_id,discord_tag,created_at,expires_at,attempt_id) VALUES (?,?,?,?,?,?)",params![hash(&token),request.discord_id,request.discord_tag,now,expires,attempt])?;
        audit(
            &tx,
            &request.discord_id,
            None,
            "link_issued",
            None,
            &attempt,
        )?;
        tx.commit()?;
        Ok(json!({"url":format!("{}/link?t={token}",self.public_url),"expires_at":expires}))
    }
    /// A link back to the onboarding page, for an account that was sent there; else empty.
    pub(crate) fn back_to_page(&self, db: &Connection, discord: &str) -> Result<String> {
        let Some(base) = &self.onboarding_url else {
            return Ok(String::new());
        };
        Ok(
            if present(
                db,
                "SELECT 1 FROM invitation WHERE discord_id=? AND page_token_sha256 IS NOT NULL",
                [discord],
            )? {
                format!("<p><a href=\"{}/\">Continue setup</a></p>", escape(base))
            } else {
                String::new()
            },
        )
    }
    fn current(&self, db: &Connection, claims: &Value, discord: &str) -> Result<()> {
        let email = claims["email"].as_str().ok_or(Error::Denied)?;
        let issued = claims["iat"]
            .as_u64()
            .and_then(|v| v.checked_mul(1_000_000_000))
            .ok_or(Error::Denied)?;
        crate::task_auth::require_current(&self.revocations, &[email], issued)?;
        let cutoff: Option<u64> = db
            .query_row(
                "SELECT cutoff_ns FROM credential_revocation WHERE subject=?",
                [hash(email)],
                |r| r.get(0),
            )
            .optional()?;
        if issued <= cutoff.unwrap_or(0)
            || claims["exp"]
                .as_u64()
                .is_none_or(|v| v <= jsonwebtoken::get_current_timestamp())
            || banned(db, "email", email)?
            || banned(db, "discord", discord)?
            || banned(
                db,
                "external",
                &json!([claims["iss"], claims["sub"]]).to_string(),
            )?
            || privacy(db, email)?
            || (!discord.is_empty() && privacy(db, discord)?)
            || pending(db, discord, email)?
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub(crate) fn csrf(&self, token: &str, email: &str) -> String {
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, crate::workload::csrf_key().as_bytes()),
            format!("{}|{email}", hash(token)).as_bytes(),
        );
        tag.as_ref().iter().map(|v| format!("{v:02x}")).collect()
    }
    fn link(
        &self,
        method: Method,
        headers: HeaderMap,
        uri: Uri,
        body: Vec<u8>,
        claims: Value,
    ) -> Result<Response> {
        let post = method == Method::POST;
        if post {
            if headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_none_or(|v| v.split(';').next() != Some("application/x-www-form-urlencoded"))
            {
                return Err(Error::Invalid);
            }
            if let Some(origin) = headers.get("origin")
                && origin.to_str().ok() != Some(self.public_url.as_str())
            {
                return Err(Error::Denied);
            }
        }
        let form: LinkForm = serde_urlencoded::from_bytes(if post {
            &body
        } else {
            uri.query().unwrap_or("").as_bytes()
        })
        .map_err(|_| Error::Invalid)?;
        if !(16..=128).contains(&form.t.len()) {
            return Err(Error::Invalid);
        }
        let email = claims["email"].as_str().ok_or(Error::Denied)?;
        let mut db = self.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.current(&tx, &claims, "")?;
        let nonce = nonce(&tx, &form.t)?.ok_or(Error::Denied)?;
        self.current(&tx, &claims, &nonce.discord)?;
        if post && !constant_equal(form.csrf.as_bytes(), self.csrf(&form.t, email).as_bytes()) {
            audit(
                &tx,
                &nonce.discord,
                Some(email),
                "confirmation_invalid",
                Some("invalid confirmation (CSRF)"),
                &nonce.attempt,
            )?;
            tx.commit()?;
            return Err(Error::Denied);
        }
        if nonce.consumed.is_some() {
            let completed = rostered(&tx, email)?
                && present(
                    &tx,
                    "SELECT 1 FROM audit WHERE attempt_id=? AND discord_id=? AND google_email=? AND action IN ('link','relink') LIMIT 1",
                    params![nonce.attempt, nonce.discord, email],
                )?
                && present(
                    &tx,
                    "SELECT 1 FROM binding b JOIN stable_principal p ON p.discord_id=b.discord_id AND p.storage_alias=b.google_email WHERE b.discord_id=? AND b.google_email=? AND b.reattest_by>? AND p.issuer=? AND p.external_subject=?",
                    params![
                        nonce.discord,
                        email,
                        jsonwebtoken::get_current_timestamp(),
                        claims["iss"].as_str(),
                        claims["sub"].as_str()
                    ],
                )?;
            return if completed {
                Ok(page(
                    "Already linked",
                    &format!(
                        "<p>This link has already completed successfully. You can close this page and return to Discord.</p>{}",
                        self.back_to_page(&tx, &nonce.discord)?
                    ),
                ))
            } else {
                Err(Error::Missing)
            };
        }
        if nonce.expires <= jsonwebtoken::get_current_timestamp() {
            return Err(Error::Missing);
        }
        // A first link completes on the GET when the admin invited this exact Google
        // address: the invitation names the Discord account, the token is single-use
        // and bound to it, and the Access session proves the Google side, so a
        // confirmation click adds nothing. An invitation without an address, and
        // every re-link (which replaces a binding), keeps the confirmation form. A
        // signed-in address that differs from the invited one is refused outright,
        // so a forwarded link can never bind a stranger to the invitee's account.
        let invitation: Option<Option<String>> = tx
            .query_row(
                "SELECT email FROM invitation WHERE discord_id=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?",
                params![nonce.discord, jsonwebtoken::get_current_timestamp()],
                |r| r.get(0),
            )
            .optional()?;
        let first_link = !rostered(&tx, email)?;
        if first_link && invitation.is_none() {
            return Err(Error::Denied);
        }
        if let Some(Some(expected)) = &invitation
            && !constant_equal(expected.as_bytes(), email.to_lowercase().as_bytes())
        {
            audit(
                &tx,
                &nonce.discord,
                Some(email),
                "refuse",
                Some("signed in with an address other than the invited one"),
                &nonce.attempt,
            )?;
            tx.commit()?;
            return Err(Error::Denied);
        }
        let invited = !post && first_link && matches!(invitation, Some(Some(_)));
        if !post && !invited {
            audit(
                &tx,
                &nonce.discord,
                Some(email),
                "confirmation_reached",
                None,
                &nonce.attempt,
            )?;
            tx.commit()?;
            return Ok(page(
                "Link your Discord account",
                &format!(
                    "<dl><dt>Signed in as</dt><dd>{}</dd><dt>Discord account</dt><dd>{}</dd><dt>Discord ID</dt><dd>{}</dd></dl><p>Check the Discord account above. If you did not just start this from that account (its setup page, /login or Get started), close this page.</p><form method=\"post\" action=\"/link\"><input type=\"hidden\" name=\"t\" value=\"{}\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button type=\"submit\">Confirm link</button></form>",
                    address(email),
                    escape(&nonce.tag),
                    escape(&nonce.discord),
                    escape(&form.t),
                    self.csrf(&form.t, email)
                ),
            ));
        }
        let now = jsonwebtoken::get_current_timestamp();
        if tx.execute("UPDATE nonce SET consumed_at=? WHERE token_sha256=? AND consumed_at IS NULL AND expires_at>?",params![now,hash(&form.t),now])?!=1 {return Err(Error::Conflict)}
        let back = self.back_to_page(&tx, &nonce.discord)?;
        tx.execute_batch("SAVEPOINT admission")?;
        let admission = self.admit(&tx, &nonce, &claims, now);
        match admission {
            Ok(onboarded) => {
                tx.execute_batch("RELEASE admission")?;
                tx.commit()?;
                drop(db);
                if onboarded {
                    crate::identity_projection::publish(&self.database)?;
                }
                Ok(page(
                    "Linked",
                    &format!(
                        "<dl><dt>Google account</dt><dd>{}</dd><dt>Discord account</dt><dd>{}</dd></dl><p>Your account is linked. You can close this page and return to Discord.</p>{back}<p>If this is not your Discord account, run <strong>/logout</strong> there and tell the owner.</p>",
                        address(email),
                        escape(&nonce.tag)
                    ),
                ))
            }
            Err(error) => {
                tx.execute_batch("ROLLBACK TO admission; RELEASE admission")?;
                audit(
                    &tx,
                    &nonce.discord,
                    Some(email),
                    "refuse",
                    Some("admission refused"),
                    &nonce.attempt,
                )?;
                tx.commit()?;
                Err(error)
            }
        }
    }
    fn admit(&self, db: &Connection, nonce: &Nonce, claims: &Value, now: u64) -> Result<bool> {
        let email = claims["email"].as_str().ok_or(Error::Denied)?;
        let issuer = claims["iss"].as_str().ok_or(Error::Denied)?;
        let subject = claims["sub"].as_str().ok_or(Error::Denied)?;
        if !present(db, "SELECT 1 FROM identity_migration WHERE singleton=1", [])? {
            return Err(Error::Unavailable);
        }
        if present(
            db,
            "SELECT 1 FROM binding WHERE (discord_id=? AND google_email!=?) OR (google_email=? AND discord_id!=?)",
            params![nonce.discord, email, email, nonce.discord],
        )? {
            return Err(Error::Conflict);
        }
        let onboarded = !rostered(db, email)?;
        if onboarded {
            let (tier,inviter,expected):(String,String,Option<String>)=db.query_row("SELECT tier,invited_by,email FROM invitation WHERE discord_id=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?",params![nonce.discord,now],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.ok_or(Error::Denied)?;
            if !["reader", "operator"].contains(&tier.as_str())
                || expected
                    .is_some_and(|v| !constant_equal(v.as_bytes(), email.to_lowercase().as_bytes()))
            {
                return Err(Error::Denied);
            }
            if present(
                db,
                "SELECT 1 FROM stable_principal WHERE (storage_alias=? AND discord_id IS NOT NULL AND discord_id!=?) OR (discord_id=? AND storage_alias!=?)",
                params![email, nonce.discord, nonce.discord, email],
            )? {
                return Err(Error::Conflict);
            }
            db.execute("INSERT INTO stable_principal(id,storage_alias,discord_id) VALUES (?,?,?) ON CONFLICT(storage_alias) DO UPDATE SET discord_id=excluded.discord_id",params![uuid::Uuid::new_v4().to_string(),email,nonce.discord])?;
            db.execute(
                "UPDATE invitation SET consumed_at=?,consumed_email=? WHERE discord_id=?",
                params![now, email, nonce.discord],
            )?;
            db.execute(
                "INSERT INTO auth_principals(email,tier,since) VALUES (?,?,?)",
                params![email, tier, now * 1000],
            )?;
            db.execute(
                "INSERT INTO auth_changes(email,at,actor,old_tier,new_tier) VALUES (?,?,?,NULL,?)",
                params![email, now * 1000, format!("invitation:{inviter}"), tier],
            )?;
            audit(
                db,
                &nonce.discord,
                Some(email),
                "onboard",
                Some(&format!("{tier} invited by {inviter}")),
                &nonce.attempt,
            )?;
        }
        let (id,old_issuer,old_subject):(String,Option<String>,Option<String>)=db.query_row("SELECT id,issuer,external_subject FROM stable_principal WHERE storage_alias=? AND discord_id=?",params![email,nonce.discord],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.ok_or(Error::Denied)?;
        if old_issuer.as_ref().is_some_and(|v| !v.is_empty())
            && (old_issuer.as_deref() != Some(issuer) || old_subject.as_deref() != Some(subject))
        {
            return Err(Error::Conflict);
        }
        if present(
            db,
            "SELECT 1 FROM stable_principal WHERE issuer=? AND external_subject=? AND id!=?",
            params![issuer, subject, id],
        )? {
            return Err(Error::Conflict);
        }
        db.execute(
            "UPDATE stable_principal SET issuer=?,external_subject=? WHERE id=?",
            params![issuer, subject, id],
        )?;
        let existing = present(
            db,
            "SELECT 1 FROM binding WHERE discord_id=?",
            [&nonce.discord],
        )?;
        let full = claims["name"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(128)
            .collect::<String>();
        let given = full
            .split_whitespace()
            .next()
            .unwrap_or("")
            .chars()
            .take(64)
            .collect::<String>();
        db.execute("INSERT INTO binding(discord_id,google_email,linked_at,reattest_by,given_name,full_name,picture) VALUES (?,?,?,?,?,?,NULL) ON CONFLICT(discord_id) DO UPDATE SET linked_at=excluded.linked_at,reattest_by=excluded.reattest_by,given_name=excluded.given_name,full_name=excluded.full_name,picture=NULL",params![nonce.discord,email,now,now+self.binding_ttl,(!given.is_empty()).then_some(given),(!full.is_empty()).then_some(full)])?;
        audit(
            db,
            &nonce.discord,
            Some(email),
            if existing { "relink" } else { "link" },
            Some(&nonce.tag),
            &nonce.attempt,
        )?;
        Ok(onboarded)
    }
}
pub(crate) fn constant_equal(a: &[u8], b: &[u8]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"identity-comparison");
    hmac::verify(&key, a, hmac::sign(&key, b).as_ref()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    /// The confirmation form posts to its own origin, and `link` refuses a POST whose
    /// `Origin` is not that origin. A page served under `no-referrer` makes the browser
    /// send `Origin: null` on that POST, so neither the header nor the page may ask for it.
    #[tokio::test]
    async fn pages_keep_the_origin_on_their_own_form_posts() {
        let response = secured(page("Link your Discord account", "<form></form>"));
        assert_eq!(response.headers()["referrer-policy"], "same-origin");
        let body = to_bytes(response.into_body(), 65536).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("<meta name=\"referrer\" content=\"same-origin\">"));
        assert!(!html.contains("no-referrer"));
    }

    #[test]
    fn an_address_on_a_page_is_escaped_and_kept_readable_through_the_proxy() {
        assert_eq!(
            address("sam+<b>@example.com"),
            "<!--email_off-->sam+&lt;b&gt;@example.com<!--/email_off-->"
        );
        // An address cannot close the span early and leave markup after it.
        assert!(!address("a--><script>@example.com").contains("<script>"));
    }

    #[tokio::test]
    #[ignore = "requires a private actual-table backup at /probe and existing identity configuration"]
    async fn actual_identity_copy_preserves_atomic_link_writes() {
        assert_eq!(std::env::var("LINK_DATA_DIR").unwrap(), "/probe");
        assert_eq!(
            std::env::var("AUTH_REVOCATIONS_FILE").unwrap(),
            "/probe/revocations.json"
        );
        let service = Arc::new(IdentityWrites::from_environment().unwrap());
        let db = Connection::open("/probe/bindings.sqlite").unwrap();
        let (discord,email,issuer,subject,id):(String,String,String,String,String)=db.query_row("SELECT b.discord_id,b.google_email,p.issuer,p.external_subject,p.id FROM binding b JOIN stable_principal p ON p.discord_id=b.discord_id AND p.storage_alias=b.google_email WHERE b.reattest_by>? AND p.issuer IS NOT NULL AND p.external_subject IS NOT NULL LIMIT 1",[jsonwebtoken::get_current_timestamp()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        db.execute("DELETE FROM nonce WHERE discord_id=?", [&discord])
            .unwrap();
        let now = jsonwebtoken::get_current_timestamp();
        let claims = json!({"email":email,"iss":issuer,"sub":subject,"iat":now,"exp":now+300});
        let uri: Uri = "/link".parse().unwrap();
        let mut form_headers = HeaderMap::new();
        form_headers.insert(
            "content-type",
            axum::http::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        form_headers.insert("origin", service.public_url.parse().unwrap());
        let mut internal = HeaderMap::new();
        internal.insert(
            "authorization",
            format!(
                "Bearer {}",
                service
                    .internal
                    .value()
                    .expect("static internal credential")
            )
            .parse()
            .unwrap(),
        );
        let body = json!({"discord_id":discord,"discord_tag":"<script>not-markup</script>"})
            .to_string()
            .into_bytes();
        let response = service
            .clone()
            .respond(
                Method::POST,
                HeaderMap::new(),
                "/nonces".parse().unwrap(),
                body.clone(),
                Arc::new(tokio::sync::Semaphore::new(1))
                    .try_acquire_owned()
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let mint = || async {
            let response = service
                .clone()
                .respond(
                    Method::POST,
                    internal.clone(),
                    "/nonces".parse().unwrap(),
                    body.clone(),
                    Arc::new(tokio::sync::Semaphore::new(1))
                        .try_acquire_owned()
                        .unwrap(),
                )
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            let data: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap())
                    .unwrap();
            data["url"]
                .as_str()
                .unwrap()
                .split("?t=")
                .nth(1)
                .unwrap()
                .to_owned()
        };
        let token = mint().await;
        let form = |token: &str, csrf: &str| {
            serde_urlencoded::to_string([("t", token), ("csrf", csrf)])
                .unwrap()
                .into_bytes()
        };
        assert!(
            service
                .link(
                    Method::POST,
                    form_headers.clone(),
                    uri.clone(),
                    form(&token, "invalid"),
                    claims.clone()
                )
                .is_err()
        );
        let consumed: Option<u64> = db
            .query_row(
                "SELECT consumed_at FROM nonce WHERE token_sha256=?",
                [hash(&token)],
                |r| r.get(0),
            )
            .unwrap();
        assert!(consumed.is_none());
        let mut mismatch = claims.clone();
        mismatch["sub"] = format!("{}-mismatch", subject).into();
        assert!(
            service
                .link(
                    Method::POST,
                    form_headers.clone(),
                    uri.clone(),
                    form(&token, &service.csrf(&token, &email)),
                    mismatch
                )
                .is_err()
        );
        let consumed: Option<u64> = db
            .query_row(
                "SELECT consumed_at FROM nonce WHERE token_sha256=?",
                [hash(&token)],
                |r| r.get(0),
            )
            .unwrap();
        assert!(consumed.is_some());
        let pinned: String = db
            .query_row(
                "SELECT external_subject FROM stable_principal WHERE id=?",
                [&id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(pinned == subject, "refusal must not change stable identity");
        let token = mint().await;
        let response = service
            .link(
                Method::GET,
                HeaderMap::new(),
                format!("/link?t={token}").parse().unwrap(),
                vec![],
                claims.clone(),
            )
            .unwrap();
        let html = String::from_utf8(
            to_bytes(response.into_body(), 65536)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("&lt;script&gt;") && !html.contains("<script>"));
        let csrf = service.csrf(&token, &email);
        let response = service
            .link(
                Method::POST,
                form_headers.clone(),
                uri.clone(),
                form(&token, &csrf),
                claims.clone(),
            )
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let fingerprint = || {
            db.query_row(
                "SELECT linked_at,reattest_by FROM binding WHERE discord_id=?",
                [&discord],
                |r| Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?)),
            )
            .unwrap()
        };
        let before = fingerprint();
        assert!(
            service
                .link(
                    Method::POST,
                    form_headers.clone(),
                    uri.clone(),
                    form(&token, &csrf),
                    claims.clone()
                )
                .is_ok()
        );
        assert_eq!(
            before,
            fingerprint(),
            "receipt replay must not renew binding"
        );
        let token = mint().await;
        db.execute(
            "UPDATE nonce SET expires_at=0 WHERE token_sha256=?",
            [hash(&token)],
        )
        .unwrap();
        assert!(
            service
                .link(
                    Method::POST,
                    form_headers,
                    uri,
                    form(&token, &service.csrf(&token, &email)),
                    claims
                )
                .is_err()
        );
        let pinned: String = db
            .query_row(
                "SELECT id FROM stable_principal WHERE storage_alias=?",
                [&email],
                |r| r.get(0),
            )
            .unwrap();
        assert!(pinned == id);
        assert_eq!(
            db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        println!(
            "actual-table copy: service credential refusal, CSRF non-consumption, consumed refused nonce with identity rollback, HTML escaping, atomic relink, stable ID preservation, idempotent receipt and expired nonce refusal passed; external JWT verification requires browser replay"
        );
    }
}
