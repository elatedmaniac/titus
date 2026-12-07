//! Access-bound Google consent, encrypted refresh storage and browser task grants.
use crate::{
    Error, Result,
    browser_identity::BrowserIdentity,
    identity_api::{IdentityApi, current, live},
    identity_signing::now_ns,
    identity_writes::{escape, hash, page, secured},
};
use axum::{
    Json,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
const ISSUER: &str = "https://accounts.google.com";
const AUTHORIZATION: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN: &str = "https://oauth2.googleapis.com/token";
const JWKS: &str = "https://www.googleapis.com/oauth2/v3/certs";
struct Cache {
    keys: Option<jsonwebtoken::jwk::JwkSet>,
    expires: Instant,
    retry: Instant,
}
/// The Google OAuth client this deployment was given; absent, Google consent is off.
fn client_file() -> PathBuf {
    PathBuf::from(
        std::env::var("LINK_BROKER_GOOGLE_CLIENT_FILE")
            .unwrap_or_else(|_| "/run/google-oauth/client.json".into()),
    )
}
/// The graph resource Google consent grants access for; empty when this deployment has none.
fn graph_resource() -> String {
    std::env::var("LINK_BROKER_GRAPH_RESOURCE").unwrap_or_default()
}
/// Whether Google consent can be offered: there is a resource to consent for and a client to
/// consent with. `bound` refuses every consent route without the resource, so anything that
/// links to those routes asks here first.
fn offers(resource: &str, client: &std::path::Path) -> bool {
    !resource.is_empty() && client.is_file()
}
pub(crate) fn offered() -> bool {
    offers(&graph_resource(), &client_file())
}
pub(crate) struct Google {
    browser: BrowserIdentity,
    client: reqwest::Client,
    keys: Mutex<Cache>,
    refresh: Mutex<()>,
    origin: String,
    client_file: PathBuf,
    key_file: PathBuf,
}
struct Bound {
    principal: String,
    discord: String,
    expires: u64,
    issued: u64,
}
fn random() -> Result<String> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
fn parameter<'a>(data: &'a Value, key: &str, max: usize) -> Result<&'a str> {
    data[key]
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= max)
        .ok_or(Error::Invalid)
}
fn form(bytes: &[u8]) -> Result<Value> {
    let pairs: Vec<(String, String)> =
        serde_urlencoded::from_bytes(bytes).map_err(|_| Error::Invalid)?;
    let mut map = serde_json::Map::new();
    if pairs.len() > 12 {
        return Err(Error::Invalid);
    }
    for (k, v) in pairs {
        if map.insert(k, v.into()).is_some() {
            return Err(Error::Invalid);
        }
    }
    Ok(Value::Object(map))
}
fn csrf(secret: &str, principal: &str, nonce: &str) -> String {
    let binding = hash(&format!("broker-grant\0{principal}\0{nonce}"));
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::sign(&key, format!("{binding}|{principal}").as_bytes())
        .as_ref()
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect()
}
impl Google {
    pub(crate) fn open() -> Result<Self> {
        let origin = std::env::var("LINK_PUBLIC_URL")
            .map_err(|_| Error::Unavailable)?
            .trim_end_matches('/')
            .to_string();
        let url = reqwest::Url::parse(&origin).map_err(|_| Error::Unavailable)?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            browser: BrowserIdentity::from_environment()?,
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(6))
                .build()
                .map_err(|_| Error::Unavailable)?,
            keys: Mutex::new(Cache {
                keys: None,
                expires: Instant::now(),
                retry: Instant::now(),
            }),
            refresh: Mutex::new(()),
            origin,
            client_file: client_file(),
            key_file: PathBuf::from(
                std::env::var("LINK_BROKER_GOOGLE_TOKEN_KEY_FILE")
                    .unwrap_or_else(|_| "/run/google-oauth/token-key".into()),
            ),
        })
    }
    pub(crate) fn matches(path: &str) -> bool {
        matches!(
            path,
            "/broker-grants/context"
                | "/broker-grants"
                | "/broker-google"
                | "/broker-google/start"
                | "/broker-google/callback"
                | "/broker-google/disconnect"
                | "/internal/broker-session"
        )
    }
    fn config(&self) -> Result<Value> {
        let bytes = std::fs::read(&self.client_file).map_err(|_| Error::Unavailable)?;
        if bytes.len() > 8192 {
            return Err(Error::Unavailable);
        }
        let value = broker_authn::strict::parse(&bytes).map_err(|_| Error::Unavailable)?;
        if value.as_object().is_none_or(|v| v.len() != 2)
            || !parameter(&value, "client_id", 4095)?.ends_with(".apps.googleusercontent.com")
        {
            return Err(Error::Unavailable);
        }
        parameter(&value, "client_secret", 4095)?;
        Ok(value)
    }
    fn seal(&self, principal: &str, value: &Value) -> Result<String> {
        let mut raw = std::fs::read(&self.key_file).map_err(|_| Error::Unavailable)?;
        let key =
            aead::UnboundKey::new(&aead::AES_256_GCM, &raw).map_err(|_| Error::Unavailable)?;
        raw.fill(0);
        let key = aead::LessSafeKey::new(key);
        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Unavailable)?;
        let mut data = serde_json::to_vec(value).map_err(|_| Error::Invalid)?;
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(format!("broker-google:{principal}").as_bytes()),
            &mut data,
        )
        .map_err(|_| Error::Unavailable)?;
        let mut output = nonce.to_vec();
        output.extend(data);
        Ok(URL_SAFE.encode(output))
    }
    fn unseal(&self, principal: &str, payload: &str) -> Result<Value> {
        if payload.len() > 65536 {
            return Err(Error::Denied);
        }
        let raw = std::fs::read(&self.key_file).map_err(|_| Error::Unavailable)?;
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &raw).map_err(|_| Error::Unavailable)?,
        );
        let mut bytes = URL_SAFE.decode(payload).map_err(|_| Error::Denied)?;
        if bytes.len() < 28 {
            return Err(Error::Denied);
        }
        let nonce: [u8; 12] = bytes[..12].try_into().map_err(|_| Error::Denied)?;
        let clear = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(format!("broker-google:{principal}").as_bytes()),
                &mut bytes[12..],
            )
            .map_err(|_| Error::Denied)?;
        broker_authn::strict::parse(clear).map_err(|_| Error::Denied)
    }
    async fn json(&self, url: &str, data: Option<&Value>) -> Result<Value> {
        if ![TOKEN, JWKS].contains(&url) {
            return Err(Error::Invalid);
        }
        let request = if let Some(data) = data {
            self.client.post(url).form(data)
        } else {
            self.client.get(url)
        };
        let mut response = request.send().await.map_err(|_| Error::Unavailable)?;
        if response.status() != StatusCode::OK {
            return Err(Error::Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
            if bytes.len() + chunk.len() > 65536 {
                return Err(Error::Unavailable);
            }
            bytes.extend(chunk);
        }
        broker_authn::strict::parse(&bytes).map_err(|_| Error::Unavailable)
    }
    async fn verify(&self, token: &str, client: &str, nonce: Option<&str>) -> Result<Value> {
        if token.len() > 8192 {
            return Err(Error::Denied);
        }
        let parts: Vec<_> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(Error::Denied);
        }
        for value in &parts[..2] {
            broker_authn::strict::parse(&URL_SAFE_NO_PAD.decode(value).map_err(|_| Error::Denied)?)
                .map_err(|_| Error::Denied)?;
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| Error::Denied)?;
        let raw = broker_authn::strict::parse(
            &URL_SAFE_NO_PAD
                .decode(parts[0])
                .map_err(|_| Error::Denied)?,
        )
        .map_err(|_| Error::Denied)?;
        if header.alg != jsonwebtoken::Algorithm::RS256
            || header.typ.as_deref() != Some("JWT")
            || raw.as_object().is_none_or(|m| {
                m.keys()
                    .any(|k| !["alg", "typ", "kid"].contains(&k.as_str()))
            })
        {
            return Err(Error::Denied);
        }
        let kid = header
            .kid
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .ok_or(Error::Denied)?;
        let key = {
            let mut cache = self.keys.lock().await;
            let known = cache.keys.as_ref().is_some_and(|k| k.find(&kid).is_some());
            if cache.expires <= Instant::now() || !known {
                if cache.retry > Instant::now() {
                    return Err(Error::Denied);
                }
                cache.retry = Instant::now() + Duration::from_secs(5);
                let keys: jsonwebtoken::jwk::JwkSet =
                    serde_json::from_value(self.json(JWKS, None).await?)
                        .map_err(|_| Error::Unavailable)?;
                if keys.keys.is_empty() || keys.keys.len() > 32 {
                    return Err(Error::Unavailable);
                }
                let mut distinct = std::collections::HashSet::new();
                if keys.keys.iter().any(|k| {
                    k.common
                        .key_id
                        .as_ref()
                        .is_none_or(|id| !distinct.insert(id.clone()))
                }) {
                    return Err(Error::Unavailable);
                }
                cache.keys = Some(keys);
                cache.expires = Instant::now() + Duration::from_secs(60);
            }
            let key = cache
                .keys
                .as_ref()
                .and_then(|s| s.find(&kid))
                .ok_or(Error::Denied)?;
            jsonwebtoken::DecodingKey::from_jwk(key).map_err(|_| Error::Denied)?
        };
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[client]);
        validation.set_required_spec_claims(&["iss", "sub", "aud", "iat", "exp"]);
        let claims = jsonwebtoken::decode::<Value>(token, &key, &validation)
            .map_err(|_| Error::Denied)?
            .claims;
        let iat = claims["iat"].as_u64().ok_or(Error::Denied)?;
        let exp = claims["exp"].as_u64().ok_or(Error::Denied)?;
        if claims["aud"] != client
            || claims.get("azp").is_some_and(|v| v != client)
            || iat > jsonwebtoken::get_current_timestamp()
            || exp <= iat
            || exp - iat > 3900
            || claims["sub"]
                .as_str()
                .is_none_or(|s| s.is_empty() || s.len() > 255 || s.chars().any(char::is_control))
            || nonce.is_some_and(|n| claims["nonce"] != n)
        {
            return Err(Error::Denied);
        }
        Ok(claims)
    }
    async fn bound(&self, api: &IdentityApi, headers: &HeaderMap) -> Result<Bound> {
        if graph_resource().is_empty() {
            return Err(Error::Unavailable);
        }
        let claims = self.browser.verify(headers).await?;
        let db = api.database.lock()?;
        let (principal, discord): (String, String) = db
            .query_row(
                "SELECT id,discord_id FROM stable_principal WHERE issuer=? AND external_subject=?",
                params![
                    claims["iss"].as_str().ok_or(Error::Denied)?,
                    claims["sub"].as_str().ok_or(Error::Denied)?
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(Error::Denied)?;
        let bound = Bound {
            principal,
            discord,
            expires: claims["exp"].as_u64().ok_or(Error::Denied)?,
            issued: claims["iat"]
                .as_u64()
                .ok_or(Error::Denied)?
                .checked_mul(1_000_000_000)
                .ok_or(Error::Denied)?,
        };
        Self::stable_current(api, &db, &bound)?;
        Ok(bound)
    }
    fn stable_current(api: &IdentityApi, db: &rusqlite::Connection, b: &Bound) -> Result<()> {
        if b.expires <= jsonwebtoken::get_current_timestamp()
            || !crate::identity_writes::present(
                db,
                "SELECT 1 FROM identity_migration WHERE singleton=1",
                [],
            )?
        {
            return Err(Error::Denied);
        }
        let alias: String = db
            .query_row(
                "SELECT storage_alias FROM stable_principal WHERE id=? AND discord_id=?",
                params![b.principal, b.discord],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::Denied)?;
        current(db, &[&alias, &b.principal], b.issued)?;
        crate::task_auth::require_current(&api.revocations, &[&alias, &b.principal], b.issued)
    }
    fn current(api: &IdentityApi, db: &rusqlite::Connection, b: &Bound) -> Result<()> {
        let person = live(db, &b.discord)?;
        if person.principal != b.principal || b.expires <= jsonwebtoken::get_current_timestamp() {
            return Err(Error::Denied);
        }
        current(db, &[&person.alias, &person.principal], b.issued)?;
        crate::task_auth::require_current(
            &api.revocations,
            &[&person.alias, &person.principal],
            b.issued,
        )
    }
    fn browser_check(
        &self,
        _api: &IdentityApi,
        headers: &HeaderMap,
        b: &Bound,
        data: &Value,
        google: bool,
    ) -> Result<()> {
        if headers.get_all("origin").iter().count() != 1
            || headers["origin"].as_bytes() != self.origin.as_bytes()
        {
            return Err(Error::Denied);
        }
        let nonce = parameter(data, "nonce", 80)?;
        let (at, random) = nonce.split_once('.').ok_or(Error::Denied)?;
        let at: u64 = at.parse().map_err(|_| Error::Denied)?;
        let now = jsonwebtoken::get_current_timestamp();
        if at > now
            || now - at > 300
            || random.len() != 32
            || !random.bytes().all(|v| v.is_ascii_hexdigit())
        {
            return Err(Error::Denied);
        }
        let supplied = parameter(data, "csrf", 64)?;
        let expected = csrf(
            crate::workload::csrf_key(),
            &b.principal,
            &if google {
                format!("google:{nonce}")
            } else {
                nonce.to_string()
            },
        );
        if Sha256::digest(supplied) != Sha256::digest(expected) {
            return Err(Error::Denied);
        }
        Ok(())
    }
    fn issue(api: &IdentityApi, b: &Bound, task: Option<&str>) -> Result<Value> {
        let mut db = api.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::current(api, &tx, b)?;
        let value=api.bundle(&tx,&serde_json::to_vec(&json!({"discord_id":b.discord,"task_id":task,"capabilities":["broker.graph.read"]})).map_err(|_|Error::Invalid)?,Some(b.expires))?;
        tx.commit()?;
        Ok(value)
    }
    async fn session(&self, api: &IdentityApi, headers: &HeaderMap, bytes: &[u8]) -> Result<Value> {
        api.internal_caller(headers)?;
        let req = broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
        if req.as_object().is_none_or(|v| {
            v.keys()
                .any(|k| !["discord_id", "task_id"].contains(&k.as_str()))
        }) {
            return Err(Error::Invalid);
        }
        let id = parameter(&req, "discord_id", 32)?;
        let _refresh = self.refresh.lock().await;
        let mut bundle = {
            let mut db = api.database.lock()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let value=api.bundle(&tx,&serde_json::to_vec(&json!({"discord_id":id,"task_id":req["task_id"],"capabilities":["broker.graph.read"]})).map_err(|_|Error::Invalid)?,None)?;
            tx.commit()?;
            value
        };
        let principal = parameter(&bundle, "principal_id", 64)?.to_string();
        let (subject, connected, generation, payload) = {
            let db = api.database.lock()?;
            db.query_row("SELECT google_subject,connected_ns,generation,payload FROM broker_google_session WHERE principal=?",[&principal],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u64>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))).optional()?.ok_or(Error::Denied)?
        };
        crate::task_auth::require_current(&api.revocations, &[&principal], connected)?;
        {
            let db = api.database.lock()?;
            current(&db, &[&principal], connected)?;
        }
        let mut saved = self.unseal(&principal, &payload)?;
        let config = self.config()?;
        let client = parameter(&config, "client_id", 4095)?;
        if saved["client_id"] != client {
            return Err(Error::Denied);
        }
        let mut identity = parameter(&saved, "id_token", 8192)?.to_string();
        let mut claims = self.verify(&identity, client, None).await.ok();
        let mut refresh = claims.as_ref().is_none_or(|v| {
            v["exp"].as_u64().unwrap_or(0) <= jsonwebtoken::get_current_timestamp() + 60
        });
        if let Some(claims) = &claims {
            let db = api.database.lock()?;
            let person = live(&db, id)?;
            let issued = claims["iat"]
                .as_u64()
                .ok_or(Error::Denied)?
                .checked_mul(1_000_000_000)
                .ok_or(Error::Denied)?;
            for value in [&person.alias, &principal] {
                if crate::identity_writes::present(
                    &db,
                    "SELECT 1 FROM job_revocation WHERE subject=? AND cutoff_ns>=?",
                    params![hash(value), issued],
                )? {
                    refresh = true;
                }
            }
        }
        if refresh {
            let mut data = config.clone();
            data["grant_type"] = "refresh_token".into();
            data["refresh_token"] = parameter(&saved, "refresh_token", 8192)?.into();
            let result = self.json(TOKEN, Some(&data)).await?;
            identity = parameter(&result, "id_token", 8192)?.to_string();
            let verified = self.verify(&identity, client, None).await?;
            if verified["sub"] != subject {
                return Err(Error::Denied);
            }
            saved["id_token"] = identity.clone().into();
            if let Some(replacement) = result.get("refresh_token") {
                let replacement = replacement
                    .as_str()
                    .filter(|v| !v.is_empty() && v.len() <= 8192)
                    .ok_or(Error::Denied)?;
                saved["refresh_token"] = replacement.into();
            }
            claims = Some(verified);
        }
        let claims = claims.ok_or(Error::Denied)?;
        if claims["sub"] != subject {
            return Err(Error::Denied);
        }
        let mut db = api.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        current(&tx, &[&principal], connected)?;
        let task = parameter(&bundle, "task_id", 64)?.to_string();
        bundle = api.bundle(
            &tx,
            &serde_json::to_vec(
                &json!({"discord_id":id,"task_id":task,"capabilities":["broker.graph.read"]}),
            )
            .map_err(|_| Error::Invalid)?,
            Some(claims["exp"].as_u64().ok_or(Error::Denied)?),
        )?;
        if bundle["principal_id"] != principal
            || !crate::identity_writes::present(
                &tx,
                "SELECT 1 FROM broker_google_session WHERE principal=? AND generation=?",
                params![principal, generation],
            )?
        {
            return Err(Error::Denied);
        }
        if refresh
            && tx.execute(
                "UPDATE broker_google_session SET payload=? WHERE principal=? AND generation=?",
                params![self.seal(&principal, &saved)?, principal, generation],
            )? != 1
        {
            return Err(Error::Denied);
        }
        bundle["identity_token"] = identity.into();
        bundle["identity_expires_at"] = claims["exp"].clone();
        tx.commit()?;
        Ok(bundle)
    }
    async fn route(
        &self,
        api: &IdentityApi,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        bytes: &[u8],
    ) -> Result<Response> {
        if method == Method::POST && uri.path() == "/internal/broker-session" {
            return Ok(Json(self.session(api, headers, bytes).await?).into_response());
        }
        let bound = self.bound(api, headers).await?;
        match (method.as_str(), uri.path()) {
            ("GET", "/broker-grants/context") => {
                let nonce = format!(
                    "{}.{}",
                    jsonwebtoken::get_current_timestamp(),
                    uuid::Uuid::new_v4().simple()
                );
                Ok(
                    Json(json!({"nonce":nonce,"csrf":csrf(crate::workload::csrf_key(),&bound.principal,&nonce)}))
                        .into_response(),
                )
            }
            ("POST", "/broker-grants") => {
                let data = broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
                if data.as_object().is_none_or(|v| {
                    v.keys()
                        .any(|k| !["capability", "task_id", "nonce", "csrf"].contains(&k.as_str()))
                }) || data
                    .get("capability")
                    .is_some_and(|v| v != "broker.graph.read")
                {
                    return Err(Error::Invalid);
                }
                self.browser_check(api, headers, &bound, &data, false)?;
                Ok(Json(Self::issue(api, &bound, data["task_id"].as_str())?).into_response())
            }
            ("GET", "/broker-google") => {
                self.config()?;
                let nonce = format!(
                    "{}.{}",
                    jsonwebtoken::get_current_timestamp(),
                    uuid::Uuid::new_v4().simple()
                );
                let mac = csrf(
                    crate::workload::csrf_key(),
                    &bound.principal,
                    &format!("google:{nonce}"),
                );
                let connected = {
                    let db = api.database.lock()?;
                    crate::identity_writes::present(
                        &db,
                        "SELECT 1 FROM broker_google_session WHERE principal=?",
                        [&bound.principal],
                    )?
                };
                let fields = format!(
                    "<input type=\"hidden\" name=\"nonce\" value=\"{}\"><input type=\"hidden\" name=\"csrf\" value=\"{}\">",
                    escape(&nonce),
                    escape(&mac)
                );
                let mut body = format!(
                    "<p>Connect Google for the agent's approved graph requests.</p><form method=\"post\" action=\"/broker-google/start\">{fields}<button>Connect Google</button></form>"
                );
                if connected {
                    body.push_str(&format!("<p>A Google account is connected.</p><form method=\"post\" action=\"/broker-google/disconnect\">{fields}<button>Disconnect</button></form>"));
                }
                Ok(page("Google connection for graph access", &body))
            }
            ("POST", "/broker-google/start") => {
                let data = form(bytes)?;
                self.browser_check(api, headers, &bound, &data, true)?;
                Self::issue(api, &bound, None)?;
                let config = self.config()?;
                let state = random()?;
                let verifier = random()?;
                let nonce = random()?;
                let now = jsonwebtoken::get_current_timestamp();
                {
                    let mut db = api.database.lock()?;
                    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    Self::current(api, &tx, &bound)?;
                    tx.execute(
                        "DELETE FROM broker_google_flow WHERE expires<=? OR principal=?",
                        params![now, bound.principal],
                    )?;
                    if tx.query_row("SELECT count(*) FROM broker_google_flow", [], |r| {
                        r.get::<_, u64>(0)
                    })? >= 1024
                    {
                        return Err(Error::Busy);
                    }
                    tx.execute(
                        "INSERT INTO broker_google_flow VALUES (?,?,?,?)",
                        params![
                            hash(&state),
                            bound.principal,
                            bound.expires.min(now + 300),
                            self.seal(
                                &bound.principal,
                                &json!({"verifier":verifier,"nonce":nonce})
                            )?
                        ],
                    )?;
                    tx.commit()?;
                }
                let query = serde_urlencoded::to_string([
                    (
                        "client_id",
                        parameter(&config, "client_id", 4095)?.to_string(),
                    ),
                    (
                        "redirect_uri",
                        format!("{}/broker-google/callback", self.origin),
                    ),
                    ("response_type", "code".into()),
                    ("scope", "openid email".into()),
                    ("state", state),
                    ("nonce", nonce),
                    (
                        "code_challenge",
                        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
                    ),
                    ("code_challenge_method", "S256".into()),
                    ("access_type", "offline".into()),
                    ("prompt", "consent select_account".into()),
                ])
                .map_err(|_| Error::Invalid)?;
                let mut response = StatusCode::SEE_OTHER.into_response();
                response.headers_mut().insert(
                    "location",
                    format!("{AUTHORIZATION}?{query}")
                        .parse()
                        .map_err(|_| Error::Invalid)?,
                );
                Ok(response)
            }
            ("GET", "/broker-google/callback") => {
                let query = form(uri.query().unwrap_or("").as_bytes())?;
                let state = parameter(&query, "state", 128)?;
                if state.len() < 32 {
                    return Err(Error::Invalid);
                }
                let flow = {
                    let mut db = api.database.lock()?;
                    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    Self::current(api, &tx, &bound)?;
                    let row=tx.query_row("DELETE FROM broker_google_flow WHERE state_hash=? AND principal=? RETURNING expires,payload",params![hash(state),bound.principal],|r|Ok((r.get::<_,u64>(0)?,r.get::<_,String>(1)?))).optional()?;
                    tx.commit()?;
                    row.ok_or(Error::Denied)?
                };
                if flow.0 <= jsonwebtoken::get_current_timestamp()
                    || query.get("error").is_some_and(|v| v != "")
                {
                    return Err(Error::Denied);
                }
                let code = parameter(&query, "code", 4096)?;
                let flow = self.unseal(&bound.principal, &flow.1)?;
                let config = self.config()?;
                let mut data = config.clone();
                data["grant_type"] = "authorization_code".into();
                data["code"] = code.into();
                data["redirect_uri"] = format!("{}/broker-google/callback", self.origin).into();
                data["code_verifier"] = parameter(&flow, "verifier", 128)?.into();
                let response = self.json(TOKEN, Some(&data)).await?;
                let token = parameter(&response, "id_token", 8192)?;
                let claims = self
                    .verify(
                        token,
                        parameter(&config, "client_id", 4095)?,
                        Some(parameter(&flow, "nonce", 128)?),
                    )
                    .await?;
                let refresh = parameter(&response, "refresh_token", 8192)?;
                let mut db = api.database.lock()?;
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                Self::current(api, &tx, &bound)?;
                api.bundle(
                    &tx,
                    &serde_json::to_vec(
                        &json!({"discord_id":bound.discord,"capabilities":["broker.graph.read"]}),
                    )
                    .map_err(|_| Error::Invalid)?,
                    Some(bound.expires),
                )?;
                tx.execute("INSERT INTO broker_google_session VALUES (?,?,?,?,?) ON CONFLICT(principal) DO UPDATE SET google_subject=excluded.google_subject,connected_ns=excluded.connected_ns,generation=excluded.generation,payload=excluded.payload",params![bound.principal,claims["sub"].as_str().ok_or(Error::Denied)?,now_ns()?,uuid::Uuid::new_v4().simple().to_string(),self.seal(&bound.principal,&json!({"client_id":config["client_id"],"refresh_token":refresh,"id_token":token}))?]).map_err(|_|Error::Conflict)?;
                tx.commit()?;
                Ok(page(
                    "Google connected",
                    "<p>The research agent can use the approved graph queries for your linked account. You can return to Discord.</p>",
                ))
            }
            ("POST", "/broker-google/disconnect") => {
                let data = form(bytes)?;
                self.browser_check(api, headers, &bound, &data, true)?;
                let mut db = api.database.lock()?;
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                Self::stable_current(api, &tx, &bound)?;
                tx.execute(
                    "DELETE FROM broker_google_session WHERE principal=?",
                    [&bound.principal],
                )?;
                tx.execute(
                    "DELETE FROM broker_google_flow WHERE principal=?",
                    [&bound.principal],
                )?;
                tx.commit()?;
                Ok(page(
                    "Google disconnected",
                    "<p>The agent can no longer use this Google connection for graph access.</p>",
                ))
            }
            _ => Err(Error::Invalid),
        }
    }
    pub(crate) async fn respond(
        api: Arc<IdentityApi>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        bytes: Vec<u8>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Response {
        let task = tokio::spawn(async move {
            let _permit = permit;
            api.google
                .route(&api, &method, &uri, &headers, &bytes)
                .await
        });
        let response = match task.await {
            Ok(Ok(response)) => response,
            result => {
                let status = match result {
                    Ok(Err(Error::Denied)) => StatusCode::FORBIDDEN,
                    Ok(Err(Error::Invalid)) => StatusCode::BAD_REQUEST,
                    Ok(Err(Error::Conflict)) => StatusCode::CONFLICT,
                    Ok(Err(Error::Busy)) => StatusCode::TOO_MANY_REQUESTS,
                    _ => StatusCode::SERVICE_UNAVAILABLE,
                };
                (
                    status,
                    Json(json!({"detail":"Google identity request refused"})),
                )
                    .into_response()
            }
        };
        secured(response)
    }
}

#[cfg(test)]
mod tests {
    use super::offers;

    #[test]
    fn consent_is_offered_only_with_both_a_resource_and_a_client() {
        // Any file that exists stands in for the client: its content is `config`'s concern.
        let client = std::env::current_exe().unwrap();
        assert!(
            !offers("resource", &client.join("absent")),
            "no client file"
        );
        assert!(offers("resource", &client));
        // The state that put a button on the onboarding page which the route then refused.
        assert!(!offers("", &client), "a client but nothing to consent for");
    }
}
