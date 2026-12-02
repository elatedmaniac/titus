//! Bring-your-own API keys: a person's third-party credentials, sealed per principal in
//! the identity store and put into the bot's outgoing requests here.
//!
//! No route returns a stored key. The bot describes the request it wants sent, with a
//! placeholder where the key belongs, to `/internal/credentials/send` with the person's
//! verified email (the identity both Discord and the session API establish); this service
//! puts the key in, sends the request to a host the key is bound to and returns the answer
//! (`credential_egress` holds the rules). The email resolves through the live binding
//! (`identity_api::acting_person`): unlinked, banned, privacy-blocked or offboarding people
//! have no credentials. Rows are keyed to `stable_principal` and
//! cascade with it, so offboarding removes them without a second code path. The audit
//! log records `credential.set` and `credential.clear` with the provider name only; each
//! request sent under a key is counted in `/control-plane/metrics`
//! (`control_plane_credential_opens_total`).
use crate::{
    Error, Result, credential_egress,
    identity_api::{IdentityApi, Person, acting_person, current},
    identity_signing::now_ns,
    identity_writes::{audit, secured},
};
use axum::{
    Json,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

/// Providers a person may register a key for: the longest value accepted and the only hosts
/// the key is ever sent to. Mirrored by `discord-bot/app/user_credentials.py::PROVIDERS`; a
/// YAML source is `source:<id>`, bound to the hosts given when its key is stored.
pub const PROVIDERS: &[(&str, usize, &[&str])] = &[
    ("serpapi", 128, &["serpapi.com"]),
    ("quiverquant", 128, &["api.quiverquant.com"]),
    ("tavily", 128, &["api.tavily.com"]),
    ("fred", 64, &["api.stlouisfed.org"]),
    ("congress", 64, &["api.congress.gov"]),
    ("fec", 64, &["api.open.fec.gov"]),
    ("lda", 128, &["lda.gov"]),
];
const SOURCE_VALUE_MAX: usize = 256;
const SOURCE_HOSTS_MAX: usize = 8;
/// Requests in flight under a person's key; the next one waits.
static SENDS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
static OPENS: [AtomicU64; PROVIDERS.len() + 1] = [const { AtomicU64::new(0) }; PROVIDERS.len() + 1];

/// `(label, count)` of credential opens per provider, for the metrics page.
pub fn open_counts() -> Vec<(&'static str, u64)> {
    let mut out: Vec<_> = PROVIDERS
        .iter()
        .zip(OPENS.iter())
        .map(|((name, _, _), count)| (*name, count.load(Relaxed)))
        .collect();
    out.push(("source", OPENS[PROVIDERS.len()].load(Relaxed)));
    out
}

/// The provider's value limit, or `Invalid` for a name outside the allowlist.
pub fn provider_limit(name: &str) -> Result<usize> {
    if let Some((_, max, _)) = PROVIDERS.iter().find(|(n, _, _)| *n == name) {
        return Ok(*max);
    }
    let id = name.strip_prefix("source:").ok_or(Error::Invalid)?;
    let ok = (2..=31).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(SOURCE_VALUE_MAX)
    } else {
        Err(Error::Invalid)
    }
}

fn count_open(name: &str) {
    let index = PROVIDERS
        .iter()
        .position(|(n, _, _)| *n == name)
        .unwrap_or(PROVIDERS.len());
    OPENS[index].fetch_add(1, Relaxed);
}

fn parameter<'a>(data: &'a Value, key: &str, max: usize) -> Result<&'a str> {
    data[key]
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= max)
        .ok_or(Error::Invalid)
}

/// A key is one line of printable ASCII with no spaces: every supported provider issues
/// such tokens, and anything else is a paste mistake rather than a credential.
fn value_shape(value: &str, max: usize) -> Result<()> {
    if value.len() > max || value.len() < 8 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(crate) struct Credentials {
    key_file: PathBuf,
}
impl Credentials {
    pub(crate) fn open() -> Self {
        Self {
            key_file: PathBuf::from(
                std::env::var("LINK_CREDENTIAL_KEY_FILE")
                    .unwrap_or_else(|_| "/run/credentials/key".into()),
            ),
        }
    }
    #[cfg(test)]
    fn at(key_file: PathBuf) -> Self {
        Self { key_file }
    }
    pub(crate) fn matches(path: &str) -> bool {
        matches!(
            path,
            "/internal/credentials" | "/internal/credentials/send" | "/internal/person"
        )
    }
    fn key(&self) -> Result<aead::LessSafeKey> {
        let mut raw = std::fs::read(&self.key_file).map_err(|_| Error::Unavailable)?;
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &raw).map_err(|_| Error::Unavailable);
        raw.fill(0);
        Ok(aead::LessSafeKey::new(key?))
    }
    fn seal(&self, principal: &str, name: &str, value: &str) -> Result<String> {
        let key = self.key()?;
        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Unavailable)?;
        let mut data = value.as_bytes().to_vec();
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(format!("credential:{principal}:{name}").as_bytes()),
            &mut data,
        )
        .map_err(|_| Error::Unavailable)?;
        let mut output = nonce.to_vec();
        output.extend(data);
        Ok(URL_SAFE.encode(output))
    }
    fn unseal(&self, principal: &str, name: &str, payload: &str) -> Result<String> {
        if payload.len() > 4096 {
            return Err(Error::Denied);
        }
        let key = self.key()?;
        let mut bytes = URL_SAFE.decode(payload).map_err(|_| Error::Denied)?;
        if bytes.len() < 28 {
            return Err(Error::Denied);
        }
        let nonce: [u8; 12] = bytes[..12].try_into().map_err(|_| Error::Denied)?;
        let clear = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(format!("credential:{principal}:{name}").as_bytes()),
                &mut bytes[12..],
            )
            .map_err(|_| Error::Denied)?;
        String::from_utf8(clear.to_vec()).map_err(|_| Error::Denied)
    }

    /// The request body: `{"email", "name"?, "value"?}` with no other keys.
    fn request(bytes: &[u8], allowed: &[&str]) -> Result<Value> {
        let req = broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
        if req
            .as_object()
            .is_none_or(|v| v.keys().any(|k| !allowed.contains(&k.as_str())))
        {
            return Err(Error::Invalid);
        }
        Ok(req)
    }

    /// The live person behind a verified email, with their Discord id for the audit row.
    fn person(db: &rusqlite::Connection, req: &Value) -> Result<(String, Person)> {
        let email = parameter(req, "email", 254)?.trim().to_lowercase();
        if !email.contains('@') {
            return Err(Error::Invalid);
        }
        acting_person(db, &email)
    }

    /// The hosts a key is stored with: none for a listed provider (its hosts are fixed
    /// above), one to eight DNS names for a YAML source.
    fn bound_hosts(name: &str, req: &Value) -> Result<Option<String>> {
        let listed = PROVIDERS.iter().any(|(n, _, _)| *n == name);
        match &req["hosts"] {
            Value::Null if listed => Ok(None),
            Value::Array(hosts) if !listed && (1..=SOURCE_HOSTS_MAX).contains(&hosts.len()) => {
                let hosts = hosts
                    .iter()
                    .map(|h| h.as_str().filter(|h| credential_egress::host_name(h)))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(Error::Invalid)?;
                Ok(Some(json!(hosts).to_string()))
            }
            _ => Err(Error::Invalid),
        }
    }

    /// Store one key. `{"email","name","value"}` (and `"hosts"` for a YAML source) ->
    /// `{"name","created_ns"}`.
    fn set(&self, api: &IdentityApi, req: &Value) -> Result<Value> {
        let name = parameter(req, "name", 64)?;
        let value = parameter(req, "value", 4096)?;
        value_shape(value, provider_limit(name)?)?;
        let hosts = Self::bound_hosts(name, req)?;
        let mut db = api.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, person) = Self::person(&tx, req)?;
        let created = now_ns()?;
        let payload = self.seal(&person.principal, name, value)?;
        tx.execute(
            "INSERT INTO principal_credential(principal,name,payload,created_ns,verified_ns,status,hosts) VALUES (?,?,?,?,NULL,'stored',?) \
             ON CONFLICT(principal,name) DO UPDATE SET payload=excluded.payload, created_ns=excluded.created_ns, verified_ns=NULL, status='stored', hosts=excluded.hosts",
            params![person.principal, name, payload, created, hosts],
        )?;
        audit(
            &tx,
            &id,
            Some(&person.alias),
            "credential.set",
            Some(name),
            "",
        )?;
        tx.commit()?;
        Ok(json!({"name": name, "created_ns": created}))
    }

    /// Record what the provider said about a stored key. `{"email","name","status"}` with
    /// `status` `verified` (a probe passed; sets `verified_ns`) or `invalid` (refused on use).
    fn status(&self, api: &IdentityApi, req: &Value) -> Result<Value> {
        let name = parameter(req, "name", 64)?;
        provider_limit(name)?;
        let status = parameter(req, "status", 16)?;
        if !["verified", "invalid"].contains(&status) {
            return Err(Error::Invalid);
        }
        let db = api.database.lock()?;
        let (_id, person) = Self::person(&db, req)?;
        let now = now_ns()?;
        let changed = if status == "verified" {
            db.execute(
                "UPDATE principal_credential SET status='verified', verified_ns=? WHERE principal=? AND name=?",
                params![now, person.principal, name],
            )?
        } else {
            db.execute(
                "UPDATE principal_credential SET status='invalid' WHERE principal=? AND name=?",
                params![person.principal, name],
            )?
        };
        if changed == 0 {
            return Err(Error::Missing);
        }
        Ok(json!({"name": name, "status": status, "verified_ns": now}))
    }

    /// Remove one key or, with `name` `"*"`, all of them. -> `{"removed": n}`.
    fn clear(&self, api: &IdentityApi, req: &Value) -> Result<Value> {
        let name = parameter(req, "name", 64)?;
        if name != "*" {
            provider_limit(name)?;
        }
        let mut db = api.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, person) = Self::person(&tx, req)?;
        let removed = if name == "*" {
            tx.execute(
                "DELETE FROM principal_credential WHERE principal=?",
                [&person.principal],
            )?
        } else {
            tx.execute(
                "DELETE FROM principal_credential WHERE principal=? AND name=?",
                params![person.principal, name],
            )?
        };
        if removed > 0 {
            audit(
                &tx,
                &id,
                Some(&person.alias),
                "credential.clear",
                Some(name),
                "",
            )?;
        }
        tx.commit()?;
        Ok(json!({"removed": removed}))
    }

    /// Names on file, never values. `{"email"}` ->
    /// `{"credentials":[{name,created_ns,verified_ns,status,hosts}]}`; `hosts` is null for a
    /// listed provider and for a source key stored before keys were bound to hosts.
    fn list(&self, api: &IdentityApi, req: &Value) -> Result<Value> {
        let db = api.database.lock()?;
        let (_id, person) = Self::person(&db, req)?;
        let mut stmt = db.prepare(
            "SELECT name,created_ns,verified_ns,status,hosts FROM principal_credential WHERE principal=? ORDER BY name",
        )?;
        let rows = stmt
            .query_map([&person.principal], |r| {
                Ok(json!({
                    "name": r.get::<_, String>(0)?,
                    "created_ns": r.get::<_, u64>(1)?,
                    "verified_ns": r.get::<_, Option<u64>>(2)?,
                    "status": r.get::<_, String>(3)?,
                    "hosts": r.get::<_, Option<String>>(4)?
                        .and_then(|h| serde_json::from_str::<Value>(&h).ok()),
                }))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(json!({"credentials": rows}))
    }

    /// The key and the hosts it may be sent to, for one request leaving this service; never
    /// returned to a caller. `Missing` when nothing is on file, `Denied` when the person or
    /// the row is no longer current, `Conflict` for a source key stored before keys were
    /// bound to hosts (the person stores it again).
    fn opened(&self, api: &IdentityApi, req: &Value) -> Result<(String, Vec<String>)> {
        let name = parameter(req, "name", 64)?;
        provider_limit(name)?;
        let (principal, created, payload, bound) = {
            let db = api.database.lock()?;
            let (_id, person) = Self::person(&db, req)?;
            let row = db
                .query_row(
                    "SELECT created_ns,payload,hosts FROM principal_credential WHERE principal=? AND name=?",
                    params![person.principal, name],
                    |r| {
                        Ok((
                            r.get::<_, u64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .optional()?
                .ok_or(Error::Missing)?;
            current(&db, &[&person.principal], row.0)?;
            (person.principal, row.0, row.1, row.2)
        };
        crate::task_auth::require_current(&api.revocations, &[&principal], created)?;
        let hosts = match PROVIDERS.iter().find(|(n, _, _)| *n == name) {
            Some((_, _, hosts)) => hosts.iter().map(|h| (*h).to_owned()).collect(),
            None => serde_json::from_str::<Vec<String>>(&bound.ok_or(Error::Conflict)?)
                .map_err(|_| Error::Conflict)?,
        };
        let value = self.unseal(&principal, name, &payload)?;
        count_open(name);
        Ok((value, hosts))
    }

    /// Who is asking, whose key, and the request with the key in place.
    fn outbound(
        &self,
        api: &IdentityApi,
        headers: &HeaderMap,
        bytes: &[u8],
    ) -> Result<(credential_egress::Outbound, String)> {
        api.internal_caller(headers)?;
        let req = Self::request(
            bytes,
            &[
                "email",
                "name",
                "placeholder",
                "method",
                "url",
                "headers",
                "body",
                "timeout",
                "max_bytes",
            ],
        )?;
        let (key, hosts) = self.opened(api, &req)?;
        Ok((credential_egress::plan(&req, &key, &hosts)?, key))
    }

    /// `POST /internal/credentials/send`: send the described request under the person's key
    /// and return what the provider answered: its status in `x-upstream-status`, its
    /// content type and `retry-after`, and its body with any echo of the key replaced.
    /// Nothing is followed, proxied or sent to an address that is not public.
    async fn send(
        api: Arc<IdentityApi>,
        headers: HeaderMap,
        bytes: Vec<u8>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> std::result::Result<Response, (StatusCode, &'static str)> {
        let planned = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            api.credentials.outbound(&api, &headers, &bytes)
        })
        .await;
        let (out, key) = match planned {
            Ok(Ok(planned)) => planned,
            Ok(Err(Error::Denied)) => return Err((StatusCode::FORBIDDEN, "refused")),
            Ok(Err(Error::Invalid)) => return Err((StatusCode::BAD_REQUEST, "invalid request")),
            Ok(Err(Error::Missing)) => return Err((StatusCode::NOT_FOUND, "no such key")),
            Ok(Err(Error::Conflict)) => {
                return Err((StatusCode::CONFLICT, "key is not bound to hosts"));
            }
            _ => return Err((StatusCode::SERVICE_UNAVAILABLE, "unavailable")),
        };
        Self::deliver(out, &key).await
    }

    /// The network half of `send`: resolve, refuse an address that is not public, connect
    /// to that address only, and carry the answer back with the key replaced.
    async fn deliver(
        out: credential_egress::Outbound,
        key: &str,
    ) -> std::result::Result<Response, (StatusCode, &'static str)> {
        let unreachable = (StatusCode::BAD_GATEWAY, "provider unreachable");
        let _slot = SENDS
            .acquire()
            .await
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
        let timeout = out.timeout;
        let sent = async {
            let address = tokio::net::lookup_host((out.host.as_str(), 443))
                .await
                .map_err(|_| unreachable)?
                .find(|a| credential_egress::public(a.ip()))
                .ok_or(unreachable)?;
            let client = reqwest::Client::builder()
                .no_proxy()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .resolve(&out.host, address)
                .build()
                .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
            let mut request = client.request(out.method, out.url);
            for (name, value) in out.headers {
                request = request.header(name, value);
            }
            if let Some(body) = out.body {
                request = request.body(body);
            }
            let mut response = request.send().await.map_err(|_| unreachable)?;
            if response
                .headers()
                .get("content-encoding")
                .is_some_and(|v| v.as_bytes() != b"identity")
            {
                return Err((StatusCode::BAD_GATEWAY, "provider sent an encoded body"));
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| unreachable)? {
                if body.len() + chunk.len() > out.max_bytes {
                    return Err((StatusCode::PAYLOAD_TOO_LARGE, "response too large"));
                }
                body.extend_from_slice(&chunk);
            }
            let mut answer = Response::new(axum::body::Body::from(credential_egress::scrub(
                body,
                key.as_bytes(),
            )));
            let passed = answer.headers_mut();
            passed.insert(
                "x-upstream-status",
                axum::http::HeaderValue::from(response.status().as_u16()),
            );
            for name in ["content-type", "retry-after"] {
                if let Some(value) = response
                    .headers()
                    .get(name)
                    .and_then(|v| axum::http::HeaderValue::from_bytes(v.as_bytes()).ok())
                {
                    passed.insert(name, value);
                }
            }
            Ok(answer)
        };
        tokio::time::timeout(timeout, sent)
            .await
            .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "provider timed out"))?
    }

    fn route(
        &self,
        api: &IdentityApi,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        bytes: &[u8],
    ) -> Result<Value> {
        api.internal_caller(headers)?;
        match (method.as_str(), uri.path()) {
            ("PUT", "/internal/credentials") => {
                let req = Self::request(bytes, &["email", "name", "value", "hosts"])?;
                self.set(api, &req)
            }
            ("PATCH", "/internal/credentials") => {
                let req = Self::request(bytes, &["email", "name", "status"])?;
                self.status(api, &req)
            }
            ("DELETE", "/internal/credentials") => {
                let req = Self::request(bytes, &["email", "name"])?;
                self.clear(api, &req)
            }
            ("POST", "/internal/credentials") => {
                let req = Self::request(bytes, &["email"])?;
                self.list(api, &req)
            }
            // The live person behind a verified Access email, for the bot's API admission:
            // `{"email"}` -> `{"discord_id","tier"}`; 403 when unlinked, revoked, banned,
            // privacy-blocked or mid-offboarding (the same rule the credential routes use).
            ("POST", "/internal/person") => {
                let req = Self::request(bytes, &["email"])?;
                let db = api.database.lock()?;
                let (id, person) = Self::person(&db, &req)?;
                Ok(json!({"discord_id": id, "tier": person.tier}))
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
        if method == Method::POST && uri.path() == "/internal/credentials/send" {
            return secured(match Self::send(api, headers, bytes, permit).await {
                Ok(answer) => answer,
                Err((status, detail)) => (status, Json(json!({"detail": detail}))).into_response(),
            });
        }
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            api.credentials.route(&api, &method, &uri, &headers, &bytes)
        });
        let response = match task.await {
            Ok(Ok(value)) => Json(value).into_response(),
            result => {
                let status = match result {
                    Ok(Err(Error::Denied)) => StatusCode::FORBIDDEN,
                    Ok(Err(Error::Invalid)) => StatusCode::BAD_REQUEST,
                    Ok(Err(Error::Missing)) => StatusCode::NOT_FOUND,
                    Ok(Err(Error::Conflict)) => StatusCode::CONFLICT,
                    Ok(Err(Error::Busy)) => StatusCode::TOO_MANY_REQUESTS,
                    _ => StatusCode::SERVICE_UNAVAILABLE,
                };
                (status, Json(json!({"detail":"Credential request refused"}))).into_response()
            }
        };
        secured(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (Credentials, PathBuf) {
        let dir = std::env::temp_dir().join(format!("identity-cred-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key");
        std::fs::write(&key, [9u8; 32]).unwrap();
        (Credentials::at(key), dir)
    }

    #[test]
    fn seal_round_trips_and_binds_principal_and_name() {
        let (store, _dir) = store();
        let sealed = store.seal("p-1", "fred", "abcdefghij").unwrap();
        assert_eq!(store.unseal("p-1", "fred", &sealed).unwrap(), "abcdefghij");
        assert!(matches!(
            store.unseal("p-2", "fred", &sealed),
            Err(Error::Denied)
        ));
        assert!(matches!(
            store.unseal("p-1", "tavily", &sealed),
            Err(Error::Denied)
        ));
        assert!(matches!(
            store.unseal("p-1", "fred", "AAAA"),
            Err(Error::Denied)
        ));
    }

    #[test]
    fn missing_key_file_is_unavailable_not_denied() {
        let store = Credentials::at(PathBuf::from("/nonexistent/credential-key"));
        assert!(matches!(
            store.seal("p", "fred", "abcdefghij"),
            Err(Error::Unavailable)
        ));
    }

    #[test]
    fn allowlist_admits_providers_and_source_ids_only() {
        assert_eq!(provider_limit("fred").unwrap(), 64);
        assert_eq!(provider_limit("source:comtrade").unwrap(), SOURCE_VALUE_MAX);
        for bad in [
            "",
            "FRED",
            "openai",
            "source:",
            "source:Bad",
            "source:a",
            "bot_token",
            "*",
        ] {
            assert!(matches!(provider_limit(bad), Err(Error::Invalid)), "{bad}");
        }
    }

    #[test]
    fn value_shape_rejects_whitespace_and_short_or_long_values() {
        assert!(value_shape("abcdefgh", 16).is_ok());
        assert!(value_shape("abcdefg", 16).is_err());
        assert!(value_shape("abcdefghijklmnopq", 16).is_err());
        assert!(value_shape("abcd efgh", 16).is_err());
        assert!(value_shape("abcdefgh\n", 16).is_err());
    }

    #[test]
    fn request_body_admits_listed_keys_only() {
        assert!(
            Credentials::request(
                br#"{"email":"o@example.com","name":"fred"}"#,
                &["email", "name"]
            )
            .is_ok()
        );
        assert!(
            Credentials::request(
                br#"{"email":"o@example.com","value":"x"}"#,
                &["email", "name"]
            )
            .is_err()
        );
        assert!(Credentials::request(b"[]", &["email"]).is_err());
    }

    #[test]
    fn rows_cascade_with_the_principal() {
        let dir = std::env::temp_dir().join(format!("identity-cred-db-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = crate::identity_startup::open(&dir.join("bindings.sqlite")).unwrap();
        crate::identity_startup::migrate(&mut db).unwrap();
        db.execute_batch(
            "INSERT INTO stable_principal VALUES ('11111111-1111-1111-1111-111111111111','o@example.com','100000000000001','https://accounts.google.com','s');
             INSERT INTO principal_credential VALUES ('11111111-1111-1111-1111-111111111111','fred','sealed',1,NULL,'stored',NULL);",
        )
        .unwrap();
        db.execute(
            "DELETE FROM stable_principal WHERE id='11111111-1111-1111-1111-111111111111'",
            [],
        )
        .unwrap();
        let left: u64 = db
            .query_row("SELECT count(*) FROM principal_credential", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn a_source_key_is_stored_with_hosts_and_a_listed_provider_without() {
        assert_eq!(
            Credentials::bound_hosts(
                "source:comtrade",
                &json!({"hosts": ["comtradeapi.un.org", "a.example.org"]})
            )
            .unwrap()
            .as_deref(),
            Some(r#"["comtradeapi.un.org","a.example.org"]"#)
        );
        assert_eq!(Credentials::bound_hosts("fred", &json!({})).unwrap(), None);
        for (name, req) in [
            ("fred", json!({"hosts": ["evil.example.net"]})),
            ("source:comtrade", json!({})),
            ("source:comtrade", json!({"hosts": []})),
            ("source:comtrade", json!({"hosts": ["data-broker"]})),
            ("source:comtrade", json!({"hosts": ["172.20.0.23"]})),
            ("source:comtrade", json!({"hosts": "comtradeapi.un.org"})),
            (
                "source:comtrade",
                json!({"hosts": vec!["a.example.org"; 9]}),
            ),
        ] {
            assert!(
                matches!(Credentials::bound_hosts(name, &req), Err(Error::Invalid)),
                "{name} {req}"
            );
        }
    }

    /// The network half against a real provider, with a made-up key: FRED answers 400 and
    /// names the key it was given, so this shows the request arrived with the key in place
    /// and that the echo does not come back. Needs the internet:
    /// `cargo test --lib a_request_reaches_the_provider -- --ignored`.
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn a_request_reaches_the_provider_with_the_key_and_the_echo_is_replaced() {
        let key = "made-up-".repeat(4);
        let key = key.as_str();
        let placeholder = "tkp_0123456789abcdef0123456789abcdef01234567";
        let out = credential_egress::plan(
            &json!({"placeholder": placeholder, "method": "GET", "timeout": 30,
                    "url": format!("https://api.stlouisfed.org/fred/series?series_id=GDP&file_type=json&api_key={placeholder}"),
                    "headers": {"accept": "application/json"}}),
            key,
            &["api.stlouisfed.org".to_owned()],
        )
        .unwrap();
        let answer = Credentials::deliver(out, key).await.unwrap();
        assert_eq!(answer.headers()["x-upstream-status"], "400");
        let body = axum::body::to_bytes(answer.into_body(), 65536)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        // "not set" would mean the key never arrived; this wording means a key did.
        assert!(text.contains("api_key is not a 32 character"), "{text}");
        assert!(!text.contains(key), "{text}");
        println!("{text}");
    }

    #[test]
    fn no_route_returns_a_key() {
        assert!(!Credentials::matches("/internal/credentials/open"));
        assert!(Credentials::matches("/internal/credentials/send"));
        for (name, _, hosts) in PROVIDERS {
            assert!(
                !hosts.is_empty() && hosts.iter().all(|h| credential_egress::host_name(h)),
                "{name}"
            );
        }
    }

    #[test]
    fn open_counts_cover_every_provider_and_sources() {
        count_open("fred");
        count_open("source:comtrade");
        let counts = open_counts();
        assert_eq!(counts.len(), PROVIDERS.len() + 1);
        assert!(counts.iter().any(|(n, c)| *n == "fred" && *c >= 1));
        assert!(counts.iter().any(|(n, c)| *n == "source" && *c >= 1));
    }
}
