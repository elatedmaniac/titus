//! Bring-your-own API keys: a person's third-party credentials, sealed per principal in
//! the identity store and opened for the bot one call at a time.
//!
//! The bot never holds a long-lived copy: it asks `/internal/credentials/open` with the
//! person's verified email (the identity both Discord and the session API establish) and
//! receives the plaintext for one tool call. The email resolves through the live binding
//! (`identity_api::acting_person`): unlinked, banned, privacy-blocked or offboarding people
//! have no credentials. Rows are keyed to `stable_principal` and
//! cascade with it, so offboarding removes them without a second code path. The audit
//! log records `credential.set` and `credential.clear` with the provider name only; opens
//! are counted in `/control-plane/metrics` (`control_plane_credential_opens_total`).
use crate::{
    Error, Result,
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

/// Providers a person may register a key for, with the longest value accepted. Mirrored
/// by `discord-bot/app/user_credentials.py::PROVIDERS`; a YAML source is `source:<id>`.
pub const PROVIDERS: &[(&str, usize)] = &[
    ("serpapi", 128),
    ("quiverquant", 128),
    ("tavily", 128),
    ("fred", 64),
    ("congress", 64),
    ("fec", 64),
    ("lda", 128),
];
const SOURCE_VALUE_MAX: usize = 256;
static OPENS: [AtomicU64; PROVIDERS.len() + 1] = [const { AtomicU64::new(0) }; PROVIDERS.len() + 1];

/// `(label, count)` of credential opens per provider, for the metrics page.
pub fn open_counts() -> Vec<(&'static str, u64)> {
    let mut out: Vec<_> = PROVIDERS
        .iter()
        .zip(OPENS.iter())
        .map(|((name, _), count)| (*name, count.load(Relaxed)))
        .collect();
    out.push(("source", OPENS[PROVIDERS.len()].load(Relaxed)));
    out
}

/// The provider's value limit, or `Invalid` for a name outside the allowlist.
pub fn provider_limit(name: &str) -> Result<usize> {
    if let Some((_, max)) = PROVIDERS.iter().find(|(n, _)| *n == name) {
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
        .position(|(n, _)| *n == name)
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
            "/internal/credentials" | "/internal/credentials/open" | "/internal/person"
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

    /// Store one key. `{"email","name","value"}` -> `{"name","created_ns"}`.
    fn set(&self, api: &IdentityApi, req: &Value) -> Result<Value> {
        let name = parameter(req, "name", 64)?;
        let value = parameter(req, "value", 4096)?;
        value_shape(value, provider_limit(name)?)?;
        let mut db = api.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (id, person) = Self::person(&tx, req)?;
        let created = now_ns()?;
        let payload = self.seal(&person.principal, name, value)?;
        tx.execute(
            "INSERT INTO principal_credential(principal,name,payload,created_ns,verified_ns,status) VALUES (?,?,?,?,NULL,'stored') \
             ON CONFLICT(principal,name) DO UPDATE SET payload=excluded.payload, created_ns=excluded.created_ns, verified_ns=NULL, status='stored'",
            params![person.principal, name, payload, created],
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

    /// Names on file, never values. `{"email"}` -> `{"credentials":[{name,created_ns,verified_ns}]}`.
    fn list(&self, api: &IdentityApi, req: &Value) -> Result<Value> {
        let db = api.database.lock()?;
        let (_id, person) = Self::person(&db, req)?;
        let mut stmt = db.prepare(
            "SELECT name,created_ns,verified_ns,status FROM principal_credential WHERE principal=? ORDER BY name",
        )?;
        let rows = stmt
            .query_map([&person.principal], |r| {
                Ok(json!({
                    "name": r.get::<_, String>(0)?,
                    "created_ns": r.get::<_, u64>(1)?,
                    "verified_ns": r.get::<_, Option<u64>>(2)?,
                    "status": r.get::<_, String>(3)?,
                }))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(json!({"credentials": rows}))
    }

    /// The plaintext for one call. `{"email","name"}` -> `{"name","value"}`; `Missing`
    /// when nothing is on file, `Denied` when the person or the row is no longer current.
    fn open_one(&self, api: &IdentityApi, req: &Value) -> Result<Value> {
        let name = parameter(req, "name", 64)?;
        provider_limit(name)?;
        let (principal, created, payload) = {
            let db = api.database.lock()?;
            let (_id, person) = Self::person(&db, req)?;
            let row = db
                .query_row(
                    "SELECT created_ns,payload FROM principal_credential WHERE principal=? AND name=?",
                    params![person.principal, name],
                    |r| Ok((r.get::<_, u64>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?
                .ok_or(Error::Missing)?;
            current(&db, &[&person.principal], row.0)?;
            (person.principal, row.0, row.1)
        };
        crate::task_auth::require_current(&api.revocations, &[&principal], created)?;
        let value = self.unseal(&principal, name, &payload)?;
        count_open(name);
        Ok(json!({"name": name, "value": value}))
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
                let req = Self::request(bytes, &["email", "name", "value"])?;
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
            ("POST", "/internal/credentials/open") => {
                let req = Self::request(bytes, &["email", "name"])?;
                self.open_one(api, &req)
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
             INSERT INTO principal_credential VALUES ('11111111-1111-1111-1111-111111111111','fred','sealed',1,NULL,'stored');",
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
    fn open_counts_cover_every_provider_and_sources() {
        count_open("fred");
        count_open("source:comtrade");
        let counts = open_counts();
        assert_eq!(counts.len(), PROVIDERS.len() + 1);
        assert!(counts.iter().any(|(n, c)| *n == "fred" && *c >= 1));
        assert!(counts.iter().any(|(n, c)| *n == "source" && *c >= 1));
    }
}
