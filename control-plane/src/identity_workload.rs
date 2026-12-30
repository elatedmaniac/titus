//! Workload credential issuer (docs/workload-credentials.md).
//!
//! Enrolled clients authenticate with a private-key JWT assertion signed by a key
//! they registered, and receive a 300 s audience-bound token signed by the task
//! signer. The client registry is the existing inference store
//! (`inference/clients.sqlite3`), now keyed by client name; the inference flow is
//! the `discord-bot` client of this same registry.
use crate::{
    Error, Result,
    identity_database::IdentityDatabase,
    identity_inference::{canonical, signed, valid_public},
    identity_signing::Signer,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use broker_authn::workload::{CLIENTS, ISSUER, LIFETIME, TYPE, allowed_audiences};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub(crate) const TOKEN_AUDIENCE: &str = "https://discord-link:8110/oauth/workload/token";
pub(crate) const KEYS_AUDIENCE: &str = "https://discord-link:8110/oauth/workload/keys";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS clients(client TEXT PRIMARY KEY, enabled INTEGER NOT NULL, generation INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS client_keys(client TEXT NOT NULL,kid TEXT NOT NULL,jwk TEXT NOT NULL,expires INTEGER NOT NULL, PRIMARY KEY(client,kid));
CREATE TABLE IF NOT EXISTS assertion_replay(client TEXT NOT NULL,jti TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(client,jti));";

/// Why a token request was refused; the endpoint maps these to 401 and 403.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Bad assertion, unknown or disabled client, replay, malformed request.
    Unauthenticated,
    /// Authenticated client asked for an audience it may not hold.
    Forbidden,
    Unavailable,
}
impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        match error {
            Error::Unavailable | Error::Busy => Refusal::Unavailable,
            _ => Refusal::Unauthenticated,
        }
    }
}
impl From<rusqlite::Error> for Refusal {
    fn from(_: rusqlite::Error) -> Self {
        Refusal::Unavailable
    }
}

/// Open (creating privately when absent) the client registry.
pub(crate) fn registry(root: &Path) -> Result<IdentityDatabase> {
    let directory = root.join("inference");
    if !directory.exists() {
        std::fs::create_dir_all(&directory).map_err(|_| Error::Unavailable)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| Error::Unavailable)?;
    }
    let path = directory.join("clients.sqlite3");
    if !path.exists() {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| Error::Unavailable)?;
    }
    let db = crate::identity_inference::private(path)?;
    db.lock()?.execute_batch(SCHEMA)?;
    Ok(db)
}

fn unverified_issuer(assertion: &str) -> Result<String> {
    let payload = assertion.split('.').nth(1).ok_or(Error::Denied)?;
    let claims =
        broker_authn::strict::parse(&URL_SAFE_NO_PAD.decode(payload).map_err(|_| Error::Denied)?)
            .map_err(|_| Error::Denied)?;
    let issuer = claims["iss"].as_str().ok_or(Error::Denied)?;
    if !CLIENTS.contains(&issuer) {
        return Err(Error::Denied);
    }
    Ok(issuer.to_owned())
}

/// Verify a client assertion for `audience`, record its `jti`, and return the
/// client name, its current generation and the verified claims. `expected` pins
/// the client (the inference endpoints only serve `discord-bot`).
pub(crate) fn authenticate(
    clients: &IdentityDatabase,
    assertion: &str,
    audience: &str,
    expected: Option<&str>,
) -> Result<(String, u64, Value)> {
    if assertion.len() > 4096 {
        return Err(Error::Denied);
    }
    let client = match expected {
        Some(client) => client.to_owned(),
        None => unverified_issuer(assertion)?,
    };
    let header = jsonwebtoken::decode_header(assertion).map_err(|_| Error::Denied)?;
    let kid = header.kid.ok_or(Error::Denied)?;
    let now = jsonwebtoken::get_current_timestamp();
    let mut db = clients.lock()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (key, generation): (String, u64) = tx
        .query_row(
            "SELECT k.jwk,c.generation FROM client_keys k JOIN clients c USING(client) WHERE k.client=? AND k.kid=? AND c.enabled=1 AND k.expires>?",
            params![client, kid, now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(Error::Denied)?;
    let key: Value = serde_json::from_str(&key).map_err(|_| Error::Unavailable)?;
    valid_public(&key)?;
    let claims = signed(
        assertion,
        &json!({"keys":[key]}),
        "JWT",
        &client,
        audience,
        60,
    )?;
    if claims["sub"] != client.as_str() {
        return Err(Error::Denied);
    }
    tx.execute("DELETE FROM assertion_replay WHERE expires<=?", [now])?;
    if tx.query_row("SELECT count(*) FROM assertion_replay", [], |r| {
        r.get::<_, u64>(0)
    })? >= 8192
    {
        return Err(Error::Busy);
    }
    tx.execute(
        "INSERT INTO assertion_replay VALUES (?,?,?)",
        params![
            client,
            claims["jti"].as_str().ok_or(Error::Denied)?,
            claims["exp"].as_u64().ok_or(Error::Denied)?
        ],
    )
    .map_err(|_| Error::Denied)?;
    tx.commit()?;
    Ok((client, generation, claims))
}

/// The client is still enabled at the generation its assertion was checked against.
pub(crate) fn current_generation(db: &Connection, client: &str, generation: u64) -> Result<()> {
    if !db
        .query_row(
            "SELECT enabled=1 AND generation=? FROM clients WHERE client=?",
            params![generation, client],
            |r| r.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false)
    {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Replace a client's public keys, proven by an assertion over the exact key set.
pub(crate) fn update_keys(
    clients: &IdentityDatabase,
    bytes: &[u8],
    audience: &str,
    expected: Option<&str>,
) -> Result<Value> {
    let data = broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
    if data.as_object().is_none_or(|m| m.len() != 2) {
        return Err(Error::Invalid);
    }
    let keys = data["keys"]
        .as_array()
        .filter(|k| (1..=2).contains(&k.len()))
        .ok_or(Error::Invalid)?;
    let (client, generation, proof) = authenticate(
        clients,
        data["client_assertion"].as_str().ok_or(Error::Denied)?,
        audience,
        expected,
    )?;
    // The workload proves the exact key set with sorted-key compact JSON.
    if proof["keys_sha256"]
        != format!(
            "{:x}",
            Sha256::digest(canonical(&Value::Array(keys.clone())))
        )
    {
        return Err(Error::Denied);
    }
    let mut distinct = std::collections::HashSet::new();
    for key in keys {
        valid_public(key)?;
        if !distinct.insert(key["kid"].as_str().ok_or(Error::Invalid)?) {
            return Err(Error::Invalid);
        }
    }
    let now = jsonwebtoken::get_current_timestamp();
    let mut db = clients.lock()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    current_generation(&tx, &client, generation)?;
    tx.execute("DELETE FROM client_keys WHERE expires<=?", [now])?;
    // Current and previous assertions may be in flight for up to 60 seconds.
    tx.execute(
        "UPDATE client_keys SET expires=min(expires,?) WHERE client=?",
        params![now + 120, client],
    )?;
    for key in keys {
        tx.execute(
            "INSERT INTO client_keys VALUES (?,?,?,?) ON CONFLICT(client,kid) DO UPDATE SET expires=excluded.expires",
            params![client, key["kid"].as_str().ok_or(Error::Invalid)?, key.to_string(), now + 8 * 86400],
        )?;
    }
    tx.commit()?;
    Ok(json!({"updated":true}))
}

/// `POST /oauth/workload/token`.
pub(crate) fn token(
    clients: &IdentityDatabase,
    signer: &Signer,
    bytes: &[u8],
) -> std::result::Result<Value, Refusal> {
    if bytes.len() > 16384 {
        return Err(Refusal::Unauthenticated);
    }
    let pairs: Vec<(String, String)> =
        serde_urlencoded::from_bytes(bytes).map_err(|_| Refusal::Unauthenticated)?;
    let data: std::collections::BTreeMap<_, _> = pairs.iter().cloned().collect();
    if data.len() != pairs.len()
        || data.keys().any(|k| {
            ![
                "grant_type",
                "client_id",
                "client_assertion_type",
                "client_assertion",
                "audience",
            ]
            .contains(&k.as_str())
        })
        || data.get("grant_type").map(String::as_str) != Some("client_credentials")
        || data.get("client_assertion_type").map(String::as_str) != Some(ASSERTION_TYPE)
    {
        return Err(Refusal::Unauthenticated);
    }
    let client = data.get("client_id").ok_or(Refusal::Unauthenticated)?;
    if !CLIENTS.contains(&client.as_str()) {
        return Err(Refusal::Unauthenticated);
    }
    let (client, generation, _) = authenticate(
        clients,
        data.get("client_assertion")
            .ok_or(Refusal::Unauthenticated)?,
        TOKEN_AUDIENCE,
        Some(client),
    )?;
    let audience = data.get("audience").ok_or(Refusal::Unauthenticated)?;
    if !allowed_audiences(&client).contains(&audience.as_str()) {
        return Err(Refusal::Forbidden);
    }
    // Hold the registry through signing so a concurrent disable is never outrun.
    let mut db = clients.lock()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    current_generation(&tx, &client, generation)?;
    let now = jsonwebtoken::get_current_timestamp();
    let claims = json!({
        "iss": ISSUER,
        "sub": client,
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": now + LIFETIME,
        "jti": uuid::Uuid::new_v4().simple().to_string(),
        "gen": generation,
    });
    let token = signer.sign(TYPE, &claims)?;
    tx.commit()?;
    Ok(
        json!({"access_token":token,"token_type":"Bearer","expires_in":LIFETIME,"audience":audience}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::{Caller, Secret, Verifier, authenticate as service};
    use axum::http::{HeaderMap, HeaderValue};

    struct Fixture {
        root: std::path::PathBuf,
        clients: IdentityDatabase,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    fn fixture() -> Fixture {
        let root = std::env::temp_dir().join(format!("workload-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let clients = registry(&root).unwrap();
        Fixture { root, clients }
    }
    /// A workload key whose JWK matches the registry's `valid_public` shape.
    fn client_key(fill: u8) -> Signer {
        Signer::seed(&[fill; 32], 24).unwrap()
    }
    fn enroll(f: &Fixture, client: &str, key: &Signer) {
        let db = f.clients.lock().unwrap();
        db.execute("INSERT INTO clients VALUES (?,1,1)", [client])
            .unwrap();
        db.execute(
            "INSERT INTO client_keys VALUES (?,?,?,?)",
            params![
                client,
                key.kid,
                key.public().to_string(),
                jsonwebtoken::get_current_timestamp() + 3600
            ],
        )
        .unwrap();
    }
    fn assertion(key: &Signer, client: &str, audience: &str) -> String {
        let now = jsonwebtoken::get_current_timestamp();
        key.sign(
            "JWT",
            &json!({"iss":client,"sub":client,"aud":audience,"iat":now,"exp":now+60,"jti":uuid::Uuid::new_v4().simple().to_string()}),
        )
        .unwrap()
    }
    fn form(client: &str, assertion: &str, audience: &str) -> Vec<u8> {
        serde_urlencoded::to_string([
            ("grant_type", "client_credentials"),
            ("client_id", client),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", assertion),
            ("audience", audience),
        ])
        .unwrap()
        .into_bytes()
    }
    fn issuer() -> Signer {
        Signer::seed(&[9; 32], 16).unwrap()
    }
    fn workload_token(
        signer: &Signer,
        sub: &str,
        aud: &str,
        typ: &str,
        iss: &str,
        ttl: u64,
        offset: i64,
    ) -> String {
        let now = jsonwebtoken::get_current_timestamp().saturating_add_signed(offset);
        signer
            .sign(
                typ,
                &json!({"iss":iss,"sub":sub,"aud":aud,"iat":now,"nbf":now,"exp":now+ttl,"jti":uuid::Uuid::new_v4().simple().to_string(),"gen":1}),
            )
            .unwrap()
    }

    #[test]
    fn issues_allowed_audiences_and_refuses_others() {
        let f = fixture();
        let key = client_key(1);
        enroll(&f, "docling-ingest", &key);
        let signer = issuer();
        let request = |aud: &str| {
            form(
                "docling-ingest",
                &assertion(&key, "docling-ingest", TOKEN_AUDIENCE),
                aud,
            )
        };
        let issued = token(&f.clients, &signer, &request("rag-provisioner")).unwrap();
        assert_eq!(issued["expires_in"], 300);
        let access = issued["access_token"].as_str().unwrap();
        let sub = broker_authn::workload::verify(
            access,
            &signer.jwks(),
            "rag-provisioner",
            &["docling-ingest"],
        )
        .unwrap();
        assert_eq!(sub, "docling-ingest");
        // The ingestion service may never hold the DS supervisor audience.
        assert_eq!(
            token(&f.clients, &signer, &request("ds-kernel")),
            Err(Refusal::Forbidden)
        );
        // rag-mcp is limited to identity and docling-ingest (its acting grant's hop).
        let mcp = client_key(2);
        enroll(&f, "rag-mcp", &mcp);
        let mcp_request =
            |aud: &str| form("rag-mcp", &assertion(&mcp, "rag-mcp", TOKEN_AUDIENCE), aud);
        assert_eq!(
            token(&f.clients, &signer, &mcp_request("ds-kernel")),
            Err(Refusal::Forbidden)
        );
        assert!(token(&f.clients, &signer, &mcp_request("identity")).is_ok());
        assert!(token(&f.clients, &signer, &mcp_request("docling-ingest")).is_ok());
    }

    #[test]
    fn replayed_mismatched_disabled_and_stale_clients_are_refused() {
        let f = fixture();
        let key = client_key(1);
        enroll(&f, "discord-bot", &key);
        let signer = issuer();
        let once = assertion(&key, "discord-bot", TOKEN_AUDIENCE);
        assert!(token(&f.clients, &signer, &form("discord-bot", &once, "identity")).is_ok());
        assert_eq!(
            token(&f.clients, &signer, &form("discord-bot", &once, "identity")),
            Err(Refusal::Unauthenticated),
            "replay"
        );
        // An assertion signed by one client cannot be presented as another.
        let foreign = assertion(&key, "discord-bot", TOKEN_AUDIENCE);
        assert_eq!(
            token(
                &f.clients,
                &signer,
                &form("docling-ingest", &foreign, "rag-provisioner")
            ),
            Err(Refusal::Unauthenticated)
        );
        // Wrong endpoint audience on the assertion.
        let misdirected = assertion(&key, "discord-bot", KEYS_AUDIENCE);
        assert_eq!(
            token(
                &f.clients,
                &signer,
                &form("discord-bot", &misdirected, "identity")
            ),
            Err(Refusal::Unauthenticated)
        );
        // A generation bump after authentication invalidates issuance.
        f.clients
            .lock()
            .unwrap()
            .execute(
                "UPDATE clients SET generation=generation+1 WHERE client='discord-bot'",
                [],
            )
            .unwrap();
        assert!(current_generation(&f.clients.lock().unwrap(), "discord-bot", 1).is_err());
        assert!(current_generation(&f.clients.lock().unwrap(), "discord-bot", 2).is_ok());
        // Disabled clients are refused outright.
        f.clients
            .lock()
            .unwrap()
            .execute(
                "UPDATE clients SET enabled=0 WHERE client='discord-bot'",
                [],
            )
            .unwrap();
        let disabled = assertion(&key, "discord-bot", TOKEN_AUDIENCE);
        assert_eq!(
            token(
                &f.clients,
                &signer,
                &form("discord-bot", &disabled, "identity")
            ),
            Err(Refusal::Unauthenticated)
        );
    }

    #[test]
    fn clients_rotate_their_own_keys() {
        let f = fixture();
        let old = client_key(1);
        enroll(&f, "docling-ingest", &old);
        let new = client_key(3);
        let keys = json!([new.public()]);
        let now = jsonwebtoken::get_current_timestamp();
        let proof = old
            .sign(
                "JWT",
                &json!({"iss":"docling-ingest","sub":"docling-ingest","aud":KEYS_AUDIENCE,"iat":now,"exp":now+60,"jti":uuid::Uuid::new_v4().simple().to_string(),"keys_sha256":format!("{:x}", Sha256::digest(canonical(&keys)))}),
            )
            .unwrap();
        let body = json!({"client_assertion":proof,"keys":keys}).to_string();
        update_keys(&f.clients, body.as_bytes(), KEYS_AUDIENCE, None).unwrap();
        // The new key now authenticates; the old one is capped to its in-flight window.
        let fresh = assertion(&new, "docling-ingest", TOKEN_AUDIENCE);
        assert!(
            token(
                &f.clients,
                &issuer(),
                &form("docling-ingest", &fresh, "managed-graph")
            )
            .is_ok()
        );
        let capped: u64 = f
            .clients
            .lock()
            .unwrap()
            .query_row(
                "SELECT expires FROM client_keys WHERE client='docling-ingest' AND kid=?",
                [&old.kid],
                |r| r.get(0),
            )
            .unwrap();
        assert!(capped <= now + 121);
    }

    #[test]
    fn verification_rejects_every_malformed_workload_token() {
        let signer = issuer();
        let keys = signer.jwks();
        let verify =
            |t: &str| broker_authn::workload::verify(t, &keys, "ds-kernel", &["discord-bot"]);
        let mint = |s: &Signer, sub: &str, aud: &str, typ: &str, iss: &str, ttl: u64, off: i64| {
            workload_token(s, sub, aud, typ, iss, ttl, off)
        };
        let good = mint(&signer, "discord-bot", "ds-kernel", TYPE, ISSUER, 300, 0);
        assert_eq!(verify(&good).unwrap(), "discord-bot");
        let stranger = Signer::seed(&[7; 32], 16).unwrap();
        for (case, token) in [
            (
                "typ",
                mint(
                    &signer,
                    "discord-bot",
                    "ds-kernel",
                    "strands+jwt",
                    ISSUER,
                    300,
                    0,
                ),
            ),
            (
                "iss",
                mint(
                    &signer,
                    "discord-bot",
                    "ds-kernel",
                    TYPE,
                    "discord-link",
                    300,
                    0,
                ),
            ),
            (
                "aud",
                mint(&signer, "discord-bot", "identity", TYPE, ISSUER, 300, 0),
            ),
            (
                "sub",
                mint(&signer, "docling-ingest", "ds-kernel", TYPE, ISSUER, 300, 0),
            ),
            (
                "expired",
                mint(&signer, "discord-bot", "ds-kernel", TYPE, ISSUER, 60, -120),
            ),
            (
                "lifetime",
                mint(&signer, "discord-bot", "ds-kernel", TYPE, ISSUER, 301, 0),
            ),
            (
                "kid",
                mint(&stranger, "discord-bot", "ds-kernel", TYPE, ISSUER, 300, 0),
            ),
        ] {
            assert!(verify(&token).is_err(), "{case} accepted");
        }
        // During signer rotation a token from the retiring key still verifies.
        let rotated = Signer::seeds(
            &[
                URL_SAFE_NO_PAD.encode([8u8; 32]),
                URL_SAFE_NO_PAD.encode([9u8; 32]),
            ],
            16,
        )
        .unwrap();
        assert_ne!(rotated.kid, signer.kid);
        assert!(
            broker_authn::workload::verify(&good, &rotated.jwks(), "ds-kernel", &["discord-bot"])
                .is_ok()
        );
    }

    #[test]
    fn verifiers_accept_workload_tokens_and_count_configured_statics_only() {
        let signer = issuer();
        let keys = signer.jwks();
        let configured = Secret::Env(Some("s".repeat(40)));
        let absent = Secret::env("TITUS_TEST_SECRET_THAT_IS_NEVER_SET", 32).unwrap();
        assert!(
            !absent.configured(),
            "an unset secret is simply not configured"
        );
        let headers = |value: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-service-token", HeaderValue::from_str(value).unwrap());
            h
        };
        let check = |h: &HeaderMap, secret: &Secret| {
            service(
                h,
                "x-service-token",
                false,
                &keys,
                "ds-kernel",
                &["discord-bot"],
                &[(secret, Verifier::DsSupervisor)],
            )
        };
        let label = || {
            crate::workload::static_counts()
                .into_iter()
                .find(|(l, _)| *l == "ds_supervisor")
                .unwrap()
                .1
        };
        let before = label();
        let token = workload_token(&signer, "discord-bot", "ds-kernel", TYPE, ISSUER, 300, 0);
        assert_eq!(
            check(&headers(&token), &absent).unwrap(),
            Caller::Workload("discord-bot".into())
        );
        assert_eq!(
            check(&headers(&"s".repeat(40)), &configured).unwrap(),
            Caller::Static(Verifier::DsSupervisor)
        );
        assert!(label() > before);
        // Without a configured secret the old value is refused.
        assert!(check(&headers(&"s".repeat(40)), &absent).is_err());
        assert!(check(&headers(&"t".repeat(40)), &configured).is_err());
        // A workload caller must be the task grant's actor (forwarding is tested below).
        assert!(
            Caller::Workload("docling-ingest".into())
                .acts_as("discord-bot", "ds-kernel")
                .is_err()
        );
        assert!(
            Caller::Workload("discord-bot".into())
                .acts_as("discord-bot", "ds-kernel")
                .is_ok()
        );
        assert!(
            Caller::Static(Verifier::DsSupervisor)
                .acts_as("discord-bot", "ds-kernel")
                .is_ok()
        );
        // Duplicate credential headers are refused.
        let mut duplicate = headers(&token);
        duplicate.append("x-service-token", HeaderValue::from_str(&token).unwrap());
        assert!(check(&duplicate, &absent).is_err());
        assert!(
            Secret::env("PATH", 100_000).is_err(),
            "configured but shorter than the minimum"
        );
        assert!(crate::metrics::prometheus().contains(
            "control_plane_static_service_credentials_total{verifier=\"ds_supervisor\"}"
        ));
    }

    /// Verification against a route's fixed client set, then the actor binding,
    /// exactly as the catalog, DS, graph and provisioner verifiers apply them.
    fn admitted(signer: &Signer, sub: &str, audience: &str, actor: &str) -> bool {
        let token = workload_token(signer, sub, audience, TYPE, ISSUER, 300, 0);
        let mut h = HeaderMap::new();
        h.insert("x-service-token", HeaderValue::from_str(&token).unwrap());
        let none = Secret::Env(None);
        service(
            &h,
            "x-service-token",
            false,
            &signer.jwks(),
            audience,
            crate::workload::route_clients(audience),
            &[(&none, Verifier::Catalog)],
        )
        .and_then(|caller| caller.acts_as(actor, audience))
        .is_ok()
    }

    #[test]
    fn docling_may_forward_bot_grants_only_where_declared() {
        let signer = issuer();
        for audience in ["control-plane", "managed-graph", "rag-provisioner"] {
            assert!(
                admitted(&signer, "docling-ingest", audience, "discord-bot"),
                "docling forwarding refused on {audience}"
            );
            assert!(admitted(&signer, "discord-bot", audience, "discord-bot"));
        }
        assert!(
            !admitted(&signer, "docling-ingest", "ds-kernel", "discord-bot"),
            "docling must not forward to the DS supervisor"
        );
        assert!(admitted(&signer, "discord-bot", "ds-kernel", "discord-bot"));
        // The bot is never a forwarder for a grant naming another actor.
        assert!(!admitted(
            &signer,
            "discord-bot",
            "control-plane",
            "docling-ingest"
        ));
    }

    #[test]
    fn rag_mcp_is_refused_everywhere_except_identity() {
        let signer = issuer();
        for audience in [
            "ds-kernel",
            "docling-ingest",
            "control-plane",
            "managed-graph",
            "rag-provisioner",
        ] {
            assert!(
                !admitted(&signer, "rag-mcp", audience, "rag-mcp"),
                "rag-mcp admitted on {audience}"
            );
            assert!(
                !admitted(&signer, "rag-mcp", audience, "discord-bot"),
                "rag-mcp forwarded on {audience}"
            );
        }
        // Identity internal routes are the bot's; rag-mcp reaches identity only
        // through the acting-token route, which admits exactly rag-mcp.
        assert!(!crate::workload::route_clients("identity").contains(&"rag-mcp"));
        let token = workload_token(&signer, "rag-mcp", "identity", TYPE, ISSUER, 300, 0);
        assert!(
            broker_authn::workload::verify(&token, &signer.jwks(), "identity", &["rag-mcp"])
                .is_ok()
        );
        // The acting route admits rag-mcp only: the bot's identity token is refused,
        // and so is a rag-mcp token minted for docling-ingest.
        let bot = workload_token(&signer, "discord-bot", "identity", TYPE, ISSUER, 300, 0);
        assert!(
            broker_authn::workload::verify(&bot, &signer.jwks(), "identity", &["rag-mcp"]).is_err()
        );
        let docling = workload_token(&signer, "rag-mcp", "docling-ingest", TYPE, ISSUER, 300, 0);
        assert!(
            broker_authn::workload::verify(&docling, &signer.jwks(), "identity", &["rag-mcp"])
                .is_err()
        );
        // And the issuer mints rag-mcp only identity and docling-ingest; docling's
        // Python verifier (not these Rust routes) is where rag-mcp is admitted.
        for audience in [
            "ds-kernel",
            "control-plane",
            "managed-graph",
            "rag-provisioner",
        ] {
            assert!(!allowed_audiences("rag-mcp").contains(&audience));
        }
    }

    #[test]
    fn acting_identity_requires_a_live_unbanned_binding() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::identity_startup::migrate(&mut db).unwrap();
        let now = jsonwebtoken::get_current_timestamp();
        db.execute_batch(&format!(
            "INSERT INTO identity_migration VALUES (1, 1);
             INSERT INTO auth_principals VALUES ('ops@example.com','admin',1);
             INSERT INTO binding(discord_id,google_email,linked_at,reattest_by) VALUES ('123456789012345678','ops@example.com',1,{});
             INSERT INTO stable_principal VALUES ('0ff0c972-bcca-470f-a26e-607ca24d1ac9','ops@example.com','123456789012345678','https://accounts.google.com','subject');",
            now + 3600
        ))
        .unwrap();
        let (discord, person) = crate::identity_api::acting_person(&db, "ops@example.com").unwrap();
        assert_eq!(discord, "123456789012345678");
        assert_eq!(person.alias, "ops@example.com");
        assert!(
            crate::identity_api::acting_person(&db, "other@example.com").is_err(),
            "unlinked"
        );
        db.execute_batch(&format!(
            "INSERT INTO account_ban VALUES ('123456789012345678',1,0,1);
             INSERT INTO ban_key VALUES ('123456789012345678','email','{}');",
            crate::identity_writes::hash("ops@example.com")
        ))
        .unwrap();
        assert!(
            crate::identity_api::acting_person(&db, "ops@example.com").is_err(),
            "banned"
        );
        db.execute_batch("DELETE FROM account_ban; UPDATE binding SET reattest_by=1")
            .unwrap();
        assert!(
            crate::identity_api::acting_person(&db, "ops@example.com").is_err(),
            "expired binding"
        );
    }

    #[test]
    fn minted_workload_token_stops_verifying_after_disable_or_generation_bump() {
        let f = fixture();
        let key = client_key(4);
        enroll(&f, "discord-bot", &key);
        let signer = issuer();
        let issued = token(
            &f.clients,
            &signer,
            &form(
                "discord-bot",
                &assertion(&key, "discord-bot", TOKEN_AUDIENCE),
                "ds-kernel",
            ),
        )
        .unwrap();
        let access = issued["access_token"].as_str().unwrap();
        let rev_path = f.root.join("revocations.json");

        // Fresh token passes with current projection (enabled=true, generation=1).
        std::fs::write(
            &rev_path,
            r#"{"version":1,"cutoffs":{},"workloads":{"discord-bot":{"enabled":true,"generation":1}}}"#,
        )
        .unwrap();
        assert_eq!(
            broker_authn::workload::verify_current(
                access,
                &signer.jwks(),
                "ds-kernel",
                &["discord-bot"],
                Some(&rev_path),
            )
            .unwrap(),
            "discord-bot"
        );

        // Generation bump invalidates the already-issued gen=1 token.
        std::fs::write(
            &rev_path,
            r#"{"version":1,"cutoffs":{},"workloads":{"discord-bot":{"enabled":true,"generation":2}}}"#,
        )
        .unwrap();
        assert!(
            broker_authn::workload::verify_current(
                access,
                &signer.jwks(),
                "ds-kernel",
                &["discord-bot"],
                Some(&rev_path),
            )
            .is_err()
        );

        // Disabling the workload also invalidates the token.
        std::fs::write(
            &rev_path,
            r#"{"version":1,"cutoffs":{},"workloads":{"discord-bot":{"enabled":false,"generation":1}}}"#,
        )
        .unwrap();
        assert!(
            broker_authn::workload::verify_current(
                access,
                &signer.jwks(),
                "ds-kernel",
                &["discord-bot"],
                Some(&rev_path),
            )
            .is_err()
        );
    }
}
