//! Workload OAuth and automatic issuer rotation on the existing private stores.
use crate::{
    Error, Result,
    identity_api::{current, live},
    identity_database::IdentityDatabase,
    identity_signing::{Signer, now_ns},
};
use axum::http::{HeaderMap, Method};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cedar_policy::{Authorizer, Context, Decision, Entities, PolicySet, Request};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    str::FromStr,
};
const ISSUER: &str = "urn:vulkan:inference-issuer";
const AUDIENCE: &str = "urn:vulkan:inference";
/// Lifetime of one inference token, which also bounds one streamed completion: the
/// gateway re-authorizes a live stream every 30 s and ends it when the token expires
/// (broker-authn `inference::WINDOW` is the same figure). A 16k-token answer at ~40
/// tokens/s after a cold 28k-token prefill takes about ten minutes; 300 s cut such
/// streams mid-body and the bot reported `EventLoopException`.
pub(crate) const LIFETIME: u64 = 900;
const TOKEN_AUDIENCE: &str = "https://discord-link:8110/oauth/inference/token";
const ROTATE_AUDIENCE: &str = "https://discord-link:8110/oauth/inference/keys";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const PERIOD: u64 = 30 * 86400;
const PROPAGATION: u64 = 600;
const OVERLAP: u64 = 360;
pub(crate) fn private(path: PathBuf) -> Result<IdentityDatabase> {
    let metadata = std::fs::symlink_metadata(&path).map_err(|_| Error::Unavailable)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(Error::Unavailable);
    }
    IdentityDatabase::writer(path)
}
pub(crate) fn new_key(db: &Connection, now: u64, activate: u64) -> Result<()> {
    let mut seed = [0u8; 32];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| Error::Unavailable)?;
    let signer = Signer::seed(&seed, 24)?;
    let result=db.execute("INSERT INTO signing_keys(kid,seed,public,created,activate,registered) VALUES (?,?,?,?,?,1)",params![signer.kid,seed.as_slice(),signer.public().to_string(),now,activate]);
    seed.fill(0);
    result?;
    Ok(())
}
/// Keep exactly one active issuer key, pre-publish its successor, and expire overlap.
/// A store whose keys were all revoked or retired bootstraps a fresh key: revoked
/// material is never reused, so recovery needs no operator ceremony to resume service.
pub(crate) fn reconcile(db: &Connection, now: u64) -> Result<()> {
    let rows=db.prepare("SELECT kid,activate,registered FROM signing_keys WHERE revoked=0 AND retired IS NULL ORDER BY activate")?.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u64>(1)?,r.get::<_,bool>(2)?)))?.collect::<std::result::Result<Vec<_>,_>>()?;
    if rows.is_empty() {
        if db.query_row("SELECT count(*) FROM signing_keys", [], |r| {
            r.get::<_, u64>(0)
        })? > 0
        {
            eprintln!("inference issuer had no active signing key; bootstrapping a fresh one");
        }
        new_key(db, now, now)?;
        return Ok(());
    }
    let ready: Vec<_> = rows.iter().filter(|r| r.1 <= now && r.2).collect();
    let active = ready.last().ok_or(Error::Unavailable)?;
    for old in &ready[..ready.len() - 1] {
        db.execute(
            "UPDATE signing_keys SET retired=?,seed=NULL WHERE kid=?",
            params![now, old.0],
        )?;
    }
    if !rows.iter().any(|r| r.1 > now || !r.2) && now >= active.1 + PERIOD - PROPAGATION {
        new_key(db, now, now + PROPAGATION)?;
    }
    db.execute(
        "DELETE FROM signing_keys WHERE retired IS NOT NULL AND revoked=0 AND retired+?<=?",
        params![OVERLAP, now],
    )?;
    Ok(())
}
fn public_keys(db: &Connection, now: u64) -> Result<Value> {
    let keys=db.prepare("SELECT public FROM signing_keys WHERE revoked=0 AND (retired IS NULL OR retired+?>?) ORDER BY activate")?.query_map(params![OVERLAP,now],|r|r.get::<_,String>(0))?.map(|v|serde_json::from_str::<Value>(&v?).map_err(|_|Error::Unavailable)).collect::<Result<Vec<_>>>()?;
    if keys.is_empty() || keys.len() > 32 {
        return Err(Error::Unavailable);
    }
    Ok(json!({"keys":keys}))
}
/// Compact JSON with object keys sorted, matching `json.dumps(sort_keys=True, separators=(",", ":"))`.
pub(crate) fn canonical(value: &Value) -> Vec<u8> {
    fn write(value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                out.push(b'{');
                for (i, (k, v)) in entries.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    out.extend(serde_json::to_vec(k).unwrap_or_default());
                    out.push(b':');
                    write(v, out);
                }
                out.push(b'}');
            }
            Value::Array(items) => {
                out.push(b'[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write(v, out);
                }
                out.push(b']');
            }
            other => out.extend(serde_json::to_vec(other).unwrap_or_default()),
        }
    }
    let mut out = Vec::new();
    write(value, &mut out);
    out
}
pub(crate) fn valid_public(key: &Value) -> Result<()> {
    let map = key.as_object().ok_or(Error::Invalid)?;
    if map.len() != 6
        || key["kty"] != "OKP"
        || key["crv"] != "Ed25519"
        || key["alg"] != "EdDSA"
        || key["use"] != "sig"
    {
        return Err(Error::Invalid);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(key["x"].as_str().ok_or(Error::Invalid)?)
        .map_err(|_| Error::Invalid)?;
    if bytes.len() != 32 || key["kid"] != crate::safe::hex_prefix(Sha256::digest(bytes), 24) {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(crate) fn signed(
    token: &str,
    keys: &Value,
    kind: &str,
    issuer: &str,
    audience: &str,
    ttl: u64,
) -> Result<Value> {
    if token.len() > 8192 {
        return Err(Error::Denied);
    }
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::Denied);
    }
    let header = broker_authn::strict::parse(
        &URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| Error::Denied)?,
    )
    .map_err(|_| Error::Denied)?;
    if header.as_object().is_none_or(|v| v.len() != 3) {
        return Err(Error::Denied);
    }
    broker_authn::strict::parse(
        &URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| Error::Denied)?,
    )
    .map_err(|_| Error::Denied)?;
    let claims = broker_authn::delegation::signed_for(token, keys, kind, issuer, audience)
        .map_err(|_| Error::Denied)?;
    let iat = claims["iat"].as_u64().ok_or(Error::Denied)?;
    let exp = claims["exp"].as_u64().ok_or(Error::Denied)?;
    if exp <= iat
        || exp - iat > ttl
        || claims["jti"]
            .as_str()
            .is_none_or(|s| !(16..=64).contains(&s.len()))
    {
        return Err(Error::Denied);
    }
    Ok(claims)
}
pub(crate) struct Inference {
    clients: IdentityDatabase,
    keys: IdentityDatabase,
    identity: IdentityDatabase,
    revocations: PathBuf,
    model: String,
    maximum: u64,
    policy: PolicySet,
}
impl Inference {
    pub(crate) fn open(root: &Path) -> Result<Self> {
        let clients = private(root.join("inference/clients.sqlite3"))?;
        let keys = private(root.join("inference/issuer.sqlite3"))?;
        keys.lock()?.execute_batch("PRAGMA secure_delete=ON")?;
        let model = std::env::var("LINK_INFERENCE_MODEL").map_err(|_| Error::Unavailable)?;
        if model.is_empty() {
            return Err(Error::Unavailable);
        }
        let maximum = std::env::var("LINK_INFERENCE_MAX_TOKENS")
            .unwrap_or_else(|_| "16384".into())
            .parse()
            .map_err(|_| Error::Unavailable)?;
        if !(1..=32768).contains(&maximum) {
            return Err(Error::Unavailable);
        }
        let policy=PolicySet::from_str(r#"permit(principal, action == Action::"model.list", resource) when {principal.client == "discord-bot"}; permit(principal, action == Action::"model.invoke", resource) when {principal.client == "discord-bot" && ["reader", "operator", "admin"].contains(principal.tier)};"#).map_err(|_|Error::Unavailable)?;
        Ok(Self {
            clients,
            keys,
            identity: IdentityDatabase::writer(root.join("bindings.sqlite"))?,
            revocations: PathBuf::from(
                std::env::var("AUTH_REVOCATIONS_FILE").map_err(|_| Error::Unavailable)?,
            ),
            model,
            maximum,
            policy,
        })
    }
    pub(crate) fn reconcile(&self) -> Result<()> {
        let mut db = self.keys.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        reconcile(&tx, jsonwebtoken::get_current_timestamp())?;
        tx.commit()?;
        Ok(())
    }
    fn authenticate(&self, assertion: &str, audience: &str) -> Result<(u64, Value)> {
        let (_, generation, claims) = crate::identity_workload::authenticate(
            &self.clients,
            assertion,
            audience,
            Some("discord-bot"),
        )?;
        Ok((generation, claims))
    }
    fn profile(&self, db: &Connection, id: &str, admitted: u64) -> Result<(String, String)> {
        if id.is_empty()
            || id.len() > 32
            || !id.bytes().all(|v| v.is_ascii_digit())
            || admitted > now_ns()?
        {
            return Err(Error::Denied);
        }
        let person = live(db, id)?;
        current(db, &[&person.alias, &person.principal], admitted)?;
        crate::task_auth::require_current(
            &self.revocations,
            &[&person.alias, &person.principal],
            admitted,
        )?;
        Ok((person.principal, person.tier))
    }
    fn decision(&self, client: &str, tier: &str, operation: &str) -> Result<()> {
        let entities=Entities::from_json_value(json!([{"uid":{"type":"User","id":"caller"},"attrs":{"client":client,"tier":tier},"parents":[]}]),None).map_err(|_|Error::Unavailable)?;
        let request = Request::new(
            "User::\"caller\"".parse().map_err(|_| Error::Invalid)?,
            format!("Action::{}", json!(operation))
                .parse()
                .map_err(|_| Error::Invalid)?,
            format!("Model::{}", json!(self.model))
                .parse()
                .map_err(|_| Error::Invalid)?,
            Context::empty(),
            None,
        )
        .map_err(|_| Error::Invalid)?;
        if Authorizer::new()
            .is_authorized(&request, &self.policy, &entities)
            .decision()
            != Decision::Allow
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub(crate) fn value(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        bytes: &[u8],
    ) -> Result<Value> {
        if bytes.len() > 16384 {
            return Err(Error::Invalid);
        }
        let now = jsonwebtoken::get_current_timestamp();
        if method == Method::GET && path == "/oauth/inference/jwks" {
            let mut db = self.keys.lock()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            reconcile(&tx, now)?;
            let keys = public_keys(&tx, now)?;
            tx.commit()?;
            return Ok(keys);
        }
        if method != Method::POST {
            return Err(Error::Invalid);
        }
        if path == "/oauth/inference/token" {
            let pairs: Vec<(String, String)> =
                serde_urlencoded::from_bytes(bytes).map_err(|_| Error::Invalid)?;
            let data: std::collections::BTreeMap<_, _> = pairs.iter().cloned().collect();
            if data.len() != pairs.len()
                || data.keys().any(|k| {
                    ![
                        "grant_type",
                        "client_id",
                        "client_assertion_type",
                        "client_assertion",
                        "scope",
                        "discord_id",
                        "admitted_ns",
                    ]
                    .contains(&k.as_str())
                })
                || data.get("grant_type").map(String::as_str) != Some("client_credentials")
                || data.get("client_id").map(String::as_str) != Some("discord-bot")
                || data.get("client_assertion_type").map(String::as_str) != Some(ASSERTION_TYPE)
            {
                return Err(Error::Denied);
            }
            let (generation, _) = self.authenticate(
                data.get("client_assertion").ok_or(Error::Denied)?,
                TOKEN_AUDIENCE,
            )?;
            let scope = data.get("scope").ok_or(Error::Denied)?;
            if !["model.list", "model.invoke"].contains(&scope.as_str()) {
                return Err(Error::Denied);
            }
            let mut db = self.identity.lock()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (mut principal, mut tier) = ("discord-bot".to_string(), String::new());
            let mut context = json!({});
            if scope == "model.invoke" {
                let id = data.get("discord_id").ok_or(Error::Denied)?;
                let admitted: u64 = data
                    .get("admitted_ns")
                    .ok_or(Error::Denied)?
                    .parse()
                    .map_err(|_| Error::Denied)?;
                (principal, tier) = self.profile(&tx, id, admitted)?;
                context = json!({"discord_id":id,"admitted_ns":admitted});
            }
            self.decision("discord-bot", &tier, scope)?;
            let mut claims = json!({"iss":ISSUER,"aud":AUDIENCE,"sub":principal,"client_id":"discord-bot","generation":generation,"scope":scope,"model":self.model,"iat":now,"exp":now+LIFETIME,"jti":uuid::Uuid::new_v4().simple().to_string()});
            for (key, value) in context.as_object().ok_or(Error::Invalid)? {
                claims[key] = value.clone();
            }
            // Hold workload generation and identity snapshots through signing.
            let mut clients = self.clients.lock()?;
            let c = clients.transaction_with_behavior(TransactionBehavior::Immediate)?;
            self.generation(&c, generation)?;
            let mut keys = self.keys.lock()?;
            let k = keys.transaction_with_behavior(TransactionBehavior::Immediate)?;
            reconcile(&k, now)?;
            let (kid,mut seed):(String,Vec<u8>)=k.query_row("SELECT kid,seed FROM signing_keys WHERE revoked=0 AND retired IS NULL AND registered=1 AND activate<=? ORDER BY activate DESC LIMIT 1",[now],|r|Ok((r.get(0)?,r.get(1)?)))?;
            let signer = Signer::seed(&seed, 24)?;
            seed.fill(0);
            if signer.kid != kid {
                return Err(Error::Unavailable);
            }
            let token = signer.sign("at+jwt", &claims)?;
            k.commit()?;
            c.commit()?;
            tx.commit()?;
            return Ok(
                json!({"access_token":token,"token_type":"Bearer","expires_in":LIFETIME,"scope":scope}),
            );
        }
        if path == "/oauth/inference/keys" {
            return crate::identity_workload::update_keys(
                &self.clients,
                bytes,
                ROTATE_AUDIENCE,
                Some("discord-bot"),
            );
        }
        let data = broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
        if path != "/oauth/inference/authorize" {
            return Err(Error::Invalid);
        }
        let token = crate::task_auth::bearer(headers)?;
        let mut keys = self.keys.lock()?;
        let k = keys.transaction_with_behavior(TransactionBehavior::Immediate)?;
        reconcile(&k, now)?;
        let claims = signed(
            token,
            &public_keys(&k, now)?,
            "at+jwt",
            ISSUER,
            AUDIENCE,
            LIFETIME,
        )?;
        k.commit()?;
        drop(keys);
        if claims["client_id"] != "discord-bot"
            || data.as_object().is_none_or(|v| v.len() != 2)
            || data["operation"] != claims["scope"]
            || data["model"] != claims["model"]
            || claims["model"] != self.model
        {
            return Err(Error::Denied);
        }
        let mut identity = self.identity.lock()?;
        let tx = identity.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let clients = self.clients.lock()?;
        self.generation(
            &clients,
            claims["generation"].as_u64().ok_or(Error::Denied)?,
        )?;
        let mut tier = String::new();
        if claims["scope"] == "model.invoke" {
            let (principal, t) = self.profile(
                &tx,
                claims["discord_id"].as_str().ok_or(Error::Denied)?,
                claims["admitted_ns"].as_u64().ok_or(Error::Denied)?,
            )?;
            if claims["sub"] != principal {
                return Err(Error::Denied);
            }
            tier = t;
        }
        self.decision(
            "discord-bot",
            &tier,
            claims["scope"].as_str().ok_or(Error::Denied)?,
        )?;
        tx.commit()?;
        Ok(
            json!({"active":true,"model":self.model,"expires_at":claims["exp"],"max_tokens":self.maximum,"principal":claims["sub"]}),
        )
    }
    fn generation(&self, db: &Connection, generation: u64) -> Result<()> {
        crate::identity_workload::current_generation(db, "discord-bot", generation)
    }
}

#[cfg(test)]
mod canonical_tests {
    use super::canonical;
    use serde_json::json;
    #[test]
    fn canonical_json_sorts_keys_like_python() {
        let value = json!([{"x": "abc", "kty": "OKP", "kid": "k", "alg": "EdDSA", "use": "sig", "crv": "Ed25519"}]);
        assert_eq!(
            String::from_utf8(canonical(&value)).unwrap(),
            r#"[{"alg":"EdDSA","crv":"Ed25519","kid":"k","kty":"OKP","use":"sig","x":"abc"}]"#
        );
    }
}
