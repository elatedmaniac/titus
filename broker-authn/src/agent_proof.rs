//! Agent proof binds the exact request and both credentials to a trusted workload key.
use crate::runtime::Failure;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::Jwk};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

pub fn verify(
    token: &str,
    keys: &Value,
    body: &[u8],
    access: &str,
    grant: &str,
    replay: &Mutex<HashMap<String, u64>>,
) -> Result<(), Failure> {
    let fail = || Failure(401, "invalid_agent_proof");
    if token.len() > 4096 {
        return Err(fail());
    }
    let header = decode_header(token).map_err(|_| fail())?;
    if header.alg != Algorithm::EdDSA
        || header.typ.as_deref() != Some("broker-agent-proof+jwt")
        || header.jku.is_some()
        || header.jwk.is_some()
        || header.x5u.is_some()
    {
        return Err(fail());
    }
    let kid = header.kid.ok_or_else(fail)?;
    let matching: Vec<_> = keys["keys"]
        .as_array()
        .ok_or_else(fail)?
        .iter()
        .filter(|k| k["kid"].as_str() == Some(&kid))
        .collect();
    if matching.len() != 1 {
        return Err(fail());
    }
    let jwk = matching[0];
    if jwk["kty"] != "OKP"
        || jwk["crv"] != "Ed25519"
        || jwk["alg"] != "EdDSA"
        || jwk["use"] != "sig"
        || jwk.get("d").is_some()
    {
        return Err(fail());
    }
    let key: Jwk = serde_json::from_value(jwk.clone()).map_err(|_| fail())?;
    let key = DecodingKey::from_jwk(&key).map_err(|_| fail())?;
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.leeway = 0;
    validation.validate_nbf = true;
    validation.set_issuer(&["discord-bot"]);
    validation.set_audience(&["capability-broker"]);
    validation.set_required_spec_claims(&["iss", "aud", "sub", "iat", "exp", "jti"]);
    let claims = decode::<Value>(token, &key, &validation)
        .map_err(|_| fail())?
        .claims;
    let now = jsonwebtoken::get_current_timestamp();
    let issued = claims["iat"].as_u64().ok_or_else(fail)?;
    let expires = claims["exp"].as_u64().ok_or_else(fail)?;
    let jti = claims["jti"]
        .as_str()
        .filter(|v| v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(fail)?;
    let digest = |v: &[u8]| format!("{:x}", Sha256::digest(v));
    if claims["sub"] != "discord-bot"
        || claims["aud"] != "capability-broker"
        || claims["method"] != "POST"
        || claims["path"] != "/invoke"
        || claims["body_sha256"] != digest(body)
        || claims["identity_sha256"] != digest(access.as_bytes())
        || claims["grant_sha256"] != digest(grant.as_bytes())
        || issued > now
        || expires <= issued
        || expires <= now
        || expires - issued > 30
    {
        return Err(fail());
    }
    let mut replay = replay
        .lock()
        .map_err(|_| Failure(503, "proof_state_unavailable"))?;
    replay.retain(|_, expiry| *expiry > now);
    if replay.contains_key(jti) {
        return Err(fail());
    }
    if replay.len() >= 4096 {
        return Err(Failure(429, "proof_capacity"));
    }
    replay.insert(jti.into(), expires);
    Ok(())
}
