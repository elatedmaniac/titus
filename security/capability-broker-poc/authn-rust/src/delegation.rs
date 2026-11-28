use crate::runtime::{Failure, text};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::Jwk};
use serde_json::Value;
use std::collections::HashSet;

pub struct Grant {
    pub principal: String,
    pub actor: String,
    pub task: String,
    pub expires: u64,
    pub issued_ns: u64,
}

pub fn signed(token: &str, keys: &Value, token_type: &str, issuer: &str) -> Result<Value, Failure> {
    signed_for(token, keys, token_type, issuer, "capability-broker")
}

pub fn signed_for(
    token: &str,
    keys: &Value,
    token_type: &str,
    issuer: &str,
    audience: &str,
) -> Result<Value, Failure> {
    let header = decode_header(token).map_err(|_| Failure(401, "invalid_grant"))?;
    if header.alg != Algorithm::EdDSA
        || header.typ.as_deref() != Some(token_type)
        || header.jku.is_some()
        || header.jwk.is_some()
        || header.x5u.is_some()
    {
        return Err(Failure(401, "invalid_grant"));
    }
    let kid = header.kid.ok_or(Failure(401, "invalid_grant"))?;
    let matching: Vec<_> = keys["keys"]
        .as_array()
        .ok_or(Failure(401, "invalid_grant"))?
        .iter()
        .filter(|k| k["kid"].as_str() == Some(&kid))
        .collect();
    if matching.len() != 1 {
        return Err(Failure(401, "invalid_grant"));
    }
    let key = matching[0];
    if key["kty"] != "OKP"
        || key["crv"] != "Ed25519"
        || key.get("d").is_some()
        || key.get("alg").is_some_and(|a| a != "EdDSA")
        || key.get("use").is_some_and(|a| a != "sig")
        || key
            .get("key_ops")
            .is_some_and(|a| a != &serde_json::json!(["verify"]))
    {
        return Err(Failure(401, "invalid_grant"));
    }
    let jwk: Jwk =
        serde_json::from_value(key.clone()).map_err(|_| Failure(401, "invalid_grant"))?;
    let key = DecodingKey::from_jwk(&jwk).map_err(|_| Failure(401, "invalid_grant"))?;
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.leeway = 0;
    validation.validate_nbf = true;
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[audience]);
    if token_type == "qdrant-dashboard-grant+jwt" {
        validation.set_required_spec_claims(&["iss", "sub", "aud", "iat", "exp"]);
    } else {
        validation.set_required_spec_claims(&["iss", "sub", "aud", "iat", "exp", "jti"]);
    }
    let claims = decode::<Value>(token, &key, &validation)
        .map_err(|_| Failure(401, "invalid_grant"))?
        .claims;
    if claims["aud"] != audience
        || claims["iat"]
            .as_u64()
            .is_none_or(|iat| iat > jsonwebtoken::get_current_timestamp())
    {
        return Err(Failure(401, "invalid_grant"));
    }
    Ok(claims)
}

pub fn grant(
    token: &str,
    keys: &Value,
    issuer: &str,
    actor: &str,
    operation: &str,
    resource: &str,
) -> Result<Grant, Failure> {
    let c = signed(token, keys, "beepboop-task+jwt", issuer)?;
    let validate = || -> Result<Grant, Failure> {
        let principal = text(&c["sub"], 512, false)?.to_owned();
        let delegated_actor = text(&c["actor"], 512, false)?;
        let task = text(&c["task_id"], 512, false)?.to_owned();
        text(&c["jti"], 512, false)?;
        let issued = c["iat"].as_u64().ok_or(Failure(401, "invalid_grant"))?;
        let expires = c["exp"].as_u64().ok_or(Failure(401, "invalid_grant"))?;
        let issued_ns = c["issued_ns"]
            .as_u64()
            .ok_or(Failure(401, "invalid_grant"))?;
        let deadline = c["task_deadline"]
            .as_u64()
            .ok_or(Failure(401, "invalid_grant"))?;
        let ops = c["operations"]
            .as_array()
            .ok_or(Failure(401, "invalid_grant"))?;
        let mut distinct = HashSet::new();
        for op in ops {
            distinct.insert(text(op, 128, false)?);
        }
        if delegated_actor != actor
            || c["resource"] != resource
            || !distinct.contains(operation)
            || distinct.contains("*")
            || distinct.len() != ops.len()
            || ops.is_empty()
            || ops.len() > 32
            || expires <= issued
            || expires - issued > 300
            || expires > deadline
            || issued_ns / 1_000_000_000 != issued
        {
            return Err(Failure(401, "invalid_grant"));
        }
        Ok(Grant {
            principal,
            actor: actor.to_owned(),
            task,
            expires,
            issued_ns,
        })
    };
    validate().map_err(|_| Failure(401, "invalid_grant"))
}
