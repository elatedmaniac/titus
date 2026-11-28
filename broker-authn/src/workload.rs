//! Short-lived workload credentials (docs/workload-credentials.md).
//!
//! A workload token is an audience-bound EdDSA JWT minted by the control plane's
//! identity issuer for one enrolled client. It replaces the static shared secrets
//! services used to present in `X-Service-Token` or `Authorization: Bearer`.
//! During the transition a verifier may still accept its static secret, but only
//! while that secret is configured, and every such acceptance is counted.
use crate::runtime::Failure;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub const TYPE: &str = "workload+jwt";
pub const ISSUER: &str = "urn:vulkan:workload-issuer";
pub const LIFETIME: u64 = 300;
/// Enrolled workload clients.
pub const CLIENTS: [&str; 3] = ["discord-bot", "docling-ingest", "rag-mcp"];

/// Audiences each client may request (contract table "Allowed audiences per client").
pub fn allowed_audiences(client: &str) -> &'static [&'static str] {
    match client {
        "discord-bot" => &[
            "identity",
            "ds-kernel",
            "docling-ingest",
            "control-plane",
            "rag-provisioner",
            "managed-graph",
        ],
        "docling-ingest" => &["rag-provisioner", "managed-graph", "control-plane"],
        // docling-ingest verifies rag-mcp itself (Python), with an acting task grant.
        "rag-mcp" => &["identity", "docling-ingest"],
        _ => &[],
    }
}

/// Static secrets accepted by the in-process managed-graph gateway.
pub static GATEWAY_STATIC: AtomicU64 = AtomicU64::new(0);

/// True when the presented value has the shape of a JWT rather than an opaque secret.
pub fn looks_like_token(value: &str) -> bool {
    value.len() > 64 && value.split('.').count() == 3 && value.starts_with("eyJ")
}

/// Verify a workload token for `audience` and return its subject.
///
/// Checks the header type and algorithm, the signature against every key in `keys`
/// (selected by `kid`, so a retiring signer key still verifies during its overlap),
/// issuer, audience, `exp`/`nbf` without leeway, a lifetime of at most 300 s, a
/// non-empty `jti`, and that the subject is one of `allowed`.
pub fn verify(
    token: &str,
    keys: &Value,
    audience: &str,
    allowed: &[&str],
) -> Result<String, Failure> {
    let denied = Failure(401, "invalid_workload_credential");
    if token.len() > 4096 {
        return Err(denied);
    }
    let claims = crate::delegation::signed_for(token, keys, TYPE, ISSUER, audience)
        .map_err(|_| Failure(401, "invalid_workload_credential"))?;
    let iat = claims["iat"]
        .as_u64()
        .ok_or(Failure(401, "invalid_workload_credential"))?;
    let exp = claims["exp"]
        .as_u64()
        .ok_or(Failure(401, "invalid_workload_credential"))?;
    if exp <= iat
        || exp - iat > LIFETIME
        || claims["jti"]
            .as_str()
            .is_none_or(|j| !(16..=64).contains(&j.len()))
        || claims["gen"].as_u64().is_none()
    {
        return Err(Failure(401, "invalid_workload_credential"));
    }
    let sub = claims["sub"].as_str().unwrap_or_default();
    if !allowed.contains(&sub) || !CLIENTS.contains(&sub) {
        return Err(Failure(403, "workload_not_allowed"));
    }
    Ok(sub.to_owned())
}

/// Constant-length comparison of a presented static secret.
pub fn static_matches(supplied: &str, expected: &str) -> bool {
    let expected = expected.trim();
    expected.len() >= 16
        && Sha256::digest(supplied.as_bytes()) == Sha256::digest(expected.as_bytes())
}

/// Workload verification keys from `AGENT_TOKEN_PUBLIC_KEY`-style configuration:
/// either a JWKS document or a single raw base64url Ed25519 public key.
pub fn keys_from(value: &str) -> Option<Value> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.starts_with('{') {
        let keys = crate::strict::parse(value.as_bytes()).ok()?;
        return keys["keys"].is_array().then_some(keys);
    }
    let raw = URL_SAFE_NO_PAD.decode(value).ok()?;
    if raw.len() != 32 {
        return None;
    }
    let kid = format!("{:x}", Sha256::digest(&raw))
        .chars()
        .take(16)
        .collect::<String>();
    Some(
        serde_json::json!({"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","x":value,"kid":kid}]}),
    )
}

pub fn gateway_static_accepted() {
    GATEWAY_STATIC.fetch_add(1, Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audience_table_matches_the_contract() {
        assert!(allowed_audiences("discord-bot").contains(&"ds-kernel"));
        assert!(!allowed_audiences("docling-ingest").contains(&"ds-kernel"));
        assert_eq!(
            allowed_audiences("rag-mcp"),
            &["identity", "docling-ingest"]
        );
        assert!(allowed_audiences("someone-else").is_empty());
    }
    #[test]
    fn static_secrets_and_tokens_are_distinguished() {
        assert!(!looks_like_token(&"a".repeat(48)));
        assert!(looks_like_token(&format!(
            "eyJ{}.{}.{}",
            "a".repeat(40),
            "b".repeat(40),
            "c"
        )));
        assert!(static_matches(&"k".repeat(32), &"k".repeat(32)));
        assert!(
            !static_matches("short", "short"),
            "too-short secrets never match"
        );
        assert!(!static_matches(&"k".repeat(32), &"j".repeat(32)));
    }
    #[test]
    fn public_keys_parse_from_raw_or_jwks() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let raw = URL_SAFE_NO_PAD.encode([3u8; 32]);
        assert_eq!(
            keys_from(&raw).unwrap()["keys"].as_array().unwrap().len(),
            1
        );
        assert!(keys_from(r#"{"keys":[]}"#).is_some());
        assert!(keys_from("").is_none());
        assert!(keys_from("not-a-key").is_none());
    }
}
