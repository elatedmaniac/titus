// A test file: a failed assumption here is a failed test, so unwrap, expect and panic are the
// right tools, and a fixture's numbers and slices are written by hand.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::string_slice,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]
//! The agent proof the bot signs for a broker call (`discord-bot/app/data_broker.py`
//! `_proof`) against the verifier compiled into this binary
//! (`broker_authn::agent_proof::verify`): a valid proof passes once; a changed body, a
//! rewritten `body_sha256`, another signing key, a replay and an expired proof do not.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use broker_authn::agent_proof::verify;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex};

const ACCESS: &str = "access-token-fixture";
const GRANT: &str = "task-grant-fixture";
const BODY: &[u8] = br#"{"query":"q1","parameters":{}}"#;

struct Signer {
    pkcs8: Vec<u8>,
    public: Vec<u8>,
    kid: String,
}
impl Signer {
    fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .unwrap()
            .as_ref()
            .to_vec();
        let public = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec();
        let kid = format!("{:x}", Sha256::digest(&public))[..16].to_string();
        Self { pkcs8, public, kid }
    }
    fn jwks(&self) -> Value {
        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
            "kid": self.kid, "x": URL_SAFE_NO_PAD.encode(&self.public)}]})
    }
    /// Signs as `kid` (normally its own) over `claims`.
    fn sign(&self, kid: &str, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some("broker-agent-proof+jwt".into());
        header.kid = Some(kid.into());
        encode(&header, claims, &EncodingKey::from_ed_der(&self.pkcs8)).unwrap()
    }
}

fn digest(v: &[u8]) -> String {
    format!("{:x}", Sha256::digest(v))
}

/// The claims `data_broker._proof` writes, for `body`.
fn claims(body: &[u8]) -> Value {
    let now = jsonwebtoken::get_current_timestamp();
    json!({
        "iss": "discord-bot", "sub": "discord-bot", "aud": "capability-broker",
        "iat": now, "exp": now + 30,
        "jti": format!("{:032x}", uuid::Uuid::new_v4().as_u128()),
        "method": "POST", "path": "/invoke",
        "body_sha256": digest(body),
        "identity_sha256": digest(ACCESS.as_bytes()),
        "grant_sha256": digest(GRANT.as_bytes()),
    })
}

fn check(
    token: &str,
    keys: &Value,
    body: &[u8],
    replay: &Mutex<HashMap<String, u64>>,
) -> Option<u16> {
    verify(token, keys, body, ACCESS, GRANT, replay)
        .err()
        .map(|f| f.0)
}

#[test]
fn a_valid_proof_is_accepted_once() {
    let bot = Signer::new();
    let replay = Mutex::new(HashMap::new());
    let token = bot.sign(&bot.kid, &claims(BODY));
    assert_eq!(check(&token, &bot.jwks(), BODY, &replay), None);
    // The same proof again is a replay.
    assert_eq!(check(&token, &bot.jwks(), BODY, &replay), Some(401));
}

#[test]
fn the_body_cannot_change_under_the_proof() {
    let bot = Signer::new();
    let replay = Mutex::new(HashMap::new());
    let token = bot.sign(&bot.kid, &claims(BODY));
    let altered = br#"{"query":"q2","parameters":{}}"#;
    assert_eq!(check(&token, &bot.jwks(), altered, &replay), Some(401));
    // Refusal spent nothing: the honest request still passes.
    assert_eq!(check(&token, &bot.jwks(), BODY, &replay), None);
}

#[test]
fn a_rewritten_body_sha256_breaks_the_signature() {
    let bot = Signer::new();
    let replay = Mutex::new(HashMap::new());
    let altered = br#"{"query":"q2","parameters":{}}"#;
    let token = bot.sign(&bot.kid, &claims(BODY));
    // Swap the payload segment for one claiming the altered body, keeping the signature.
    let mut forged = claims(BODY);
    forged["body_sha256"] = json!(digest(altered));
    let parts: Vec<&str> = token.split('.').collect();
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap());
    let tampered = format!("{}.{}.{}", parts[0], payload, parts[2]);
    assert_eq!(check(&tampered, &bot.jwks(), altered, &replay), Some(401));
}

#[test]
fn a_proof_signed_by_another_key_is_refused() {
    let bot = Signer::new();
    let other = Signer::new();
    let replay = Mutex::new(HashMap::new());
    // Claiming the bot's kid, signed with another key.
    let token = other.sign(&bot.kid, &claims(BODY));
    assert_eq!(check(&token, &bot.jwks(), BODY, &replay), Some(401));
    // Under its own kid, which the trusted set does not hold.
    let token = other.sign(&other.kid, &claims(BODY));
    assert_eq!(check(&token, &bot.jwks(), BODY, &replay), Some(401));
}

#[test]
fn expired_and_overlong_proofs_are_refused() {
    let bot = Signer::new();
    let replay = Mutex::new(HashMap::new());
    let now = jsonwebtoken::get_current_timestamp();
    let mut expired = claims(BODY);
    expired["iat"] = json!(now - 60);
    expired["exp"] = json!(now - 30);
    assert_eq!(
        check(&bot.sign(&bot.kid, &expired), &bot.jwks(), BODY, &replay),
        Some(401)
    );
    let mut long = claims(BODY);
    long["exp"] = json!(now + 31);
    assert_eq!(
        check(&bot.sign(&bot.kid, &long), &bot.jwks(), BODY, &replay),
        Some(401)
    );
    // Bound to the credentials too: another grant under the same proof is refused.
    let token = bot.sign(&bot.kid, &claims(BODY));
    assert!(verify(&token, &bot.jwks(), BODY, ACCESS, "another-grant", &replay).is_err());
}
