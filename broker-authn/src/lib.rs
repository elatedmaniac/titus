//! OAuth service identity verification; resource authorization remains a separate gate.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, jwk::JwkSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod adapters;
pub use adapters::GraphAdapter;
pub mod agent_proof;
pub mod delegation;
mod inference;
pub mod managed_graph;
mod production;
pub mod refresh;
pub mod runtime;
pub mod strict;
pub mod tls;
pub mod workload;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub subject: String,
    pub actor: String,
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    #[default]
    Keycloak,
    GoogleUser,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub profile: Profile,
    pub issuer: String,
    pub audience: String,
    pub required_scope: String,
    pub valid_until: u64,
    pub max_token_lifetime: u64,
    pub clients: BTreeMap<String, Client>,
    pub jwks: JwkSet,
    #[serde(default)]
    pub refresh: Option<refresh::RefreshConfig>,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    azp: String,
    typ: String,
    scope: String,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
struct GoogleClaims {
    sub: String,
    aud: String,
    azp: Option<String>,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Debug, Serialize)]
pub struct ServiceIdentity {
    actor: String,
    client_id: String,
    expires_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    google_subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issued_at: Option<u64>,
}

impl ServiceIdentity {
    pub fn google_identity(&self) -> Option<(&str, u64)> {
        self.google_subject.as_deref().zip(self.issued_at)
    }
    pub fn actor(&self) -> &str {
        &self.actor
    }
}

#[derive(Debug, PartialEq)]
pub enum Rejected {
    InvalidToken,
    Unavailable,
}

pub fn token_key_id(token: &str) -> Result<String, Rejected> {
    if token.len() > 8192 {
        return Err(Rejected::InvalidToken);
    }
    let raw = URL_SAFE_NO_PAD
        .decode(token.split('.').next().unwrap_or_default())
        .map_err(|_| Rejected::InvalidToken)?;
    let header: ProfileHeader = serde_json::from_slice(&raw).map_err(|_| Rejected::InvalidToken)?;
    if header.alg != "RS256" || header.typ != "JWT" {
        return Err(Rejected::InvalidToken);
    }
    Ok(header.kid)
}

pub fn verify(config: &Config, token: &str) -> Result<ServiceIdentity, Rejected> {
    let now = jsonwebtoken::get_current_timestamp();
    if config.valid_until <= now || config.clients.is_empty() {
        return Err(Rejected::Unavailable);
    }
    if token.is_empty() || token.len() > 8192 {
        return Err(Rejected::InvalidToken);
    }
    let encoded_header = token.split('.').next().ok_or(Rejected::InvalidToken)?;
    let raw_header = URL_SAFE_NO_PAD
        .decode(encoded_header)
        .map_err(|_| Rejected::InvalidToken)?;
    let header: ProfileHeader =
        serde_json::from_slice(&raw_header).map_err(|_| Rejected::InvalidToken)?;
    // This is an explicit Keycloak access-token profile, not an arbitrary JWT profile.
    if header.alg != "RS256" || header.typ != "JWT" {
        return Err(Rejected::InvalidToken);
    }
    let kid = header.kid.as_str();
    let keys: Vec<_> = config
        .jwks
        .keys
        .iter()
        .filter(|key| key.common.key_id.as_deref() == Some(kid))
        .collect();
    if keys.len() != 1 {
        return Err(Rejected::InvalidToken);
    }
    if keys[0].common.key_algorithm != Some(jsonwebtoken::jwk::KeyAlgorithm::RS256)
        || keys[0].common.public_key_use != Some(jsonwebtoken::jwk::PublicKeyUse::Signature)
    {
        return Err(Rejected::InvalidToken);
    }
    let key = DecodingKey::from_jwk(keys[0]).map_err(|_| Rejected::Unavailable)?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 0;
    validation.validate_nbf = true;
    validation.set_issuer(&[&config.issuer]);
    validation.set_audience(&[&config.audience]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
    if config.profile == Profile::GoogleUser {
        if config.issuer != "https://accounts.google.com" || !config.required_scope.is_empty() {
            return Err(Rejected::Unavailable);
        }
        let claims = decode::<GoogleClaims>(token, &key, &validation)
            .map_err(|_| Rejected::InvalidToken)?
            .claims;
        let client = config
            .clients
            .get(&config.audience)
            .ok_or(Rejected::Unavailable)?;
        if claims.aud != config.audience
            || claims.azp.as_ref().is_some_and(|v| v != &config.audience)
            || claims.sub.is_empty()
            || claims.sub.len() > 255
            || claims.sub.chars().any(char::is_control)
            || !client.subject.is_empty()
            || claims.iat > now
            || claims.exp <= now
            || claims.exp <= claims.iat
            || claims.exp - claims.iat > config.max_token_lifetime
        {
            return Err(Rejected::InvalidToken);
        }
        return Ok(ServiceIdentity {
            actor: client.actor.clone(),
            client_id: config.audience.clone(),
            expires_at: claims.exp,
            google_subject: Some(claims.sub),
            issued_at: Some(claims.iat),
        });
    }
    let claims = decode::<Claims>(token, &key, &validation)
        .map_err(|_| Rejected::InvalidToken)?
        .claims;
    let client = config
        .clients
        .get(&claims.azp)
        .ok_or(Rejected::InvalidToken)?;
    if claims.sub != client.subject
        || claims.typ != "Bearer"
        || claims.iat > now
        || claims.exp <= now
        || claims.exp <= claims.iat
        || claims.exp - claims.iat > config.max_token_lifetime
        || !claims
            .scope
            .split_ascii_whitespace()
            .any(|s| s == config.required_scope)
    {
        return Err(Rejected::InvalidToken);
    }
    Ok(ServiceIdentity {
        actor: client.actor.clone(),
        client_id: claims.azp,
        expires_at: claims.exp,
        google_subject: None,
        issued_at: None,
    })
}
