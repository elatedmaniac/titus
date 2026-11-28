//! Production-only configuration and uncached identity authority transport.
use crate::{Config, runtime::Failure, strict};
use serde_json::Value;
use std::{io::Read, time::Duration};

pub fn secret(path: &str) -> Result<String, Failure> {
    let mut value = String::new();
    std::fs::File::open(path)
        .map_err(|_| Failure(503, "secret_unavailable"))?
        .take(8193)
        .read_to_string(&mut value)
        .map_err(|_| Failure(503, "secret_unavailable"))?;
    let value = value.trim();
    if value.is_empty() || value.len() > 8192 || value.chars().any(char::is_control) {
        return Err(Failure(503, "secret_unavailable"));
    }
    Ok(value.into())
}

pub fn validate(config: &Value, oauth: &Config) -> Result<(), &'static str> {
    let allowed = [
        "production",
        "policy_file",
        "schema_file",
        "query_registry",
        "neo4j_http_url",
        "neo4j_password_file",
        "oauth_config",
        "authority_url",
        "authority_token_file",
        "grant_issuer",
    ];
    if config.as_object().is_none_or(|m| {
        m.len() < allowed.len()
            || m.len() > allowed.len() + 2
            || m.keys()
                .any(|k| !allowed.contains(&k.as_str()) && k != "ca_file" && k != "agent_jwks_file")
    }) || config["production"] != true
        || config["grant_issuer"] != "discord-link"
        || allowed
            .iter()
            .filter(|k| **k != "production")
            .any(|k| config[k].as_str().is_none_or(str::is_empty))
    {
        return Err("invalid production configuration");
    }
    let authority = reqwest::Url::parse(
        config["authority_url"]
            .as_str()
            .ok_or("invalid production configuration")?,
    )
    .map_err(|_| "invalid authority URL")?;
    let db = reqwest::Url::parse(
        config["neo4j_http_url"]
            .as_str()
            .ok_or("invalid production configuration")?,
    )
    .map_err(|_| "invalid database URL")?;
    if authority.as_str() != "http://discord-link:8110/internal/broker-authority"
        && !(authority.scheme() == "https"
            && authority.path() == "/internal/broker-authority"
            && authority.username().is_empty()
            && authority.password().is_none()
            && authority.query().is_none()
            && authority.fragment().is_none())
    {
        return Err("authority must use the private identity service or HTTPS");
    }
    if db.username() != ""
        || db.password().is_some()
        || db.query().is_some()
        || db.fragment().is_some()
        || !matches!(db.scheme(), "http" | "https")
        || !db.path().starts_with("/db/")
    {
        return Err("invalid database binding");
    }
    if !oauth.issuer.starts_with("https://")
        || oauth.clients.is_empty()
        || oauth.clients.values().any(|c| c.actor != "discord-bot")
        || oauth.valid_until <= jsonwebtoken::get_current_timestamp()
        || oauth
            .refresh
            .as_ref()
            .is_none_or(|r| r.allow_loopback_http || !r.url.starts_with("https://"))
    {
        return Err("production OAuth issuer/client/refresh configuration required");
    }
    match oauth.profile {
        crate::Profile::Keycloak => {
            if oauth.audience != "capability-broker"
                || oauth.required_scope != "broker.invoke"
                || !(1..=300).contains(&oauth.max_token_lifetime)
                || oauth.clients.values().any(|c| c.subject.is_empty())
            {
                return Err("invalid service OAuth profile");
            }
        }
        crate::Profile::GoogleUser => {
            if oauth.issuer != "https://accounts.google.com"
                || !oauth.audience.ends_with(".apps.googleusercontent.com")
                || !oauth.required_scope.is_empty()
                || !(1..=3900).contains(&oauth.max_token_lifetime)
                || oauth.clients.len() != 1
                || oauth
                    .clients
                    .get(&oauth.audience)
                    .is_none_or(|c| !c.subject.is_empty())
                || config["agent_jwks_file"].as_str().is_none_or(str::is_empty)
            {
                return Err("Google user profile requires client audience and agent proof keys");
            }
        }
    }
    Ok(())
}

pub struct Authority {
    client: reqwest::Client,
    url: String,
    token_file: String,
}
impl Authority {
    pub fn new(config: &Value) -> Result<Self, Box<dyn std::error::Error>> {
        let mut client = reqwest::Client::builder();
        if let Some(ca) = certificate(config)? {
            client = client.add_root_certificate(ca);
        }
        Ok(Self {
            client: client
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(2))
                .build()?,
            url: config["authority_url"].as_str().unwrap_or_default().into(),
            token_file: config["authority_token_file"]
                .as_str()
                .unwrap_or_default()
                .into(),
        })
    }
    pub async fn snapshot(&self) -> Result<Value, Failure> {
        let token = secret(&self.token_file)?;
        if token.len() < 32 {
            return Err(Failure(503, "authority_unavailable"));
        }
        let mut response = self
            .client
            .get(&self.url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| Failure(503, "authority_unavailable"))?;
        if !response.status().is_success() {
            return Err(Failure(503, "authority_unavailable"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Failure(503, "authority_unavailable"))?
        {
            if bytes.len() + chunk.len() > 65536 {
                return Err(Failure(503, "authority_unavailable"));
            }
            bytes.extend(chunk);
        }
        let state = strict::parse(&bytes).map_err(|_| Failure(503, "authority_unavailable"))?;
        let now = jsonwebtoken::get_current_timestamp();
        let issued = state["issued_at"]
            .as_u64()
            .ok_or(Failure(503, "authority_unavailable"))?;
        let until = state["valid_until"]
            .as_u64()
            .ok_or(Failure(503, "authority_unavailable"))?;
        if issued > now
            || until <= now
            || until > issued.saturating_add(5)
            || !state["principals"].is_object()
            || !state["resources"].is_object()
            || !state["grant_jwks"]["keys"].is_array()
        {
            return Err(Failure(503, "authority_unavailable"));
        }
        Ok(state)
    }
}

pub fn certificate(
    config: &Value,
) -> Result<Option<reqwest::Certificate>, Box<dyn std::error::Error>> {
    match config.get("ca_file") {
        None => Ok(None),
        Some(path) => {
            let mut bytes = Vec::new();
            std::fs::File::open(path.as_str().ok_or("invalid CA path")?)?
                .take(65537)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 65536 {
                return Err("CA file too large".into());
            }
            Ok(Some(reqwest::Certificate::from_pem(&bytes)?))
        }
    }
}
