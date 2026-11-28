//! Bounded, coalesced JWKS refresh from an operator-configured endpoint.

use crate::{Config, Rejected, ServiceIdentity, token_key_id, verify};
use jsonwebtoken::jwk::{JwkSet, KeyAlgorithm, PublicKeyUse};
use serde::Deserialize;
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshConfig {
    pub url: String,
    pub ttl_seconds: u64,
    pub cooldown_seconds: u64,
    #[serde(default)]
    pub allow_loopback_http: bool,
}

struct Entry {
    binding: String,
    keys: Option<JwkSet>,
    expires: Instant,
    next_attempt: Instant,
}

pub struct KeyCache {
    client: reqwest::Client,
    entry: Mutex<Option<Entry>>,
}

impl KeyCache {
    pub fn new() -> Result<Self, reqwest::Error> {
        Self::with_ca(None)
    }

    pub fn with_ca(ca: Option<reqwest::Certificate>) -> Result<Self, reqwest::Error> {
        let mut client = reqwest::Client::builder();
        if let Some(ca) = ca {
            client = client.add_root_certificate(ca);
        }
        Ok(Self {
            client: client
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(2))
                .build()?,
            entry: Mutex::new(None),
        })
    }

    pub async fn authenticate(
        &self,
        mut config: Config,
        token: &str,
    ) -> Result<ServiceIdentity, Rejected> {
        if config.valid_until <= jsonwebtoken::get_current_timestamp() {
            return Err(Rejected::Unavailable);
        }
        let Some(refresh) = config.refresh.clone() else {
            return verify(&config, token);
        };
        let url = reqwest::Url::parse(&refresh.url).map_err(|_| Rejected::Unavailable)?;
        let loopback = url
            .host_str()
            .and_then(|h| h.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback());
        if !(url.scheme() == "https"
            || (refresh.allow_loopback_http && loopback && url.scheme() == "http"))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || !(1..=300).contains(&refresh.ttl_seconds)
            || !(1..=60).contains(&refresh.cooldown_seconds)
        {
            return Err(Rejected::Unavailable);
        }
        let kid = token_key_id(token)?;
        let binding = format!("{}|{:?}", config.issuer, refresh);
        let mut state = self.entry.lock().await;
        let now = Instant::now();
        if state.as_ref().is_none_or(|e| e.binding != binding) {
            *state = Some(Entry {
                binding,
                keys: None,
                expires: now,
                next_attempt: now,
            });
        }
        let entry = state.as_mut().ok_or(Rejected::Unavailable)?;
        let known = entry.keys.as_ref().is_some_and(|keys| {
            keys.keys
                .iter()
                .any(|k| k.common.key_id.as_deref() == Some(&kid))
        });
        if entry.expires > now && known {
            config.jwks = entry.keys.clone().ok_or(Rejected::Unavailable)?;
            return verify(&config, token);
        }
        if now < entry.next_attempt {
            return Err(if entry.expires > now {
                Rejected::InvalidToken
            } else {
                Rejected::Unavailable
            });
        }
        entry.next_attempt = now + Duration::from_secs(refresh.cooldown_seconds);
        let fetched = self.fetch(url, refresh.ttl_seconds).await;
        println!(
            "{{\"event\":\"jwks_refresh\",\"success\":{}}}",
            fetched.is_ok()
        );
        let (keys, ttl) = fetched?;
        entry.keys = Some(keys.clone());
        entry.expires = Instant::now() + Duration::from_secs(ttl);
        config.jwks = keys;
        verify(&config, token)
    }

    async fn fetch(&self, url: reqwest::Url, limit: u64) -> Result<(JwkSet, u64), Rejected> {
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| Rejected::Unavailable)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(Rejected::Unavailable);
        }
        let cache = response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let response_age = response
            .headers()
            .get("age")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let mut ttl = limit;
        for directive in cache.split(',').map(str::trim) {
            if let Some(max_age) = directive
                .strip_prefix("max-age=")
                .and_then(|n| n.trim_matches('"').parse::<u64>().ok())
            {
                ttl = ttl.min(max_age.saturating_sub(response_age));
            }
            if matches!(directive, "no-store" | "no-cache") {
                ttl = 0;
            }
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Rejected::Unavailable)? {
            if body.len() + chunk.len() > 65536 {
                return Err(Rejected::Unavailable);
            }
            body.extend(chunk);
        }
        let keys: JwkSet = serde_json::from_slice(&body).map_err(|_| Rejected::Unavailable)?;
        let mut ids = HashSet::new();
        if keys.keys.is_empty() || keys.keys.len() > 32 {
            return Err(Rejected::Unavailable);
        }
        for key in &keys.keys {
            if !ids.insert(
                key.common
                    .key_id
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or(Rejected::Unavailable)?,
            ) {
                return Err(Rejected::Unavailable);
            }
        }
        if !keys.keys.iter().any(|k| {
            k.common.key_algorithm == Some(KeyAlgorithm::RS256)
                && k.common.public_key_use == Some(PublicKeyUse::Signature)
        }) {
            return Err(Rejected::Unavailable);
        }
        Ok((keys, ttl))
    }
}
