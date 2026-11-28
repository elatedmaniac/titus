//! Access browser verification with bounded key refresh and no header-only fallback.
use crate::{Error, Result};
use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde_json::Value;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub(crate) struct BrowserIdentity {
    issuer: String,
    audience: String,
    client: reqwest::Client,
    cache: Mutex<Cache>,
}
struct Cache {
    keys: Option<JwkSet>,
    expires: Instant,
    retry: Instant,
}
impl BrowserIdentity {
    pub(crate) fn from_environment() -> Result<Self> {
        let domain = std::env::var("LINK_CF_ACCESS_TEAM_DOMAIN").map_err(|_| Error::Unavailable)?;
        if !domain.ends_with(".cloudflareaccess.com")
            || !domain
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
        {
            return Err(Error::Unavailable);
        }
        let audience = std::env::var("LINK_CF_ACCESS_AUD").map_err(|_| Error::Unavailable)?;
        if audience.is_empty() {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            issuer: format!("https://{domain}"),
            audience,
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(3))
                .build()
                .map_err(|_| Error::Unavailable)?,
            cache: Mutex::new(Cache {
                keys: None,
                expires: Instant::now(),
                retry: Instant::now(),
            }),
        })
    }
    pub(crate) fn with_audience(audience: String) -> Result<Self> {
        if audience.is_empty() {
            return Err(Error::Unavailable);
        }
        let mut value = Self::from_environment()?;
        value.audience = audience;
        Ok(value)
    }
    pub(crate) async fn verify(&self, headers: &HeaderMap) -> Result<Value> {
        if headers.get_all("cf-access-jwt-assertion").iter().count() > 1 {
            return Err(Error::Denied);
        }
        let assertion = headers
            .get("cf-access-jwt-assertion")
            .map(|v| v.to_str().map(str::trim).map_err(|_| Error::Denied))
            .transpose()?;
        let cookies: Vec<_> = headers
            .get_all("cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|v| v.trim().strip_prefix("CF_Authorization="))
            .collect();
        if cookies.len() > 1 {
            return Err(Error::Denied);
        }
        let token = assertion
            .filter(|v| !v.is_empty())
            .or_else(|| cookies.first().copied())
            .ok_or(Error::Denied)?;
        if token.len() > 16384 {
            return Err(Error::Denied);
        }
        for component in token.split('.').take(2) {
            let bytes = URL_SAFE_NO_PAD
                .decode(component)
                .map_err(|_| Error::Denied)?;
            broker_authn::strict::parse(&bytes).map_err(|_| Error::Denied)?;
        }
        let header = decode_header(token).map_err(|_| Error::Denied)?;
        if header.alg != Algorithm::RS256 {
            return Err(Error::Denied);
        }
        let kid = header
            .kid
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .ok_or(Error::Denied)?;
        let keys = {
            let mut cache = self.cache.lock().await;
            let known = cache
                .keys
                .as_ref()
                .is_some_and(|set| set.find(&kid).is_some());
            if cache.expires <= Instant::now() || !known {
                if cache.retry > Instant::now() {
                    return Err(Error::Denied);
                }
                cache.retry = Instant::now() + Duration::from_secs(5);
                let mut response = self
                    .client
                    .get(format!("{}/cdn-cgi/access/certs", self.issuer))
                    .send()
                    .await
                    .map_err(|_| Error::Unavailable)?;
                if !response.status().is_success() {
                    return Err(Error::Unavailable);
                }
                let mut ttl = 300u64;
                let age = response
                    .headers()
                    .get("age")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                for item in response
                    .headers()
                    .get("cache-control")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .split(',')
                    .map(str::trim)
                {
                    if matches!(item, "no-store" | "no-cache") {
                        ttl = 0;
                    }
                    if let Some(value) = item
                        .strip_prefix("max-age=")
                        .and_then(|v| v.trim_matches('"').parse::<u64>().ok())
                    {
                        ttl = ttl.min(value.saturating_sub(age));
                    }
                }
                let mut bytes = Vec::new();
                while let Some(part) = response.chunk().await.map_err(|_| Error::Unavailable)? {
                    if bytes.len() + part.len() > 65536 {
                        return Err(Error::Unavailable);
                    }
                    bytes.extend_from_slice(&part);
                }
                let set: JwkSet = serde_json::from_slice(&bytes).map_err(|_| Error::Unavailable)?;
                let mut ids = std::collections::HashSet::new();
                if set.keys.is_empty()
                    || set.keys.len() > 32
                    || set.keys.iter().any(|k| {
                        k.common
                            .key_id
                            .as_ref()
                            .is_none_or(|id| !ids.insert(id.clone()))
                    })
                {
                    return Err(Error::Unavailable);
                }
                cache.keys = Some(set);
                cache.expires = Instant::now() + Duration::from_secs(ttl);
            }
            cache.keys.clone().ok_or(Error::Unavailable)?
        };
        let key = keys.find(&kid).ok_or(Error::Denied)?;
        let key = DecodingKey::from_jwk(key).map_err(|_| Error::Denied)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "iat", "aud", "iss", "sub"]);
        validation.leeway = 0;
        validation.validate_nbf = true;
        let mut claims = decode::<Value>(token, &key, &validation)
            .map_err(|_| Error::Denied)?
            .claims;
        let now = jsonwebtoken::get_current_timestamp();
        if claims["iat"].as_u64().is_none_or(|v| v > now) {
            return Err(Error::Denied);
        }
        let email = claims["email"]
            .as_str()
            .ok_or(Error::Denied)?
            .trim()
            .to_lowercase();
        if email.len() > 254
            || !email
                .split_once('@')
                .is_some_and(|(a, b)| !a.is_empty() && b.contains('.') && !b.contains('@'))
            || email
                .chars()
                .any(|v| v.is_whitespace() || "<>\"';/\\".contains(v))
        {
            return Err(Error::Denied);
        }
        if claims["sub"]
            .as_str()
            .is_none_or(|v| v.is_empty() || v.len() > 1024)
        {
            return Err(Error::Denied);
        }
        claims["email"] = email.into();
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    #[tokio::test]
    async fn signed_browser_tokens_require_signature_issuer_audience_and_time() {
        // Generate ephemeral keys; no private signing material is stored in source.
        let generated = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .unwrap();
        assert!(generated.status.success());
        let signing = EncodingKey::from_rsa_pem(&generated.stdout).unwrap();
        let mut modulus = Command::new("openssl")
            .args(["rsa", "-noout", "-modulus"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        modulus
            .stdin
            .take()
            .unwrap()
            .write_all(&generated.stdout)
            .unwrap();
        let output = modulus.wait_with_output().unwrap();
        assert!(output.status.success());
        let hex = std::str::from_utf8(&output.stdout)
            .unwrap()
            .trim()
            .strip_prefix("Modulus=")
            .unwrap();
        let n: Vec<u8> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let service = BrowserIdentity {
            issuer: "https://example.cloudflareaccess.com".into(),
            audience: "browser-test".into(),
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            cache: Mutex::new(Cache {
                keys: Some(
                    serde_json::from_value(json!({"keys":[{
                        "kty":"RSA","kid":"ephemeral","use":"sig","alg":"RS256",
                        "n":URL_SAFE_NO_PAD.encode(n),"e":"AQAB"
                    }]}))
                    .unwrap(),
                ),
                expires: Instant::now() + Duration::from_secs(60),
                retry: Instant::now() + Duration::from_secs(60),
            }),
        };
        let now = jsonwebtoken::get_current_timestamp();
        let claims = json!({"iss":service.issuer,"aud":service.audience,"sub":"test-subject",
            "iat":now,"exp":now+60,"email":"owner@example.com"});
        let header = Header {
            kid: Some("ephemeral".into()),
            ..Header::new(Algorithm::RS256)
        };
        let headers_for = |claims: &Value| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cf-access-jwt-assertion",
                encode(&header, claims, &signing).unwrap().parse().unwrap(),
            );
            headers
        };
        let headers = headers_for(&claims);
        assert_eq!(
            service.verify(&headers).await.unwrap()["sub"],
            "test-subject"
        );
        for (field, value) in [
            ("iss", json!("https://wrong.example.com")),
            ("aud", json!("wrong-audience")),
            ("exp", json!(now - 1)),
            ("iat", json!(now + 60)),
            ("nbf", json!(now + 60)),
            ("sub", json!("")),
        ] {
            let mut changed = claims.clone();
            changed[field] = value;
            assert!(
                service.verify(&headers_for(&changed)).await.is_err(),
                "{field}"
            );
        }
        let token = headers["cf-access-jwt-assertion"].to_str().unwrap();
        let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
        let mut changed = claims.clone();
        changed["sub"] = "forged-subject".into();
        parts[1] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&changed).unwrap());
        let mut forged = HeaderMap::new();
        forged.insert("cf-access-jwt-assertion", parts.join(".").parse().unwrap());
        assert!(service.verify(&forged).await.is_err());
        let mut duplicate = headers.clone();
        duplicate.append(
            "cf-access-jwt-assertion",
            headers["cf-access-jwt-assertion"].clone(),
        );
        assert!(service.verify(&duplicate).await.is_err());
    }
}
