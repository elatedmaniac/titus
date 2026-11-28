//! Existing Ed25519 wire contracts, without exporting private key material.
//!
//! The issuer may hold several seeds at once: the first configured key signs,
//! every configured key is published for verification. Rotation adds the next
//! key behind the current one, waits for every consumer to trust the published
//! set, promotes it to the front, then drops the retired seed after the longest
//! token lifetime has elapsed.
use crate::{Error, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) struct Signer {
    key: Ed25519KeyPair,
    pub(crate) kid: String,
    /// Previous keys still accepted by this service's own verifiers.
    retiring: Vec<Signer>,
}
fn decode_seed(value: &str) -> Result<Vec<u8>> {
    let seed = URL_SAFE_NO_PAD
        .decode(value.trim().trim_end_matches('='))
        .map_err(|_| Error::Unavailable)?;
    if seed.len() != 32 {
        return Err(Error::Unavailable);
    }
    Ok(seed)
}
impl Signer {
    pub(crate) fn seed(seed: &[u8], kid_len: usize) -> Result<Self> {
        let key = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| Error::Unavailable)?;
        let kid = crate::safe::hex_prefix(Sha256::digest(key.public_key().as_ref()), kid_len);
        Ok(Self {
            key,
            kid,
            retiring: Vec::new(),
        })
    }
    /// One active seed followed by any number of retiring seeds.
    pub(crate) fn seeds(values: &[String], kid_len: usize) -> Result<Self> {
        let mut signers = Vec::new();
        for value in values {
            let mut seed = decode_seed(value)?;
            let signer = Self::seed(&seed, kid_len);
            seed.fill(0);
            signers.push(signer?);
        }
        if signers.is_empty() || signers.len() > 8 {
            return Err(Error::Unavailable);
        }
        let mut active = signers.remove(0);
        if signers.iter().any(|s| s.kid == active.kid)
            || signers
                .iter()
                .enumerate()
                .any(|(i, s)| signers[..i].iter().any(|o| o.kid == s.kid))
        {
            return Err(Error::Unavailable);
        }
        active.retiring = signers;
        Ok(active)
    }
    /// `LINK_TOKEN_SIGNING_KEYS` (active first, comma or whitespace separated)
    /// supersedes the single legacy `LINK_TOKEN_SIGNING_KEY`.
    pub(crate) fn configured() -> Result<Self> {
        if let Ok(list) = std::env::var("LINK_TOKEN_SIGNING_KEYS")
            && !list.trim().is_empty()
        {
            let values: Vec<String> = list
                .split([',', ' ', '\n', '\t'])
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect();
            return Self::seeds(&values, 16);
        }
        let value = std::env::var("LINK_TOKEN_SIGNING_KEY").map_err(|_| Error::Unavailable)?;
        Self::seeds(&[value], 16)
    }
    pub(crate) fn public(&self) -> Value {
        json!({"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":self.kid,"x":URL_SAFE_NO_PAD.encode(self.key.public_key().as_ref())})
    }
    /// Every key tokens may currently carry: active first, then retiring.
    pub(crate) fn jwks(&self) -> Value {
        let mut keys = vec![self.public()];
        keys.extend(self.retiring.iter().map(Signer::public));
        json!({"keys":keys})
    }
    pub(crate) fn sign(&self, kind: &str, claims: &Value) -> Result<String> {
        let header = json!({"alg":"EdDSA","kid":self.kid,"typ":kind});
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|_| Error::Invalid)?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).map_err(|_| Error::Invalid)?)
        );
        Ok(format!(
            "{message}.{}",
            URL_SAFE_NO_PAD.encode(self.key.sign(message.as_bytes()).as_ref())
        ))
    }
}
pub(crate) fn now_ns() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_nanos()
        .try_into()
        .map_err(|_| Error::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seed(fill: u8) -> String {
        URL_SAFE_NO_PAD.encode([fill; 32])
    }
    #[test]
    fn first_seed_signs_and_every_seed_is_published() {
        let signer = Signer::seeds(&[seed(1), seed(2)], 16).unwrap();
        let only = Signer::seeds(&[seed(1)], 16).unwrap();
        assert_eq!(signer.kid, only.kid);
        let keys = signer.jwks();
        assert_eq!(keys["keys"].as_array().unwrap().len(), 2);
        assert_eq!(keys["keys"][0]["kid"], signer.kid);
        let token = signer
            .sign("strands+jwt", &json!({"iss":"discord-link","sub":"a@b.c","aud":"discord-link","iat":1,"exp":u64::MAX/4,"jti":"x"}))
            .unwrap();
        assert!(
            broker_authn::delegation::signed_for(
                &token,
                &keys,
                "strands+jwt",
                "discord-link",
                "discord-link"
            )
            .is_ok()
        );
        // A consumer that only trusts the retiring key refuses the new signer.
        let retiring = Signer::seeds(&[seed(2)], 16).unwrap();
        assert!(
            broker_authn::delegation::signed_for(
                &token,
                &retiring.jwks(),
                "strands+jwt",
                "discord-link",
                "discord-link"
            )
            .is_err()
        );
        // A token minted by the retiring key still verifies against the full set.
        let old = retiring
            .sign("strands+jwt", &json!({"iss":"discord-link","sub":"a@b.c","aud":"discord-link","iat":1,"exp":u64::MAX/4,"jti":"x"}))
            .unwrap();
        assert!(
            broker_authn::delegation::signed_for(
                &old,
                &keys,
                "strands+jwt",
                "discord-link",
                "discord-link"
            )
            .is_ok()
        );
    }
    #[test]
    fn duplicate_or_malformed_seeds_are_refused() {
        assert!(Signer::seeds(&[seed(1), seed(1)], 16).is_err());
        assert!(Signer::seeds(&[], 16).is_err());
        assert!(Signer::seeds(&["short".into()], 16).is_err());
    }
}
