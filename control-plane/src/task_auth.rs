//! Existing task-grant contract, with live roster and revocation projections.
use crate::{Error, Result};
use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cedar_policy::{Authorizer, Context, Decision, Entities, PolicySet, Request};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    str::FromStr,
};

pub struct TaskAuth {
    keys: Value,
    /// Task-grant keys plus the in-process signer set, for workload tokens.
    workload_keys: Value,
    roster: PathBuf,
    revocations: PathBuf,
    policy: PolicySet,
}
pub struct Identity {
    pub principal: String,
    pub alias: String,
}
impl TaskAuth {
    pub fn new(key: &str, roster: PathBuf, revocations: PathBuf) -> Result<Self> {
        let keys = if key.trim_start().starts_with('{') {
            broker_authn::strict::parse(key.as_bytes()).map_err(|_| Error::Unavailable)?
        } else {
            let raw = URL_SAFE_NO_PAD
                .decode(key.trim())
                .map_err(|_| Error::Unavailable)?;
            if raw.len() != 32 {
                return Err(Error::Unavailable);
            }
            json!({"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","x":key.trim(),"kid":crate::safe::hex_prefix(Sha256::digest(raw), 16)}]})
        };
        let policy=PolicySet::from_str("permit(principal,action,resource) when {principal.tier == \"admin\" && principal.id == resource.owner};").map_err(|_|Error::Unavailable)?;
        Ok(Self {
            workload_keys: crate::workload::verification_keys(Some(&keys)),
            keys,
            roster,
            revocations,
            policy,
        })
    }
    /// Keys accepted for workload tokens presented alongside task grants.
    pub fn workload_keys(&self) -> &Value {
        &self.workload_keys
    }
    pub fn signed(&self, token: &str, kind: &str, audience: &str) -> Result<Value> {
        broker_authn::delegation::signed_for(token, &self.keys, kind, "discord-link", audience)
            .map_err(|_| Error::Denied)
    }
    pub fn current(&self, subject: &str, issued_ns: u64) -> Result<()> {
        self.current_all(&[subject], issued_ns)
    }
    pub(crate) fn current_all(&self, subjects: &[&str], issued_ns: u64) -> Result<()> {
        require_current(&self.revocations, subjects, issued_ns)
    }

    fn tier(&self, alias: &str) -> Result<String> {
        let input = std::fs::read_to_string(&self.roster).map_err(|_| Error::Unavailable)?;
        let mut values = HashMap::new();
        for line in input.lines() {
            let fields: Vec<_> = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            if fields.is_empty() {
                continue;
            }
            if fields.len() > 2 || !fields[0].contains('@') {
                return Err(Error::Unavailable);
            }
            let email = fields[0].to_lowercase();
            let tier = match fields.get(1).map(|v| v.to_lowercase()).as_deref() {
                None => "reader",
                Some("contributor") => "operator",
                Some("reader") => "reader",
                Some("operator") => "operator",
                Some("admin") => "admin",
                _ => return Err(Error::Unavailable),
            }
            .to_owned();
            if values
                .insert(email, tier.clone())
                .is_some_and(|old| old != tier)
            {
                return Err(Error::Unavailable);
            }
        }
        if values.is_empty() {
            return Err(Error::Unavailable);
        }
        Ok(values.get(alias).cloned().unwrap_or_default())
    }
    pub fn authorize(
        &self,
        headers: &HeaderMap,
        action: &str,
        graph: Option<&str>,
        owner: Option<&str>,
    ) -> Result<Identity> {
        // Transition only: the static files are honoured while they exist.
        let (actor_path, audience, verifier) = if graph.is_some() {
            (
                "/run/graph-broker/token",
                "managed-graph",
                crate::workload::Verifier::ManagedGraphResolver,
            )
        } else {
            (
                "/run/secrets/graph-actor-token",
                "rag-provisioner",
                crate::workload::Verifier::RagProvisioner,
            )
        };
        let caller = crate::workload::authenticate(
            headers,
            "x-service-token",
            false,
            &self.workload_keys,
            audience,
            crate::workload::route_clients(audience),
            &[(&crate::workload::Secret::file(actor_path), verifier)],
        )?;
        let token = bearer(headers)?;
        let claims = self.signed(
            token,
            "beepboop-task+jwt",
            if graph.is_some() {
                "managed-graph"
            } else {
                "rag-provisioner"
            },
        )?;
        let text = |key: &str| -> Result<&str> {
            claims[key]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 512)
                .ok_or(Error::Denied)
        };
        let principal = text("sub")?;
        if uuid::Uuid::parse_str(principal).is_err() {
            return Err(Error::Denied);
        }
        let alias = text("storage_alias")?;
        let valid_alias = alias.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !domain.contains('@')
                && domain
                    .rsplit_once('.')
                    .is_some_and(|(left, right)| !left.is_empty() && !right.is_empty())
        });
        if !valid_alias || alias.chars().any(char::is_whitespace) {
            return Err(Error::Denied);
        }
        text("task_id")?;
        text("jti")?;
        let issued = claims["iat"].as_u64().ok_or(Error::Denied)?;
        let expires = claims["exp"].as_u64().ok_or(Error::Denied)?;
        let issued_ns = claims["issued_ns"].as_u64().ok_or(Error::Denied)?;
        let deadline = claims["task_deadline"].as_u64().ok_or(Error::Denied)?;
        let operations = claims["operations"].as_array().ok_or(Error::Denied)?;
        let mut distinct = HashSet::new();
        for op in operations {
            let op = op
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 128 && *s != "*")
                .ok_or(Error::Denied)?;
            if !distinct.insert(op) {
                return Err(Error::Denied);
            }
        }
        let resource = graph
            .map(|id| format!("graph:{id}"))
            .unwrap_or_else(|| format!("graphs:{principal}"));
        caller.acts_as(text("actor")?, audience)?;
        if text("actor")? != "discord-bot"
            || claims["resource"] != resource
            || !distinct.contains(action)
            || distinct.len() > 32
            || expires <= issued
            || expires - issued > 300
            || expires > deadline
            || issued_ns / 1_000_000_000 != issued
        {
            return Err(Error::Denied);
        }
        self.current(principal, issued_ns)?;
        self.current(alias, issued_ns)?;
        let entities=Entities::from_json_value(json!([
            {"uid":{"type":"User","id":"caller"},"attrs":{"id":principal,"tier":self.tier(alias)?},"parents":[]},
            {"uid":{"type":"Graph","id":"target"},"attrs":{"owner":owner.unwrap_or(principal)},"parents":[]}
        ]),None).map_err(|_|Error::Unavailable)?;
        let request = Request::new(
            "User::\"caller\"".parse().map_err(|_| Error::Unavailable)?,
            format!("Action::{}", json!(action))
                .parse()
                .map_err(|_| Error::Unavailable)?,
            "Graph::\"target\""
                .parse()
                .map_err(|_| Error::Unavailable)?,
            Context::empty(),
            None,
        )
        .map_err(|_| Error::Unavailable)?;
        if Authorizer::new()
            .is_authorized(&request, &self.policy, &entities)
            .decision()
            != Decision::Allow
        {
            return Err(Error::Denied);
        }
        Ok(Identity {
            principal: principal.into(),
            alias: alias.into(),
        })
    }
}
pub fn bearer(headers: &HeaderMap) -> Result<&str> {
    if headers.get_all("authorization").iter().count() != 1 {
        return Err(Error::Denied);
    }
    headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| !s.is_empty() && s.len() <= 8192)
        .ok_or(Error::Denied)
}
pub fn credential(headers: &HeaderMap, name: &str, expected: &str) -> Result<()> {
    let expected = expected.trim();
    if expected.len() < 32 || headers.get_all(name).iter().count() != 1 {
        return Err(Error::Denied);
    }
    let supplied = headers
        .get(name)
        .and_then(|h| h.to_str().ok())
        .ok_or(Error::Denied)?;
    if Sha256::digest(expected.as_bytes()) != Sha256::digest(supplied.as_bytes()) {
        return Err(Error::Denied);
    }
    Ok(())
}

pub(crate) fn require_current(
    path: &std::path::Path,
    subjects: &[&str],
    issued_ns: u64,
) -> Result<()> {
    // `path` is the projection file named in this service's configuration, not request input.
    // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
    let bytes = std::fs::read(path).map_err(|_| Error::Unavailable)?;
    let data = broker_authn::strict::parse(&bytes).map_err(|_| Error::Unavailable)?;
    let entries = data["cutoffs"].as_object().ok_or(Error::Unavailable)?;
    if data["version"] != 1
        || entries
            .iter()
            .any(|(k, v)| k.len() != 64 || v.as_u64().is_none())
    {
        return Err(Error::Unavailable);
    }
    for subject in subjects {
        let hash = format!(
            "{:x}",
            Sha256::digest(subject.trim().to_lowercase().as_bytes())
        );
        if issued_ns <= entries.get(&hash).and_then(Value::as_u64).unwrap_or(0) {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_fresh_projection_checks_both_identity_cutoffs() {
        let path = std::env::temp_dir().join(format!("revocations-{}.json", uuid::Uuid::new_v4()));
        let subjects = ["principal-test", "user@example.com"];
        let auth = TaskAuth::new(
            &URL_SAFE_NO_PAD.encode([0_u8; 32]),
            PathBuf::new(),
            path.clone(),
        )
        .unwrap();
        for subject in subjects {
            let hash = format!("{:x}", Sha256::digest(subject.as_bytes()));
            std::fs::write(&path, json!({"version":1,"cutoffs":{hash:100}}).to_string()).unwrap();
            assert!(auth.current_all(&subjects, 101).is_ok());
            assert_eq!(auth.current_all(&subjects, 100), Err(Error::Denied));
            assert_eq!(auth.current_all(&subjects, 99), Err(Error::Denied));
        }
        std::fs::write(&path, "{}").unwrap();
        assert_eq!(auth.current_all(&subjects, 101), Err(Error::Unavailable));
        std::fs::remove_file(path).unwrap();
        assert_eq!(auth.current_all(&subjects, 101), Err(Error::Unavailable));
    }

    #[test]
    fn a_published_key_set_verifies_tokens_from_either_signer_during_rotation() {
        let next =
            crate::identity_signing::Signer::seeds(&[URL_SAFE_NO_PAD.encode([1_u8; 32])], 16)
                .unwrap();
        let current =
            crate::identity_signing::Signer::seeds(&[URL_SAFE_NO_PAD.encode([2_u8; 32])], 16)
                .unwrap();
        let both = json!({"keys":[next.public(),current.public()]});
        let auth = TaskAuth::new(&both.to_string(), PathBuf::new(), PathBuf::new()).unwrap();
        let now = jsonwebtoken::get_current_timestamp();
        let claims = json!({"iss":"discord-link","sub":"user@example.com","aud":"rag-provisioner","iat":now,"exp":now+60,"jti":"0123456789abcdef"});
        for signer in [&next, &current] {
            let token = signer.sign("beepboop-task+jwt", &claims).unwrap();
            assert!(
                auth.signed(&token, "beepboop-task+jwt", "rag-provisioner")
                    .is_ok()
            );
        }
        // A consumer still configured with only the raw current key refuses the new signer.
        let legacy = TaskAuth::new(
            &URL_SAFE_NO_PAD.encode([2_u8; 32]),
            PathBuf::new(),
            PathBuf::new(),
        )
        .unwrap();
        let _ = legacy;
        let only_current = TaskAuth::new(
            &json!({"keys":[current.public()]}).to_string(),
            PathBuf::new(),
            PathBuf::new(),
        )
        .unwrap();
        let token = next.sign("beepboop-task+jwt", &claims).unwrap();
        assert_eq!(
            only_current.signed(&token, "beepboop-task+jwt", "rag-provisioner"),
            Err(Error::Denied)
        );
    }
}
