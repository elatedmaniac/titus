//! Browser console grants retain their dedicated Access audience and Cedar decision.
use crate::{
    Error, Result,
    browser_identity::BrowserIdentity,
    identity_api::{IdentityApi, current},
};
use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use cedar_policy::{Authorizer, Context, Decision, Entities, PolicySet, Request};
use rusqlite::OptionalExtension;
use serde_json::json;
use std::{collections::HashMap, str::FromStr};
pub(crate) struct Dashboards {
    verifiers: HashMap<String, BrowserIdentity>,
    policy: PolicySet,
}
impl Dashboards {
    pub(crate) fn open() -> Result<Self> {
        let mut verifiers = HashMap::new();
        for (name, key) in [
            ("qdrant", "LINK_CF_ACCESS_AUD_QDRANT"),
            ("neo4j", "LINK_CF_ACCESS_AUD_NEO4J"),
            ("dev", "LINK_CF_ACCESS_AUD_DEV"),
            ("agent", "LINK_CF_ACCESS_AUD_AGENT"),
        ] {
            let audience = std::env::var(key).unwrap_or_default();
            if !audience.trim().is_empty() {
                verifiers.insert(
                    name.into(),
                    BrowserIdentity::with_audience(audience.trim().to_string())?,
                );
            }
        }
        let policy = PolicySet::from_str(include_str!("../policies/dashboards.cedar"))
            .map_err(|_| Error::Unavailable)?;
        let (schema, _) = cedar_policy::Schema::from_cedarschema_str(include_str!(
            "../policies/dashboards.cedarschema"
        ))
        .map_err(|_| Error::Unavailable)?;
        if !cedar_policy::Validator::new(schema)
            .validate(&policy, cedar_policy::ValidationMode::Strict)
            .validation_passed()
        {
            return Err(Error::Unavailable);
        }
        Ok(Self { verifiers, policy })
    }
    pub(crate) async fn authorize(
        &self,
        api: &IdentityApi,
        name: &str,
        headers: &HeaderMap,
    ) -> Result<Response> {
        let claims = self
            .verifiers
            .get(name)
            .ok_or(Error::Denied)?
            .verify(headers)
            .await?;
        let email = claims["email"].as_str().ok_or(Error::Denied)?;
        if api.owner.is_empty() {
            return Err(Error::Denied);
        }
        let issued = claims["iat"]
            .as_u64()
            .ok_or(Error::Denied)?
            .checked_mul(1_000_000_000)
            .ok_or(Error::Denied)?;
        let db = api.database.lock()?;
        let tx = db.unchecked_transaction()?;
        current(&tx, &[email], issued)?;
        crate::task_auth::require_current(&api.revocations, &[email], issued)?;
        let tier: Option<String> = tx
            .query_row(
                "SELECT tier FROM auth_principals WHERE email=?",
                [email],
                |r| r.get(0),
            )
            .optional()?;
        let entities=Entities::from_json_value(json!([{"uid":{"type":"DashboardAccess::User","id":email},"attrs":{"tier":tier.unwrap_or_default()},"parents":[]},{"uid":{"type":"DashboardAccess::Dashboard","id":name},"attrs":{"owner":{"__entity":{"type":"DashboardAccess::User","id":api.owner}}},"parents":[]}]),None).map_err(|_|Error::Unavailable)?;
        let request = Request::new(
            format!("DashboardAccess::User::{}", json!(email))
                .parse()
                .map_err(|_| Error::Invalid)?,
            "DashboardAccess::Action::\"open\""
                .parse()
                .map_err(|_| Error::Invalid)?,
            format!("DashboardAccess::Dashboard::{}", json!(name))
                .parse()
                .map_err(|_| Error::Invalid)?,
            Context::empty(),
            None,
        )
        .map_err(|_| Error::Invalid)?;
        if Authorizer::new()
            .is_authorized(&request, &self.policy, &entities)
            .decision()
            != Decision::Allow
        {
            return Err(Error::Denied);
        }
        let expires = claims["exp"].as_u64().ok_or(Error::Denied)?;
        let now = jsonwebtoken::get_current_timestamp();
        if expires <= now {
            return Err(Error::Denied);
        }
        let mut response = StatusCode::NO_CONTENT.into_response();
        response.headers_mut().insert(
            "cache-control",
            axum::http::HeaderValue::from_static("no-store"),
        );
        response.headers_mut().insert(
            "x-verified-email",
            email.parse().map_err(|_| Error::Denied)?,
        );
        response.headers_mut().insert(
            "x-access-expires",
            expires.to_string().parse().map_err(|_| Error::Invalid)?,
        );
        if name == "qdrant" {
            let claims = json!({"iss":"discord-link","aud":"qdrant-dashboard","sub":email,"iat":now,"access_iat":claims["iat"],"exp":expires.min(now+30)});
            let token = api.signer.sign("qdrant-dashboard-grant+jwt", &claims)?;
            response
                .headers_mut()
                .insert("x-qdrant-grant", token.parse().map_err(|_| Error::Invalid)?);
        }
        tx.commit()?;
        Ok(response)
    }
}
