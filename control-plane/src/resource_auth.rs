//! Resource delegations are checked against the existing live identity database.
use crate::{
    Error, Principal, Result,
    api::{Authenticator, Authorization},
    task_auth::{TaskAuth, bearer},
};
use axum::http::HeaderMap;
use rusqlite::{OptionalExtension, params};
use serde_json::Value;
use std::{collections::HashSet, future::Future, path::PathBuf, pin::Pin, sync::Arc};
use uuid::Uuid;

/// Catalog grants: the caller's own resource list or one canonical resource id.
fn catalog_scope(resource: &str, principal: Uuid) -> bool {
    resource == format!("resources:{principal}")
        || resource
            .strip_prefix("resource:")
            .is_some_and(|v| Uuid::parse_str(v).is_ok_and(|id| id.to_string() == v))
}

/// Work-item grants: only the single public work store.
fn ticket_scope(resource: &str, _principal: Uuid) -> bool {
    resource == crate::ticket::api::RESOURCE
}

pub struct ResourceAuth {
    grants: TaskAuth,
    database: crate::identity_database::IdentityDatabase,
    workload_credential: crate::workload::Secret,
    keys: Value,
}
impl ResourceAuth {
    pub fn new(
        grants: TaskAuth,
        identity_database: PathBuf,
        workload_credential: PathBuf,
    ) -> Result<Self> {
        Ok(Self {
            grants,
            database: crate::identity_database::IdentityDatabase::open(identity_database)?,
            // Transition only: the static file is honoured while it exists.
            workload_credential: crate::workload::Secret::file(workload_credential),
            keys: crate::workload::verification_keys(None),
        })
    }
    pub(crate) fn verify(&self, headers: &HeaderMap) -> Result<Authorization> {
        self.verify_scoped(headers, catalog_scope)
            .map(|(authorization, _)| authorization)
    }

    /// The same verification for the public work-item store (resource `ticket:public`).
    /// Returns the caller with its live tier and storage alias, never token claims.
    pub(crate) fn verify_ticket(&self, headers: &HeaderMap) -> Result<crate::ticket::api::Caller> {
        let (authorization, alias) = self.verify_scoped(headers, ticket_scope)?;
        Ok(crate::ticket::api::Caller {
            principal: authorization.principal.id.to_string(),
            alias,
            tier: authorization.principal.tier,
            task_id: authorization.task_id.to_string(),
            workload: authorization.principal.actor,
            operations: authorization.operations,
            approval: authorization.approval,
        })
    }

    fn verify_scoped(
        &self,
        headers: &HeaderMap,
        accept: impl Fn(&str, Uuid) -> bool,
    ) -> Result<(Authorization, String)> {
        let _timer = crate::metrics::measure(crate::metrics::Stage::Verify);
        let caller = crate::workload::authenticate(
            headers,
            "x-service-token",
            false,
            &self.keys,
            "control-plane",
            crate::workload::route_clients("control-plane"),
            &[(
                &self.workload_credential,
                crate::workload::Verifier::Catalog,
            )],
        )?;
        let claims = self
            .grants
            .signed(bearer(headers)?, "beepboop-task+jwt", "control-plane")?;
        let text = |key: &str| -> Result<&str> {
            claims[key]
                .as_str()
                .filter(|v| !v.is_empty() && v.len() <= 512)
                .ok_or(Error::Denied)
        };
        let principal = Uuid::parse_str(text("sub")?).map_err(|_| Error::Denied)?;
        let task = Uuid::parse_str(text("task_id")?).map_err(|_| Error::Denied)?;
        let alias = text("storage_alias")?;
        let actor = text("actor")?;
        let resource = text("resource")?;
        let issued = claims["iat"].as_u64().ok_or(Error::Denied)?;
        let issued_ns = claims["issued_ns"].as_u64().ok_or(Error::Denied)?;
        let expires = claims["exp"].as_u64().ok_or(Error::Denied)?;
        let deadline = claims["task_deadline"].as_u64().ok_or(Error::Denied)?;
        let now = jsonwebtoken::get_current_timestamp();
        text("jti")?;
        caller.acts_as(actor, "control-plane")?;
        if actor != "discord-bot"
            || issued > now
            || expires <= now
            || expires <= issued
            || expires - issued > 300
            || expires > deadline
            || deadline <= now
            || issued_ns / 1_000_000_000 != issued
        {
            return Err(Error::Denied);
        }
        if !accept(resource, principal) {
            return Err(Error::Denied);
        }
        let operations = claims["operations"].as_array().ok_or(Error::Denied)?;
        let mut unique = HashSet::new();
        for operation in operations {
            let operation = operation
                .as_str()
                .filter(|v| !v.is_empty() && v.len() <= 128 && !v.contains('*'))
                .ok_or(Error::Denied)?;
            if !unique.insert(operation.to_owned()) {
                return Err(Error::Denied);
            }
        }
        if unique.is_empty() || unique.len() > 32 {
            return Err(Error::Denied);
        }
        let connection = self.database.lock()?;
        let db = connection.unchecked_transaction()?;
        // One snapshot binds current user status and the persisted task authorization.
        let tier: String = db.prepare_cached(
            "SELECT a.tier FROM stable_principal p JOIN auth_principals a ON a.email=p.storage_alias JOIN binding b ON b.discord_id=p.discord_id AND b.google_email=p.storage_alias WHERE p.id=? AND p.storage_alias=? AND p.issuer IS NOT NULL AND p.external_subject IS NOT NULL AND b.reattest_by>? AND EXISTS(SELECT 1 FROM identity_migration WHERE singleton=1)")?.query_row(
            params![principal.to_string(), alias, now], |row| row.get(0)
        ).optional()?.ok_or(Error::Denied)?;
        if !["reader", "operator", "admin"].contains(&tier.as_str()) {
            return Err(Error::Denied);
        }
        let (manifest, task_issued): (String, u64) = db.prepare_cached(
            "SELECT t.manifest,t.issued_ns FROM task_authorization t JOIN stable_principal p ON p.id=t.principal_id WHERE t.task_id=? AND t.principal_id=? AND t.client_id=? AND t.discord_id=p.discord_id AND t.issued_ns<=? AND t.deadline=?")?.query_row(
            params![task.to_string(), principal.to_string(), actor, issued_ns, deadline], |row| Ok((row.get(0)?, row.get(1)?))
        ).optional()?.ok_or(Error::Denied)?;
        // The persisted task predates this JWT, so its cutoff check also covers
        // JWT issuance. Read both subject cutoffs from one fresh projection.
        self.grants
            .current_all(&[&principal.to_string(), alias], task_issued)?;
        let manifest: Value =
            broker_authn::strict::parse(manifest.as_bytes()).map_err(|_| Error::Unavailable)?;
        if manifest["resource"] != resource
            || unique.iter().any(|operation| {
                !manifest["operations"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item == operation))
            })
        {
            return Err(Error::Denied);
        }
        db.commit()?;
        Ok((
            Authorization {
                task_id: task,
                principal: Principal {
                    id: principal,
                    actor: actor.into(),
                    tier,
                },
                resource: resource.into(),
                operations: unique.into_iter().collect(),
                approval: manifest.get("approval").cloned(),
            },
            alias.to_string(),
        ))
    }
}
impl Authenticator for Arc<ResourceAuth> {
    fn target<'a>(
        &'a self,
        principal: Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>> {
        let authority = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let db = authority.database.lock()?;
                db.query_row("SELECT a.tier FROM stable_principal p JOIN auth_principals a ON a.email=p.storage_alias JOIN binding b ON b.discord_id=p.discord_id AND b.google_email=p.storage_alias WHERE p.id=? AND p.issuer IS NOT NULL AND p.external_subject IS NOT NULL AND b.reattest_by>? AND a.tier IN ('reader','operator','admin')", params![principal.to_string(), jsonwebtoken::get_current_timestamp()], |r| r.get::<_, String>(0)).optional()?.ok_or(Error::Denied)
            }).await.map_err(|_| Error::Unavailable)?
        })
    }
    fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> Pin<Box<dyn Future<Output = Result<Authorization>> + Send + 'a>> {
        let authority = self.clone();
        let headers = headers.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || authority.verify(&headers))
                .await
                .map_err(|_| Error::Unavailable)?
        })
    }
}

impl ResourceAuth {
    /// Re-resolve durable work from current identity/task state at each side-effect boundary.
    pub fn dispatch(&self, work: &crate::dispatch::Dispatch) -> Result<Principal> {
        let connection = self.database.lock()?;
        let db = connection.unchecked_transaction()?;
        let now = jsonwebtoken::get_current_timestamp();
        let row: (String, String, u64, String) = db.prepare_cached(
            "SELECT p.storage_alias,a.tier,t.issued_ns,t.manifest FROM task_authorization t JOIN stable_principal p ON p.id=t.principal_id JOIN auth_principals a ON a.email=p.storage_alias JOIN binding b ON b.discord_id=p.discord_id AND b.google_email=p.storage_alias WHERE t.task_id=? AND t.principal_id=? AND t.client_id=? AND t.discord_id=p.discord_id AND t.deadline>? AND b.reattest_by>? AND p.issuer IS NOT NULL AND p.external_subject IS NOT NULL AND EXISTS(SELECT 1 FROM identity_migration WHERE singleton=1)")?.query_row(
            params![work.task_id.to_string(), work.operation.principal_id, work.operation.actor, now, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ).optional()?.ok_or(Error::Denied)?;
        let (alias, tier, issued, manifest) = row;
        if !["reader", "operator", "admin"].contains(&tier.as_str()) {
            return Err(Error::Denied);
        }
        self.grants.current(&work.operation.principal_id, issued)?;
        self.grants.current(&alias, issued)?;
        let manifest =
            broker_authn::strict::parse(manifest.as_bytes()).map_err(|_| Error::Unavailable)?;
        if manifest["resource"] != work.scope
            || !manifest["operations"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item == &work.action))
        {
            return Err(Error::Denied);
        }
        Ok(Principal {
            id: Uuid::parse_str(&work.operation.principal_id).map_err(|_| Error::Unavailable)?,
            actor: work.operation.actor.clone(),
            tier,
        })
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    #[test]
    fn catalog_and_work_grants_never_authorize_each_other() {
        let principal = Uuid::from_u128(7);
        let resource = Uuid::from_u128(9);
        assert!(catalog_scope(&format!("resources:{principal}"), principal));
        assert!(catalog_scope(&format!("resource:{resource}"), principal));
        assert!(!catalog_scope("ticket:public", principal));
        assert!(ticket_scope("ticket:public", principal));
        assert!(!ticket_scope(&format!("resources:{principal}"), principal));
        assert!(!ticket_scope(&format!("resource:{resource}"), principal));
        assert!(!ticket_scope("ticket:private", principal));
        assert!(!ticket_scope("TICKET:PUBLIC", principal));
    }
}
