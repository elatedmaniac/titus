//! Session grants retain live identity/task checks and the existing Cedar session policy.
use crate::{
    Error, Result,
    identity_database::IdentityDatabase,
    task_auth::{TaskAuth, bearer},
};
use axum::http::HeaderMap;
use cedar_policy::{Authorizer, Context, Decision, Entities, PolicySet, Request};
use rusqlite::{OptionalExtension, params};
use serde_json::json;
use sha2::Digest;
use std::{collections::HashSet, path::PathBuf, str::FromStr};
pub(crate) struct SessionAuth {
    grants: TaskAuth,
    database: IdentityDatabase,
    actor: crate::workload::Secret,
    keys: serde_json::Value,
    policy: PolicySet,
}
pub(crate) struct SessionUser {
    pub alias: String,
    pub tier: String,
    pub issued: u64,
}
impl SessionAuth {
    pub(crate) fn open() -> Result<Self> {
        let key = std::env::var("DS_AGENT_TOKEN_PUBLIC_KEY")
            .or_else(|_| std::env::var("INGEST_AGENT_TOKEN_PUBLIC_KEY"))
            .map_err(|_| Error::Unavailable)?;
        // Transition only: the static actor secret is optional; workload tokens replace it.
        let actor = crate::workload::Secret::env("DS_TASK_ACTOR_TOKEN", 32)?;
        let policy = PolicySet::from_str(include_str!("../../ds-kernel/policies/authz.cedar"))
            .map_err(|_| Error::Unavailable)?;
        let (schema, _) = cedar_policy::Schema::from_cedarschema_str(include_str!(
            "../../ds-kernel/policies/authz.cedarschema"
        ))
        .map_err(|_| Error::Unavailable)?;
        if !cedar_policy::Validator::new(schema)
            .validate(&policy, cedar_policy::ValidationMode::Strict)
            .validation_passed()
        {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            grants: TaskAuth::new(
                &key,
                PathBuf::from("/roster/principals"),
                PathBuf::from(
                    std::env::var("AUTH_REVOCATIONS_FILE").map_err(|_| Error::Unavailable)?,
                ),
            )?,
            database: IdentityDatabase::open(
                PathBuf::from(
                    std::env::var("LINK_DATA_DIR").unwrap_or_else(|_| "/data/link".into()),
                )
                .join("bindings.sqlite"),
            )?,
            keys: crate::workload::verification_keys(None),
            actor,
            policy,
        })
    }
    pub(crate) fn verify(
        &self,
        headers: &HeaderMap,
        operation: &str,
        session: Option<&str>,
    ) -> Result<SessionUser> {
        let caller = crate::workload::authenticate(
            headers,
            "x-service-token",
            false,
            &self.keys,
            "ds-kernel",
            crate::workload::route_clients("ds-kernel"),
            &[(&self.actor, crate::workload::Verifier::DsSupervisor)],
        )?;
        let c = self
            .grants
            .signed(bearer(headers)?, "beepboop-task+jwt", "ds-kernel")?;
        let text = |key: &str| {
            c[key]
                .as_str()
                .filter(|v| !v.is_empty() && v.len() <= 512)
                .ok_or(Error::Denied)
        };
        let principal = text("sub")?;
        let alias = text("storage_alias")?;
        let task = text("task_id")?;
        if uuid::Uuid::parse_str(principal).is_err()
            || uuid::Uuid::parse_str(task).is_err()
            || text("actor")? != "discord-bot"
            || caller.acts_as(text("actor")?, "ds-kernel").is_err()
        {
            return Err(Error::Denied);
        }
        let issued = c["iat"].as_u64().ok_or(Error::Denied)?;
        let precise = c["issued_ns"].as_u64().ok_or(Error::Denied)?;
        let expires = c["exp"].as_u64().ok_or(Error::Denied)?;
        let deadline = c["task_deadline"].as_u64().ok_or(Error::Denied)?;
        let now = jsonwebtoken::get_current_timestamp();
        let operations = c["operations"].as_array().ok_or(Error::Denied)?;
        let unique = operations
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<HashSet<_>>();
        if unique.len() != operations.len()
            || unique.is_empty()
            || unique.len() > 32
            || unique.contains("*")
            || !unique.contains(operation)
            || precise / 1_000_000_000 != issued
            || expires <= now
            || issued > now
            || expires <= issued
            || expires - issued > 300
            || expires > deadline
        {
            return Err(Error::Denied);
        }
        let scope = session
            .map(|id| format!("session:{id}"))
            .unwrap_or_else(|| format!("sessions:{principal}"));
        if c["resource"] != scope {
            return Err(Error::Denied);
        }
        let db = self.database.lock()?;
        let tx = db.unchecked_transaction()?;
        let (tier,manifest,task_issued):(String,String,u64)=tx.query_row("SELECT a.tier,t.manifest,t.issued_ns FROM stable_principal p JOIN auth_principals a ON a.email=p.storage_alias JOIN binding b ON b.discord_id=p.discord_id AND b.google_email=p.storage_alias JOIN task_authorization t ON t.principal_id=p.id AND t.discord_id=p.discord_id WHERE p.id=? AND p.storage_alias=? AND p.issuer IS NOT NULL AND p.external_subject IS NOT NULL AND b.reattest_by>? AND t.task_id=? AND t.client_id='discord-bot' AND t.deadline=? AND t.issued_ns<=? AND EXISTS(SELECT 1 FROM identity_migration WHERE singleton=1)",params![principal,alias,now,task,deadline,precise],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.ok_or(Error::Denied)?;
        if !["operator", "admin"].contains(&tier.as_str()) {
            return Err(Error::Denied);
        }
        let manifest =
            broker_authn::strict::parse(manifest.as_bytes()).map_err(|_| Error::Unavailable)?;
        if !manifest["operations"]
            .as_array()
            .is_some_and(|v| v.iter().any(|v| v == operation))
            || session.is_some_and(|id| manifest["session"] != id)
        {
            return Err(Error::Denied);
        }
        self.grants.current_all(&[principal, alias], task_issued)?;
        tx.commit()?;
        drop(db);
        self.current(alias, task_issued)?;
        let user = SessionUser {
            alias: alias.into(),
            tier,
            issued: precise,
        };
        self.allowed(&user, "execute", session.unwrap_or("unnamed"), None, &[])?;
        Ok(user)
    }
    pub(crate) fn current(&self, alias: &str, issued: u64) -> Result<()> {
        self.grants.current(alias, issued)?;
        let db = self.database.lock()?;
        let hash = format!(
            "{:x}",
            sha2::Sha256::digest(alias.trim().to_lowercase().as_bytes())
        );
        let cutoff: Option<u64> = db
            .query_row(
                "SELECT cutoff_ns FROM job_revocation WHERE subject=?",
                [&hash],
                |r| r.get(0),
            )
            .optional()?;
        if issued <= cutoff.unwrap_or(0) {
            return Err(Error::Denied);
        }
        let current = db.query_row("SELECT 1 FROM auth_principals a JOIN binding b ON b.google_email=a.email WHERE a.email=? AND a.tier IN ('operator','admin') AND b.reattest_by>?", params![alias,jsonwebtoken::get_current_timestamp()], |_| Ok(())).optional()?.is_some();
        if current { Ok(()) } else { Err(Error::Denied) }
    }
    pub(crate) fn eligible(&self, alias: &str) -> Result<()> {
        let db = self.database.lock()?;
        if db
            .query_row(
                "SELECT tier FROM auth_principals WHERE email=?",
                [alias],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some_and(|v| ["operator", "admin"].contains(&v.as_str()))
        {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
    pub(crate) fn allowed(
        &self,
        user: &SessionUser,
        action: &str,
        session: &str,
        owner: Option<&str>,
        members: &[String],
    ) -> Result<()> {
        let attrs = if let Some(owner) = owner {
            json!({"owner":owner,"participants":members})
        } else {
            json!({})
        };
        let entities=Entities::from_json_value(json!([
            {"uid":{"type":"Group","id":"reader"},"attrs":{},"parents":[]},
            {"uid":{"type":"Group","id":"operator"},"attrs":{},"parents":[{"type":"Group","id":"reader"}]},
            {"uid":{"type":"Group","id":"admin"},"attrs":{},"parents":[{"type":"Group","id":"operator"}]},
            {"uid":{"type":"User","id":user.alias},"attrs":{"email":user.alias},"parents":[{"type":"Group","id":user.tier}]},
            {"uid":{"type":"Session","id":session},"attrs":attrs,"parents":[]}
        ]),None).map_err(|_|Error::Unavailable)?;
        let uid = |kind: &str, id: &str| {
            format!("{kind}::{}", json!(id))
                .parse()
                .map_err(|_| Error::Invalid)
        };
        let request = Request::new(
            uid("User", &user.alias)?,
            uid("Action", action)?,
            uid("Session", session)?,
            Context::empty(),
            None,
        )
        .map_err(|_| Error::Unavailable)?;
        if Authorizer::new()
            .is_authorized(&request, &self.policy, &entities)
            .decision()
            == Decision::Allow
        {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
}
