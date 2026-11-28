//! Durable dispatch records contain task references, never bearer credentials.
use crate::{Command, Error, Operation, Provision, Result, Store, api::Authorization};
use rusqlite::{OptionalExtension, params};
use uuid::Uuid;

pub struct Dispatch {
    pub operation: Operation,
    pub task_id: Uuid,
    pub scope: String,
    pub action: String,
    pub arguments: String,
}
impl Store {
    fn delegation(
        &self,
        operation: &Operation,
        authorization: &Authorization,
        action: &str,
    ) -> Result<()> {
        self.db.execute("INSERT INTO operation_authority(operation,task_id,resource,action) VALUES(?,?,?,?) ON CONFLICT(operation) DO NOTHING", params![operation.id, authorization.task_id.to_string(), authorization.resource, action])?;
        Ok(())
    }
    pub fn provision_authorized(
        &mut self,
        authorization: &Authorization,
        key: Uuid,
        spec: Provision,
    ) -> Result<(crate::Resource, Operation)> {
        authorization.collection("resources.create")?;
        self.atomic(|store| {
            let (resource, operation) =
                store.provision_transaction(&authorization.principal, key, spec)?;
            store.delegation(&operation, authorization, "resources.create")?;
            Ok((resource, operation))
        })
    }
    pub fn submit_authorized(
        &mut self,
        authorization: &Authorization,
        resource: Uuid,
        key: Uuid,
        command: Command,
    ) -> Result<Operation> {
        authorization.resource(command.operation(), resource)?;
        self.atomic(|store| {
            let action = command.operation();
            let operation =
                store.submit_transaction(&authorization.principal, resource, key, command)?;
            store.delegation(&operation, authorization, action)?;
            Ok(operation)
        })
    }
    pub fn next_dispatch(&self) -> Result<Option<Dispatch>> {
        let row = self.db.query_row("SELECT o.id,a.task_id,a.resource,a.action,o.arguments FROM operations o JOIN operation_authority a ON a.operation=o.id WHERE o.state='requested' ORDER BY o.rowid LIMIT 1", [], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?))).optional()?;
        row.map(|(id, task, scope, action, arguments)| {
            Ok(Dispatch {
                operation: self
                    .raw_operation(Uuid::parse_str(&id).map_err(|_| Error::Unavailable)?)?,
                task_id: Uuid::parse_str(&task).map_err(|_| Error::Unavailable)?,
                scope,
                action,
                arguments,
            })
        })
        .transpose()
    }
}

impl Store {
    pub fn recheck_dispatch(
        &self,
        principal: &crate::Principal,
        id: Uuid,
        fence: i64,
    ) -> Result<()> {
        let op = self.operation(principal, id)?;
        // A cancel request is observed at every adapter checkpoint; the operation is fenced by
        // revision so a stale executor cannot resume it afterwards.
        if op.state == "cancel_requested" && op.revision == fence + 1 {
            return Err(Error::Cancelled);
        }
        if op.state != "running" || op.revision != fence {
            return Err(Error::Conflict);
        }
        let resource =
            self.resource(Uuid::parse_str(&op.resource_id).map_err(|_| Error::Unavailable)?)?;
        if !self.allowed(
            principal,
            &resource,
            if op.action == "provision" {
                "manage"
            } else {
                &op.action
            },
        )? {
            return Err(Error::Denied);
        }
        if op.action != "provision" {
            let arguments: String = self.db.query_row(
                "SELECT arguments FROM operations WHERE id=?",
                [id.to_string()],
                |r| r.get(0),
            )?;
            serde_json::from_str::<Command>(&arguments)
                .map_err(|_| Error::Unavailable)?
                .check_state(&resource)?;
        }
        Ok(())
    }
    pub fn reject_dispatch(&mut self, id: Uuid) -> Result<()> {
        self.atomic(|store| {
            let op = store.raw_operation(id)?;
            if op.state != "requested" { return Ok(()); }
            store.db.execute("UPDATE operations SET state='failed',revision=revision+1 WHERE id=? AND state='requested'", [id.to_string()])?;
            if op.action == "provision" {
                store.db.execute("UPDATE resources SET state='failed',revision=revision+1 WHERE id=?", [&op.resource_id])?;
            }
            store.audit(&crate::Principal { id: Uuid::parse_str(&op.principal_id).map_err(|_| Error::Unavailable)?, actor: op.actor, tier: String::new() }, &op.resource_id, "dispatch", "denied")
        })
    }
    pub fn require_catalog(&self) -> Result<()> {
        let version: i64 =
            self.db
                .query_row("SELECT max(version) FROM catalog_migrations", [], |r| {
                    r.get(0)
                })?;
        if version < 2 {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    /// Whether the legacy collection registry has been adopted into this catalog.
    pub fn collections_adopted(&self) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM catalog_migrations WHERE version=3)",
            [],
            |r| r.get(0),
        )?)
    }
}
