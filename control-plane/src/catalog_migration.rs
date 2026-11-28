//! Offline adoption preserves IDs and backend names and leaves one ownership authority.
use crate::{Error, Result, Store};
use rusqlite::{OptionalExtension, params};
use uuid::Uuid;

/// One legacy collection and the stable owner it resolved to (dry-run report row).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Adoption {
    pub name: String,
    pub scope: &'static str,
    pub owner: String,
    pub resource: String,
}

impl Store {
    /// Run with all provisioning writers stopped and a verified database backup.
    /// `owner_exists` must resolve stable IDs against the authoritative identity store.
    pub fn adopt_graphs(&mut self, owner_exists: impl Fn(Uuid) -> Result<bool>) -> Result<usize> {
        self.atomic(|store| {
            let object: Option<String> = store.db.query_row(
                "SELECT type FROM sqlite_master WHERE name='graphs'", [], |r| r.get(0),
            ).optional()?;
            if object.as_deref() != Some("table") { return Err(Error::Conflict); }
            let mut stmt = store.db.prepare("SELECT id,owner FROM graphs ORDER BY id")?;
            let graphs = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);
            for (id, owner) in &graphs {
                let parsed = Uuid::parse_str(id).map_err(|_| Error::Invalid)?;
                let owner_id = Uuid::parse_str(owner).map_err(|_| Error::Invalid)?;
                if parsed.to_string() != *id || owner_id.to_string() != *owner || !owner_exists(owner_id)? {
                    return Err(Error::Denied);
                }
                if store.db.query_row("SELECT 1 FROM resources WHERE id=?", [id], |_| Ok(())).optional()?.is_some() {
                    return Err(Error::Conflict);
                }
            }
            store.db.execute_batch(r#"
ALTER TABLE graphs RENAME TO graphs_before_catalog;
CREATE TABLE graph_backends(
 id TEXT PRIMARY KEY REFERENCES resources(id), request_id TEXT NOT NULL,
 volume_known INTEGER NOT NULL DEFAULT 0 CHECK(volume_known IN (0,1)),
 runtime_known INTEGER NOT NULL DEFAULT 0 CHECK(runtime_known IN (0,1)),
 created INTEGER NOT NULL
);
INSERT INTO resources(id,kind,name,owner,state,revision)
 SELECT id,'"graph"',name,owner,state,1 FROM graphs_before_catalog;
INSERT INTO graph_backends(id,request_id,volume_known,runtime_known,created)
 SELECT id,request_id,volume_known,runtime_known,created FROM graphs_before_catalog;
DROP TABLE graphs_before_catalog;
CREATE VIEW graphs AS SELECT r.id,r.owner,r.name,b.request_id,r.state,b.volume_known,b.runtime_known,b.created
 FROM resources r JOIN graph_backends b ON b.id=r.id WHERE r.kind='"graph"';
CREATE TRIGGER graphs_insert INSTEAD OF INSERT ON graphs BEGIN
 SELECT RAISE(ABORT,'duplicate graph request') WHERE EXISTS(
  SELECT 1 FROM graphs WHERE owner=NEW.owner AND request_id=NEW.request_id);
 INSERT INTO resources(id,kind,name,owner,state,revision) VALUES(NEW.id,'"graph"',NEW.name,NEW.owner,NEW.state,1);
 INSERT INTO graph_backends(id,request_id,volume_known,runtime_known,created)
  VALUES(NEW.id,NEW.request_id,coalesce(NEW.volume_known,0),coalesce(NEW.runtime_known,0),NEW.created);
END;
CREATE TRIGGER graphs_update INSTEAD OF UPDATE ON graphs BEGIN
 SELECT RAISE(ABORT,'immutable graph identity') WHERE NEW.id IS NOT OLD.id OR NEW.owner IS NOT OLD.owner OR NEW.request_id IS NOT OLD.request_id OR NEW.created IS NOT OLD.created;
 UPDATE resources SET name=NEW.name,state=NEW.state,revision=revision+1
  WHERE id=OLD.id AND (name!=NEW.name OR state!=NEW.state);
 UPDATE graph_backends SET volume_known=NEW.volume_known,runtime_known=NEW.runtime_known WHERE id=OLD.id;
END;
CREATE TRIGGER graphs_delete INSTEAD OF DELETE ON graphs BEGIN
 UPDATE resources SET state='deleted',revision=revision+1,deleted_at=coalesce(deleted_at,unixepoch()) WHERE id=OLD.id;
 DELETE FROM graph_backends WHERE id=OLD.id;
END;
CREATE TABLE IF NOT EXISTS catalog_migrations(version INTEGER PRIMARY KEY, applied INTEGER NOT NULL);
INSERT OR IGNORE INTO catalog_migrations VALUES(1,unixepoch());
INSERT OR IGNORE INTO catalog_migrations VALUES(2,unixepoch());
"#)?;
            Ok(graphs.len())
        })
    }

    /// Plan the adoption of the legacy collection registry (`tenants` and
    /// `managed_collections`, read from `legacy`) into this catalog as protected
    /// `collection` resources. Owners are resolved by storage alias; the public corpus and
    /// service work collections belong to `corpus_owner`. Nothing is written.
    pub fn plan_collections(
        &self,
        legacy: &rusqlite::Connection,
        corpus_owner: Option<Uuid>,
        public_names: &[&str],
        dimension: u64,
        resolve: impl Fn(&str) -> Result<Option<Uuid>>,
    ) -> Result<Vec<Adoption>> {
        let mut plan = Vec::new();
        let mut stmt = legacy.prepare("SELECT name FROM managed_collections ORDER BY name")?;
        let names = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut tenants = legacy.prepare("SELECT principal,uid FROM tenants ORDER BY uid")?;
        let tenants = tenants
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if dimension == 0 {
            return Err(Error::Invalid);
        }
        for name in names {
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                return Err(Error::Invalid);
            }
            let already: Option<String> = self
                .db
                .query_row(
                    "SELECT id FROM collection_backends WHERE name=?",
                    [&name],
                    |r| r.get(0),
                )
                .optional()?;
            if already.is_some() {
                continue;
            }
            let (scope, owner) = if let Some(uid) = name.strip_prefix("private_") {
                let alias = tenants
                    .iter()
                    .find(|(_, u)| u == uid)
                    .map(|(p, _)| p.clone())
                    .ok_or(Error::Denied)?;
                (
                    "private",
                    resolve(&alias.trim().to_lowercase())?.ok_or(Error::Denied)?,
                )
            } else if public_names.contains(&name.as_str()) {
                ("public", corpus_owner.ok_or(Error::Denied)?)
            } else {
                ("service", corpus_owner.ok_or(Error::Denied)?)
            };
            plan.push(Adoption {
                resource: Uuid::new_v4().to_string(),
                name,
                scope,
                owner: owner.to_string(),
            });
        }
        Ok(plan)
    }

    /// Apply a collection adoption plan: protected resources and bindings in this catalog, the
    /// legacy tables copied here as the single authority, and the originals renamed in place.
    /// Re-running adopts only collections not yet present.
    pub fn adopt_collections(
        &mut self,
        legacy: &mut rusqlite::Connection,
        plan: &[Adoption],
        dimension: u64,
    ) -> Result<usize> {
        let tx = legacy.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let count = self.atomic(|store| {
            store.db.execute_batch(
                "CREATE TABLE IF NOT EXISTS tenants(principal TEXT PRIMARY KEY, uid TEXT NOT NULL UNIQUE, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS managed_collections(name TEXT PRIMARY KEY);",
            )?;
            {
                let mut rows = tx.prepare("SELECT principal,uid,state FROM tenants")?;
                for row in rows.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })? {
                    let (principal, uid, state) = row?;
                    store.db.execute(
                        "INSERT INTO tenants VALUES (?,?,?) ON CONFLICT(principal) DO UPDATE SET uid=excluded.uid,state=excluded.state",
                        params![principal, uid, state],
                    )?;
                }
                let mut rows = tx.prepare("SELECT name FROM managed_collections")?;
                for name in rows.query_map([], |r| r.get::<_, String>(0))? {
                    store.db.execute(
                        "INSERT OR IGNORE INTO managed_collections VALUES (?)",
                        [name?],
                    )?;
                }
            }
            for item in plan {
                let owner = Uuid::parse_str(&item.owner).map_err(|_| Error::Invalid)?;
                let id = Uuid::parse_str(&item.resource).map_err(|_| Error::Invalid)?;
                if store
                    .db
                    .query_row(
                        "SELECT 1 FROM collection_backends WHERE name=?",
                        [&item.name],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some()
                {
                    continue;
                }
                store.db.execute(
                    "INSERT INTO resources(id,kind,name,owner,state,revision,protected) VALUES (?,'\"collection\"',?,?,'ready',1,1)",
                    params![id.to_string(), item.name, owner.to_string()],
                )?;
                store.db.execute(
                    "INSERT INTO collection_backends(id,binding_uuid,dimension,name,protected) VALUES (?,?,?,?,1)",
                    params![
                        id.to_string(),
                        crate::resource_collections::LEGACY_BINDING,
                        dimension,
                        item.name
                    ],
                )?;
                store.db.execute(
                    "INSERT INTO audit(at,principal,actor,resource,action,outcome,policy_version) VALUES(unixepoch(),?,'catalog-migrate',?,'adopt','protected','offline')",
                    params![owner.to_string(), id.to_string()],
                )?;
            }
            store.db.execute(
                "INSERT OR IGNORE INTO catalog_migrations VALUES(3,unixepoch())",
                [],
            )?;
            Ok(plan.len())
        })?;
        // The legacy file keeps a renamed copy for rollback; nothing reads it afterwards.
        for table in ["tenants", "managed_collections"] {
            let present: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
                [table],
                |r| r.get(0),
            )?;
            if present {
                tx.execute_batch(&format!(
                    "DROP TABLE IF EXISTS {table}_before_catalog; ALTER TABLE {table} RENAME TO {table}_before_catalog;"
                ))?;
            }
        }
        tx.commit()?;
        Ok(count)
    }
}
