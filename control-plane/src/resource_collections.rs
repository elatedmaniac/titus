//! Owned collections use catalog UUIDs; callers never choose backend names or credentials.
use crate::{
    Command, Error, Kind, Result, Store,
    collection_provisioner::Collections,
    execution::{AdapterFuture, Recheck, ResourceAdapter},
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
use uuid::Uuid;

pub struct CollectionAdapter {
    backend: Arc<Collections>,
    catalog: Arc<Mutex<Store>>,
    gate: Semaphore,
}
/// Durable backend binding for one catalog collection resource.
struct Binding {
    binding: String,
    name: String,
    protected: bool,
}
/// Sentinel binding recorded for adopted infrastructure collections, which carry no
/// control-plane metadata inside Qdrant.
pub(crate) const LEGACY_BINDING: &str = "legacy";
impl CollectionAdapter {
    pub fn new(backend: Arc<Collections>, catalog: Arc<Mutex<Store>>) -> Result<Self> {
        if !(1..=4096).contains(&backend.dimension()) {
            return Err(Error::Invalid);
        }
        // The binding table is created by the versioned catalog schema (v2).
        catalog.lock().map_err(|_| Error::Unavailable)?.db.prepare(
            "SELECT id,binding_uuid,dimension,name,protected FROM collection_backends LIMIT 0",
        )?;
        Ok(Self {
            backend,
            catalog,
            gate: Semaphore::new(1),
        })
    }
    fn owned_name(id: Uuid) -> String {
        format!("owned_{}", id.simple())
    }
    fn profile(&self) -> Value {
        json!({"vectors":{"size":self.backend.dimension(),"distance":"Cosine","on_disk":true},
            "shard_number":1,"replication_factor":1,"on_disk_payload":true,
            "strict_mode_config":{"enabled":true,"max_query_limit":100,"max_timeout":10,
                "upsert_max_batchsize":crate::UPSERT_BATCH,"max_points_count":25000,
                "max_collection_vector_size_bytes":134217728,"max_collection_payload_size_bytes":67108864}})
    }
    /// Owned collections must match the registered profile and carry this resource's metadata.
    fn validate(&self, info: &Value, id: Uuid) -> Result<String> {
        let config = &info["result"]["config"];
        if config["params"]["vectors"] != self.profile()["vectors"] {
            // Qdrant may return additional default vector fields.
            for key in ["size", "distance", "on_disk"] {
                if config["params"]["vectors"][key] != self.profile()["vectors"][key] {
                    return Err(Error::Unavailable);
                }
            }
        }
        for (key, value) in self.profile()["strict_mode_config"]
            .as_object()
            .ok_or(Error::Unavailable)?
        {
            if config["strict_mode_config"][key] != *value {
                return Err(Error::Unavailable);
            }
        }
        if config["metadata"]["control_resource"] != id.to_string() {
            return Err(Error::Unavailable);
        }
        let backend = config["metadata"]["control_binding"]
            .as_str()
            .ok_or(Error::Unavailable)?;
        Uuid::parse_str(backend).map_err(|_| Error::Unavailable)?;
        Ok(backend.to_owned())
    }
    /// Adopted collections keep their original configuration; only the dimension is checked.
    fn validate_legacy(&self, info: &Value) -> Result<()> {
        if info["result"]["config"]["params"]["vectors"]["size"] != self.backend.dimension() {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    fn binding(&self, id: Uuid) -> Result<Option<Binding>> {
        self.catalog
            .lock()
            .map_err(|_| Error::Unavailable)?
            .db
            .query_row(
                "SELECT binding_uuid,name,protected FROM collection_backends WHERE id=? AND dimension=?",
                params![id.to_string(), self.backend.dimension()],
                |r| {
                    Ok(Binding {
                        binding: r.get(0)?,
                        name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        protected: r.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
            .map(|found| {
                found.map(|mut b| {
                    if b.name.is_empty() {
                        b.name = Self::owned_name(id);
                    }
                    b
                })
            })
    }
    fn record(&self, id: Uuid, binding: &str) -> Result<()> {
        self.catalog
            .lock()
            .map_err(|_| Error::Unavailable)?
            .db
            .execute(
                "INSERT INTO collection_backends(id,binding_uuid,dimension,name,protected) VALUES (?,?,?,?,0) ON CONFLICT(id) DO NOTHING",
                params![
                    id.to_string(),
                    binding,
                    self.backend.dimension(),
                    Self::owned_name(id)
                ],
            )?;
        Ok(())
    }
    fn set_state(&self, id: Uuid, state: &str) -> Result<()> {
        self.catalog.lock().map_err(|_| Error::Unavailable)?.db.execute(
            "UPDATE resources SET state=?,revision=revision+1 WHERE id=? AND state NOT IN ('deleted','cancelled')",
            params![state, id.to_string()],
        )?;
        Ok(())
    }
    async fn create(&self, id: Uuid, path: &str, check: Recheck<'_>) -> Result<Value> {
        check()?;
        let binding = Uuid::new_v4().to_string();
        let mut profile = self.profile();
        profile["metadata"] = json!({"control_resource":id.to_string(),"control_binding":binding});
        // Backend first: a binding row is recorded only once Qdrant holds the collection, so a
        // crash in between leaves a collection whose metadata names this resource, which the
        // next operation adopts instead of reporting a conflict.
        self.backend
            .call(
                reqwest::Method::PUT,
                &format!("{path}?timeout=10"),
                Some(profile),
            )
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Unavailable)?;
        let info = self
            .backend
            .call(reqwest::Method::GET, path, None)
            .await
            .map_err(|_| Error::Unavailable)?;
        let backend = self.validate(info.as_ref().ok_or(Error::Unavailable)?, id)?;
        if backend != binding {
            return Err(Error::Unavailable);
        }
        self.record(id, &binding)?;
        check().map_err(|_| Error::Unavailable)?;
        Ok(
            json!({"resource_id":id.to_string(),"dimension":self.backend.dimension(),"distance":"Cosine"}),
        )
    }
    async fn perform(
        &self,
        id: Uuid,
        command: Option<Command>,
        check: Recheck<'_>,
    ) -> Result<Value> {
        let _timer = crate::metrics::measure(crate::metrics::Stage::CollectionBackend);
        let _gate = self.gate.acquire().await.map_err(|_| Error::Unavailable)?;
        check()?;
        let mut known = self.binding(id)?;
        let name = known
            .as_ref()
            .map(|b| b.name.clone())
            .unwrap_or_else(|| Self::owned_name(id));
        let path = format!("/collections/{name}");
        let info = self
            .backend
            .call(reqwest::Method::GET, &path, None)
            .await
            .map_err(|_| Error::Unavailable)?;
        if let Some(value) = &info {
            match &known {
                Some(b) if b.binding == LEGACY_BINDING => self.validate_legacy(value)?,
                Some(b) => {
                    if self.validate(value, id)? != b.binding {
                        return Err(Error::Conflict);
                    }
                }
                None => {
                    // Interrupted creation: the backend already names this resource.
                    let actual = self.validate(value, id)?;
                    self.record(id, &actual)?;
                    known = self.binding(id)?;
                }
            }
        }
        let protected = known.as_ref().is_some_and(|b| b.protected);
        // All errors after a mutation starts are ambiguous, including revoked authority.
        match command {
            None => {
                if known.is_some() || info.is_some() {
                    return Err(Error::Conflict);
                }
                self.create(id, &path, check).await
            }
            Some(Command::CollectionInspect) => {
                let value = info.ok_or(Error::Conflict)?;
                check()?;
                Ok(
                    json!({"resource_id":id.to_string(),"dimension":self.backend.dimension(),"distance":"Cosine","protected":protected,"points_count":value["result"]["points_count"],"status":value["result"]["status"],"limits":self.profile()["strict_mode_config"]}),
                )
            }
            Some(Command::Recover) => {
                check()?;
                match (info, known) {
                    (Some(value), _) => {
                        // Present and already validated against the profile above.
                        self.set_state(id, "ready")?;
                        Ok(
                            json!({"resource_id":id.to_string(),"state":"ready","points_count":value["result"]["points_count"]}),
                        )
                    }
                    (None, Some(b)) if b.protected || b.binding == LEGACY_BINDING => {
                        // Infrastructure collections are recreated by their ingestion owner.
                        self.set_state(id, "missing_storage")?;
                        Err(Error::Conflict)
                    }
                    (None, Some(b)) => {
                        // Recorded but absent: recreate under the same binding so the
                        // catalog identity is preserved; data is not recoverable here.
                        let mut profile = self.profile();
                        profile["metadata"] =
                            json!({"control_resource":id.to_string(),"control_binding":b.binding});
                        self.backend
                            .call(
                                reqwest::Method::PUT,
                                &format!("{path}?timeout=10"),
                                Some(profile),
                            )
                            .await
                            .map_err(|_| Error::Unavailable)?
                            .ok_or(Error::Unavailable)?;
                        let created = self
                            .backend
                            .call(reqwest::Method::GET, &path, None)
                            .await
                            .map_err(|_| Error::Unavailable)?
                            .ok_or(Error::Unavailable)?;
                        if self.validate(&created, id)? != b.binding {
                            return Err(Error::Unavailable);
                        }
                        self.set_state(id, "ready")?;
                        check().map_err(|_| Error::Unavailable)?;
                        Ok(json!({"resource_id":id.to_string(),"state":"ready","recreated":true}))
                    }
                    (None, None) => Err(Error::Conflict),
                }
            }
            Some(Command::CollectionQuery { vector, limit }) => {
                if info.is_none() {
                    return Err(Error::Conflict);
                }
                if vector.len() != crate::safe::usize_of(self.backend.dimension()) {
                    return Err(Error::Invalid);
                }
                check()?;
                let result = self.backend.call(reqwest::Method::POST, &format!("{path}/points/query?timeout=10"), Some(json!({"query":vector,"limit":limit,"with_payload":true,"with_vector":false}))).await.map_err(|_| Error::Unavailable)?.ok_or(Error::Unavailable)?;
                check().map_err(|_| Error::Unavailable)?;
                Ok(json!({"points":result["result"]["points"]}))
            }
            Some(Command::CollectionUpsert { points }) => {
                if info.is_none() {
                    return Err(Error::Conflict);
                }
                if protected {
                    return Err(Error::Denied);
                }
                if points.len() > crate::UPSERT_BATCH
                    || points
                        .iter()
                        .any(|p| p.vector.len() != crate::safe::usize_of(self.backend.dimension()))
                {
                    return Err(Error::Invalid);
                }
                let mut ids = std::collections::HashSet::new();
                if !points.iter().all(|p| ids.insert(p.id.clone())) {
                    return Err(Error::Invalid);
                }
                check()?;
                let body = json!({"points":points.iter().map(|p| json!({"id":p.id,"vector":p.vector,"payload":if p.payload.is_null(){json!({})}else{p.payload.clone()}})).collect::<Vec<_>>()});
                let result = self
                    .backend
                    .call(
                        reqwest::Method::PUT,
                        &format!("{path}/points?wait=true"),
                        Some(body),
                    )
                    .await
                    .map_err(|_| Error::Unavailable)?
                    .ok_or(Error::Unavailable)?;
                // `wait=true` confirmed the upsert: a cancel observed now is honoured by the
                // caller's next checkpoint, not reported as an ambiguous effect.
                match check() {
                    Ok(()) | Err(Error::Cancelled) => (),
                    Err(_) => return Err(Error::Unavailable),
                }
                Ok(
                    json!({"resource_id":id.to_string(),"upserted":points.len(),"status":result["result"]["status"]}),
                )
            }
            Some(Command::CollectionDeletePoints { ids }) => {
                if info.is_none() {
                    return Err(Error::Conflict);
                }
                if protected {
                    return Err(Error::Denied);
                }
                if ids.len() > crate::DELETE_BATCH {
                    return Err(Error::Invalid);
                }
                check()?;
                let result = self
                    .backend
                    .call(
                        reqwest::Method::POST,
                        &format!("{path}/points/delete?wait=true"),
                        Some(json!({"points":ids})),
                    )
                    .await
                    .map_err(|_| Error::Unavailable)?
                    .ok_or(Error::Unavailable)?;
                check().map_err(|_| Error::Unavailable)?;
                Ok(
                    json!({"resource_id":id.to_string(),"requested":ids.len(),"status":result["result"]["status"]}),
                )
            }
            Some(Command::Delete { .. }) => {
                if protected {
                    return Err(Error::Denied);
                }
                check()?;
                if info.is_some() {
                    self.backend
                        .call(reqwest::Method::DELETE, &format!("{path}?timeout=10"), None)
                        .await
                        .map_err(|_| Error::Unavailable)?
                        .ok_or(Error::Unavailable)?;
                }
                check().map_err(|_| Error::Unavailable)?;
                // The kernel records the tombstone and removes the binding on completion.
                Ok(json!({"resource_id":id.to_string(),"state":"deleted"}))
            }
            _ => Err(Error::Invalid),
        }
    }
}
impl ResourceAdapter for CollectionAdapter {
    fn kind(&self) -> Kind {
        Kind::Collection
    }
    fn execute<'a>(
        &'a self,
        id: Uuid,
        _: Uuid,
        command: Option<Command>,
        check: Recheck<'a>,
    ) -> AdapterFuture<'a> {
        Box::pin(self.perform(id, command, check))
    }
    fn probe<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(self.backend.ready())
    }
}
