//! Read requests keep live authorization and durable audit without lifecycle job transitions.
use crate::{
    Command, Error, Kind, Principal, Result, Store, api::Authorization, execution::ResourceAdapter,
    resource_auth::ResourceAuth,
};
use axum::http::HeaderMap;
use serde_json::Value;
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};
use tokio::sync::{Semaphore, mpsc, oneshot};
use uuid::Uuid;

pub trait Reader: Send + Sync {
    fn read<'a>(
        &'a self,
        headers: HeaderMap,
        id: Uuid,
        command: Command,
    ) -> Pin<Box<dyn Future<Output = Result<Value>> + Send + 'a>>;
}
pub struct DirectReads {
    store: Arc<Mutex<Store>>,
    audit: mpsc::Sender<AuditRecord>,
    authority: Arc<ResourceAuth>,
    adapters: HashMap<Kind, Arc<dyn ResourceAdapter>>,
    budget: Semaphore,
}
struct AuditRecord {
    principal: Principal,
    id: Uuid,
    action: &'static str,
    outcome: &'static str,
    peers_running: bool,
    committed: oneshot::Sender<bool>,
}
fn audit_writer(mut store: Store) -> Result<mpsc::Sender<AuditRecord>> {
    let (sender, mut receiver) = mpsc::channel::<AuditRecord>(128);
    std::thread::Builder::new()
        .name("resource-read-audit".into())
        .spawn(move || {
            while let Some(first) = receiver.blocking_recv() {
                if first.peers_running {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                let mut batch = vec![first];
                while batch.len() < 32 {
                    let Ok(next) = receiver.try_recv() else { break };
                    batch.push(next);
                }
                let committed = store.audit_reads(&batch).is_ok();
                for record in batch {
                    let _ = record.committed.send(committed);
                }
            }
        })
        .map_err(|_| Error::Unavailable)?;
    Ok(sender)
}
impl DirectReads {
    pub(crate) fn new(
        store: Arc<Mutex<Store>>,
        audit: Store,
        authority: Arc<ResourceAuth>,
        adapters: HashMap<Kind, Arc<dyn ResourceAdapter>>,
    ) -> Result<Self> {
        Ok(Self {
            store,
            audit: audit_writer(audit)?,
            authority,
            adapters,
            budget: Semaphore::new(crate::bounded_env("CONTROL_READ_SLOTS", 8, 1..=64)),
        })
    }
    fn checked(
        &self,
        headers: &HeaderMap,
        id: Uuid,
        command: &Command,
    ) -> Result<(Authorization, Kind)> {
        let auth = self.authority.verify(headers)?;
        auth.resource(command.operation(), id)?;
        let kind = self
            .store
            .lock()
            .map_err(|_| Error::Unavailable)?
            .check_read(&auth.principal, id, command)?;
        Ok((auth, kind))
    }
}
impl Reader for DirectReads {
    fn read<'a>(
        &'a self,
        headers: HeaderMap,
        id: Uuid,
        command: Command,
    ) -> Pin<Box<dyn Future<Output = Result<Value>> + Send + 'a>> {
        Box::pin(async move {
            let _timer = crate::metrics::measure(crate::metrics::Stage::Read);
            let _permit = self.budget.try_acquire().map_err(|_| Error::Busy)?;
            let (auth, kind) = self.checked(&headers, id, &command)?;
            let adapter = self.adapters.get(&kind).ok_or(Error::Unavailable)?;
            let check = || self.checked(&headers, id, &command).map(|_| ());
            let result = adapter
                .execute(id, Uuid::nil(), Some(command.clone()), &check)
                .await;
            drop(_permit);
            let outcome = if result.is_ok() {
                "succeeded"
            } else {
                "failed"
            };
            let action = command.operation();
            let (committed, receipt) = oneshot::channel();
            self.audit
                .try_send(AuditRecord {
                    principal: auth.principal,
                    id,
                    action,
                    outcome,
                    peers_running: self.budget.available_permits() < 4,
                    committed,
                })
                .map_err(|_| Error::Unavailable)?;
            if !receipt.await.map_err(|_| Error::Unavailable)? {
                return Err(Error::Unavailable);
            }
            check()?;
            result
        })
    }
}
impl Store {
    pub fn check_read(&self, principal: &Principal, id: Uuid, command: &Command) -> Result<Kind> {
        let resource = self.get(principal, id)?;
        if command.access(resource.kind)? != "read" {
            return Err(Error::Denied);
        }
        command.check_state(&resource)?;
        if !self.allowed(principal, &resource, "read")? {
            return Err(Error::Denied);
        }
        Ok(resource.kind)
    }
    fn audit_reads(&mut self, records: &[AuditRecord]) -> Result<()> {
        let _timer = crate::metrics::measure(crate::metrics::Stage::ReadAudit);
        self.atomic(|s| {
            for record in records {
                s.audit(
                    &record.principal,
                    &record.id.to_string(),
                    record.action,
                    record.outcome,
                )?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn audit_batch_is_durable_and_rolls_back_as_a_unit() {
        let root = std::env::temp_dir().join(format!("read-audit-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("catalog.sqlite");
        let mut store = Store::open(&path).unwrap();
        let record = |outcome: &'static str| AuditRecord {
            principal: Principal {
                id: Uuid::new_v4(),
                actor: "test".into(),
                tier: "admin".into(),
            },
            id: Uuid::new_v4(),
            action: "graph.query",
            outcome,
            peers_running: false,
            committed: oneshot::channel().0,
        };
        store.db.execute_batch("CREATE TRIGGER refuse_audit BEFORE INSERT ON audit WHEN NEW.outcome='failed' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;").unwrap();
        assert!(
            store
                .audit_reads(&[record("succeeded"), record("failed")])
                .is_err()
        );
        let reader = rusqlite::Connection::open(&path).unwrap();
        let count = || {
            reader
                .query_row("SELECT count(*) FROM audit", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(count(), 0, "no partial audit group may be acknowledged");
        store
            .audit_reads(&[record("succeeded"), record("succeeded")])
            .unwrap();
        assert_eq!(
            count(),
            2,
            "independent connections see the committed batch"
        );
        let mode: i64 = store
            .db
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, 2, "group commits retain FULL durability");
        drop(reader);
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
