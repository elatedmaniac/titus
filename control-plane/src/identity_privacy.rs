//! Privacy request control; destructive erasure remains a host maintenance operation.
use crate::{
    Error, Result,
    identity_api::{IdentityApi, known, live},
    identity_writes::{present, privacy},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    actor_id: String,
    action: String,
    #[serde(default)]
    request_id: String,
    #[serde(default)]
    sha: String,
    #[serde(default)]
    evidence: std::collections::BTreeMap<String, String>,
}
fn get(db: &Connection, id: &str) -> Result<Value> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
    {
        return Err(Error::Invalid);
    }
    let mut stmt = db.prepare("SELECT * FROM privacy_requests WHERE id=?")?;
    let names: Vec<_> = stmt.column_names().iter().map(|v| v.to_string()).collect();
    stmt.query_row([id], |r| {
        let mut map = serde_json::Map::new();
        for (i, key) in names.iter().enumerate() {
            let value = match r.get_ref(i)? {
                rusqlite::types::ValueRef::Integer(n) => json!(n),
                rusqlite::types::ValueRef::Text(v) => json!(String::from_utf8_lossy(v)),
                _ => Value::Null,
            };
            map.insert(key.clone(), value);
        }
        Ok(Value::Object(map))
    })
    .optional()?
    .ok_or(Error::Conflict)
}
impl IdentityApi {
    pub(crate) fn privacy_command(&self, db: &Connection, bytes: &[u8]) -> Result<Value> {
        broker_authn::strict::parse(bytes).map_err(|_| Error::Invalid)?;
        let req: Command = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        if req.actor_id.is_empty()
            || req.actor_id.len() > 32
            || !req.actor_id.bytes().all(|v| v.is_ascii_digit())
            || !["request", "status", "approve", "attest"].contains(&req.action.as_str())
        {
            return Err(Error::Invalid);
        }
        let actor = match live(db, &req.actor_id) {
            Ok(person) => person.alias,
            Err(Error::Denied) if ["request", "status"].contains(&req.action.as_str()) => {
                known(db, &req.actor_id)?.0.ok_or(Error::Denied)?
            }
            Err(error) => return Err(error),
        };
        let now = jsonwebtoken::get_current_timestamp();
        let owner_check = || -> Result<()> {
            if self.owner.is_empty()
                || actor != self.owner
                || !present(
                    db,
                    "SELECT 1 FROM auth_principals a JOIN binding b ON b.google_email=a.email WHERE a.email=? AND a.tier='admin' AND b.reattest_by>?",
                    params![actor, now],
                )?
            {
                return Err(Error::Denied);
            }
            Ok(())
        };
        let row = if req.action == "request" {
            if actor == self.owner || privacy(db, &actor)? {
                return Err(Error::Denied);
            }
            if present(
                db,
                "SELECT 1 FROM binding WHERE (google_email=? OR discord_id=?) AND (google_email!=? OR discord_id!=?)",
                params![actor, req.actor_id, actor, req.actor_id],
            )? {
                return Err(Error::Conflict);
            }
            let existing: Option<String> = db
                .query_row(
                    "SELECT id FROM privacy_requests WHERE email=? AND state!='complete'",
                    [&actor],
                    |r| r.get(0),
                )
                .optional()?;
            let id = if let Some(id) = existing {
                id
            } else {
                let id = uuid::Uuid::new_v4().simple().to_string();
                db.execute("INSERT INTO privacy_requests(id,email,discord_id,state,created) VALUES (?,?,?,'requested',?)",params![id,actor,req.actor_id,now])?;
                id
            };
            get(db, &id)?
        } else {
            let row = get(db, &req.request_id)?;
            match req.action.as_str() {
                "status" => {
                    if row["email"] != actor {
                        owner_check()?;
                    }
                }
                "approve" => {
                    owner_check()?;
                    if row["state"] != "planned" || req.sha.is_empty() || row["sha"] != req.sha {
                        return Err(Error::Conflict);
                    }
                    db.execute("UPDATE privacy_requests SET state='approved',approved_by=?,expires=? WHERE id=?",params![actor,now+3600,req.request_id])?;
                }
                "attest" => {
                    owner_check()?;
                    if row["state"] != "review" {
                        return Err(Error::Conflict);
                    }
                    if req.evidence.len() != 5
                        || req.evidence.iter().any(|(k, v)| {
                            !["discord", "logs", "backups", "shared_content", "exports"]
                                .contains(&k.as_str())
                                || !(10..=1000).contains(&v.chars().count())
                        })
                    {
                        return Err(Error::Invalid);
                    }
                    let mut result: Value =
                        serde_json::from_str(row["result"].as_str().ok_or(Error::Unavailable)?)
                            .map_err(|_| Error::Unavailable)?;
                    result["owner_attestation"] = json!(req.evidence);
                    db.execute("UPDATE privacy_requests SET state='complete',email='',discord_id='',plan='{}',result=? WHERE id=?",params![result.to_string(),req.request_id])?;
                }
                _ => return Err(Error::Invalid),
            }
            get(db, &req.request_id)?
        };
        if actor == self.owner {
            Ok(row)
        } else {
            Ok(
                json!({"id":row["id"],"state":row["state"],"created":row["created"],"sha":row["sha"]}),
            )
        }
    }
}
