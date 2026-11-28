//! Durable, serialized Cloudflare logout and owner-requested identity cleanup.
use crate::{
    Error, Result,
    identity_api::{IdentityApi, discord, known, revoke},
    identity_signing::now_ns,
    identity_writes::{audit, banned, present},
};
use axum::http::HeaderMap;
use reqwest::Method;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{io::Read, sync::Arc, time::Duration};
pub(crate) struct Cloudflare {
    client: reqwest::blocking::Client,
    base: String,
    token: String,
    /// The offboarded group every allow policy excludes.
    pub(crate) group: String,
    apps: Vec<String>,
    /// The roster-derived group `identity_access_sync` keeps (`LINK_CF_INVITED_GROUP_ID`),
    /// included by the allow policies of `LINK_CF_INVITED_APP_IDS`.
    pub(crate) invited_group: String,
    pub(crate) invited_apps: Vec<String>,
}
impl Cloudflare {
    pub(crate) fn open(cleanup: bool) -> Result<Self> {
        let account = std::env::var("LINK_CF_ACCOUNT_ID").map_err(|_| Error::Unavailable)?;
        if account.len() != 32 || !account.bytes().all(|v| v.is_ascii_hexdigit()) {
            return Err(Error::Unavailable);
        }
        let path = if cleanup {
            std::env::var("LINK_CF_CLEANUP_TOKEN_FILE")
                .ok()
                .filter(|v| !v.is_empty())
                .or_else(|| std::env::var("LINK_CF_REVOKE_TOKEN_FILE").ok())
        } else {
            std::env::var("LINK_CF_REVOKE_TOKEN_FILE").ok()
        }
        .ok_or(Error::Unavailable)?;
        let token = std::fs::read_to_string(path)
            .map_err(|_| Error::Unavailable)?
            .trim()
            .to_string();
        if token.is_empty() || token.len() > 4096 || token.chars().any(char::is_whitespace) {
            return Err(Error::Unavailable);
        }
        let group = std::env::var("LINK_CF_OFFBOARD_GROUP_ID").unwrap_or_default();
        let list = |value: std::result::Result<String, std::env::VarError>| -> Vec<String> {
            value
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .collect()
        };
        let apps = list(std::env::var("LINK_CF_OFFBOARD_APP_IDS"));
        let invited_group = std::env::var("LINK_CF_INVITED_GROUP_ID").unwrap_or_default();
        let invited_apps = list(std::env::var("LINK_CF_INVITED_APP_IDS"));
        Ok(Self {
            client: reqwest::blocking::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(15))
                .build()
                .map_err(|_| Error::Unavailable)?,
            base: format!("https://api.cloudflare.com/client/v4/accounts/{account}/"),
            token,
            group,
            apps,
            invited_group,
            invited_apps,
        })
    }
    pub(crate) fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(body)
        }
        let mut response = request.send().map_err(|_| Error::Unavailable)?;
        if !response.status().is_success() {
            return Err(Error::Unavailable);
        }
        let mut bytes = Vec::new();
        response
            .by_ref()
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Unavailable)?;
        if bytes.len() > 2 * 1024 * 1024 {
            return Err(Error::Unavailable);
        }
        let value = broker_authn::strict::parse(&bytes).map_err(|_| Error::Unavailable)?;
        if value["success"] != true {
            return Err(Error::Unavailable);
        }
        Ok(value)
    }
    fn sessions(&self, email: &str) -> Result<()> {
        let result = self.request(
            Method::POST,
            "access/organizations/revoke_user",
            Some(&json!({"email":email,"devices":false,"warp_session_reauth":false})),
        )?;
        if result["result"] != true {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    fn block(&self, email: &str, remove: bool) -> Result<()> {
        uuid::Uuid::parse_str(&self.group).map_err(|_| Error::Unavailable)?;
        if self.apps.is_empty() || self.apps.len() > 100 {
            return Err(Error::Unavailable);
        }
        for app in &self.apps {
            uuid::Uuid::parse_str(app).map_err(|_| Error::Unavailable)?;
        }
        let marker = json!({"group":{"id":self.group}});
        let mut found = std::collections::HashSet::new();
        for page in 1..=100 {
            let data = self.request(
                Method::GET,
                &format!("access/apps?page={page}&per_page=50"),
                None,
            )?;
            let rows = data["result"].as_array().ok_or(Error::Unavailable)?;
            for app in rows {
                if let Some(id) = app["id"]
                    .as_str()
                    .filter(|id| self.apps.iter().any(|v| v == id))
                {
                    let policies = app["policies"]
                        .as_array()
                        .filter(|p| !p.is_empty())
                        .ok_or(Error::Unavailable)?;
                    if policies.iter().any(|p| {
                        p["decision"] != "allow"
                            || p["exclude"].as_array().is_none_or(|v| !v.contains(&marker))
                    }) {
                        return Err(Error::Unavailable);
                    }
                    found.insert(id.to_string());
                }
            }
            if found.len() == self.apps.len() || rows.len() < 50 {
                break;
            }
        }
        if found.len() != self.apps.len() {
            return Err(Error::Unavailable);
        }
        let path = format!("access/groups/{}", self.group);
        let group = self.request(Method::GET, &path, None)?;
        let g = &group["result"];
        if g["name"] != "Vulkan offboarded identities"
            || g["exclude"].as_array().is_none_or(|v| !v.is_empty())
            || g["require"].as_array().is_none_or(|v| !v.is_empty())
        {
            return Err(Error::Unavailable);
        }
        let mut emails = std::collections::BTreeSet::new();
        for value in g["include"].as_array().ok_or(Error::Unavailable)? {
            if value.as_object().is_none_or(|v| v.len() != 1) {
                return Err(Error::Unavailable);
            }
            emails.insert(
                value["email"]["email"]
                    .as_str()
                    .ok_or(Error::Unavailable)?
                    .to_lowercase(),
            );
        }
        if remove {
            emails.remove(email);
        } else {
            emails.insert(email.into());
        }
        let body = json!({"name":g["name"],"include":emails.iter().map(|e|json!({"email":{"email":e}})).collect::<Vec<_>>(),"exclude":[],"require":[]});
        self.request(Method::PUT, &path, Some(&body))?;
        let check = self.request(Method::GET, &path, None)?;
        let found = check["result"]["include"]
            .as_array()
            .ok_or(Error::Unavailable)?
            .iter()
            .map(|v| v.to_string())
            .collect::<std::collections::BTreeSet<_>>();
        let expected = body["include"]
            .as_array()
            .ok_or(Error::Unavailable)?
            .iter()
            .map(|v| v.to_string())
            .collect::<std::collections::BTreeSet<_>>();
        if found != expected {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    fn users(&self, email: &str) -> Result<Vec<Value>> {
        let mut users = Vec::new();
        let query = serde_urlencoded::to_string([("email", email)]).map_err(|_| Error::Invalid)?;
        for page in 1..=100 {
            let data = self.request(
                Method::GET,
                &format!("access/users?{query}&page={page}&per_page=100"),
                None,
            )?;
            let rows = data["result"].as_array().ok_or(Error::Unavailable)?;
            users.extend(
                rows.iter()
                    .filter(|v| {
                        v["email"]
                            .as_str()
                            .is_some_and(|v| v.to_lowercase() == email)
                    })
                    .cloned(),
            );
            if users.len() > 1 {
                return Err(Error::Conflict);
            }
            if rows.len() < 100 {
                return Ok(users);
            }
        }
        Err(Error::Unavailable)
    }
}
fn status(db: &Connection, id: &str) -> Result<Value> {
    Ok(db.query_row("SELECT phase,attempts,retry_at,error,updated_at,steps,mfa_ids FROM access_cleanup WHERE discord_id=?",[id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u64>(1)?,r.get::<_,u64>(2)?,r.get::<_,String>(3)?,r.get::<_,u64>(4)?,r.get::<_,String>(5)?,r.get::<_,Option<String>>(6)?))).optional()?.map(|r|json!({"phase":r.0,"attempts":r.1,"retry_at":r.2,"error":r.3,"updated_at":r.4,"steps":serde_json::from_str::<Value>(&r.5).unwrap_or(Value::Null),"needs_mfa_inventory":r.6.is_none()&&r.0!="released"})).unwrap_or(Value::Null))
}
impl IdentityApi {
    pub(crate) fn begin_cleanup(
        &self,
        db: &Connection,
        id: &str,
        actor: &str,
        mfa: Option<&str>,
    ) -> Result<Value> {
        if actor != self.owner {
            return Err(Error::Denied);
        }
        let ids = if let Some(value) = mfa {
            if value.len() > 2000 {
                return Err(Error::Invalid);
            }
            if value.trim().eq_ignore_ascii_case("none") {
                Some(vec![])
            } else {
                let ids = value
                    .split(',')
                    .map(str::trim)
                    .collect::<std::collections::BTreeSet<_>>();
                if ids.is_empty()
                    || ids.len() > 50
                    || ids.iter().any(|id| {
                        id.is_empty()
                            || id.len() > 256
                            || !id
                                .bytes()
                                .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'-'))
                    })
                {
                    return Err(Error::Invalid);
                }
                Some(ids.into_iter().map(str::to_string).collect::<Vec<_>>())
            }
        } else {
            None
        };
        let (email, _, _) = known(db, id)?;
        let email = email.ok_or(Error::Conflict)?;
        if email == self.owner
            || present(
                db,
                "SELECT 1 FROM auth_principals WHERE email=? AND tier='admin'",
                [&email],
            )?
        {
            return Err(Error::Denied);
        }
        let previous = status(db, id)?;
        if !previous.is_null() && previous["phase"] != "released" {
            if ids.is_some()
                && ["block", "sessions", "mfa"].contains(&previous["phase"].as_str().unwrap_or(""))
            {
                db.execute(
                    "UPDATE access_cleanup SET mfa_ids=?,retry_at=0,error='' WHERE discord_id=?",
                    params![serde_json::to_string(&ids).map_err(|_| Error::Invalid)?, id],
                )?;
            }
            return Ok(
                json!({"discord_id":id,"email":email,"removed":true,"cloudflare":"cleanup queued; check /access status","cleanup":status(db,id)?}),
            );
        }
        let cutoff = now_ns()?;
        revoke(db, &email, cutoff, true)?;
        db.execute("INSERT INTO deauth_outbox VALUES (?,?,?,'pending') ON CONFLICT(discord_id) DO UPDATE SET email=excluded.email,cutoff_ns=excluded.cutoff_ns,cloudflare='pending'",params![id,email,cutoff])?;
        db.execute("DELETE FROM nonce WHERE discord_id=?", [id])?;
        db.execute("DELETE FROM binding WHERE discord_id=?", [id])?;
        db.execute(
            "UPDATE invitation SET revoked_at=? WHERE discord_id=?",
            params![cutoff / 1_000_000_000, id],
        )?;
        db.execute("DELETE FROM auth_principals WHERE email=?", [&email])?;
        let steps = json!({"local":"complete","block":"pending","sessions":"pending","mfa":"pending","identity":"pending"});
        db.execute("INSERT OR REPLACE INTO access_cleanup(discord_id,email,actor,phase,mfa_ids,steps,updated_at) VALUES (?,?,?,'block',?,?,?)",params![id,email,actor,ids.map(|v|json!(v).to_string()),steps.to_string(),cutoff/1_000_000_000])?;
        audit(
            db,
            id,
            Some(&email),
            "cleanup_requested",
            Some("local access revoked; external cleanup queued"),
            "",
        )?;
        Ok(
            json!({"discord_id":id,"email":email,"removed":true,"cloudflare":"cleanup queued; check /access status","cleanup":status(db,id)?}),
        )
    }
    pub(crate) fn release_cleanup(&self, id: &str, headers: &HeaderMap) -> Result<Value> {
        let email = {
            let db = self.database.lock()?;
            let actor = self.admin(&db, headers)?;
            if actor != self.owner {
                return Err(Error::Denied);
            }
            let (email, phase): (String, String) = db
                .query_row(
                    "SELECT email,phase FROM access_cleanup WHERE discord_id=?",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or(Error::Conflict)?;
            if phase != "complete"
                || present(
                    &db,
                    "SELECT 1 FROM access_cleanup WHERE email=? AND discord_id!=? AND phase!='released'",
                    params![email, id],
                )?
                || banned(&db, "discord", id)?
                || banned(&db, "email", &email)?
            {
                return Err(Error::Conflict);
            }
            email
        };
        let cloud = Cloudflare::open(true)?;
        cloud.block(&email, true)?;
        let result = (|| {
            let mut db = self.database.lock()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let actor = self.admin(&tx, headers)?;
            if actor != self.owner || banned(&tx, "email", &email)? || banned(&tx, "discord", id)? {
                return Err(Error::Denied);
            }
            if tx.execute("UPDATE access_cleanup SET phase='released',updated_at=? WHERE discord_id=? AND email=? AND phase='complete'",params![jsonwebtoken::get_current_timestamp(),id,email])?!=1{return Err(Error::Conflict)}
            audit(
                &tx,
                id,
                None,
                "cleanup_released",
                Some("owner approved fresh onboarding; no access restored"),
                "",
            )?;
            let value = status(&tx, id)?;
            tx.commit()?;
            Ok(value)
        })();
        if result.is_err() {
            let _ = cloud.block(&email, false);
        }
        crate::identity_projection::publish(&self.database)?;
        result
    }
    fn advance(&self, id: &str, step: &str, next: &str, value: &str) -> Result<()> {
        let mut db = self.database.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let raw: String = tx.query_row(
            "SELECT steps FROM access_cleanup WHERE discord_id=?",
            [id],
            |r| r.get(0),
        )?;
        let mut steps: Value = serde_json::from_str(&raw).map_err(|_| Error::Unavailable)?;
        steps[step] = value.into();
        tx.execute("UPDATE access_cleanup SET phase=?,steps=?,error='',attempts=0,retry_at=0,updated_at=? WHERE discord_id=?",params![next,steps.to_string(),jsonwebtoken::get_current_timestamp(),id])?;
        audit(
            &tx,
            id,
            None,
            "cleanup_step",
            Some(&format!("{step}: {value}")),
            "",
        )?;
        tx.commit()?;
        Ok(())
    }
    fn cleanup_one(&self, id: &str, email: &str, phase: &str, cloud: &Cloudflare) -> Result<()> {
        match phase {
            "block" => {
                cloud.block(email, false)?;
                self.advance(id, "block", "sessions", "complete")
            }
            "sessions" => {
                cloud.sessions(email)?;
                {
                    let db = self.database.lock()?;
                    db.execute(
                        "UPDATE deauth_outbox SET cloudflare='complete' WHERE discord_id=?",
                        [id],
                    )?;
                }
                self.advance(id, "sessions", "mfa", "complete")
            }
            "mfa" => {
                let users = cloud.users(email)?;
                if users.is_empty() {
                    return self.advance(id, "mfa", "identity", "no_access_user");
                }
                let user =
                    uuid::Uuid::parse_str(users[0]["id"].as_str().ok_or(Error::Unavailable)?)
                        .map_err(|_| Error::Unavailable)?
                        .to_string();
                let mut ids = {
                    let mut db = self.database.lock()?;
                    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let (expected, ids): (Option<String>, Option<String>) = tx.query_row(
                        "SELECT user_id,mfa_ids FROM access_cleanup WHERE discord_id=?",
                        [id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?;
                    if expected.as_ref().is_some_and(|v| v != &user) {
                        return Err(Error::Conflict);
                    }
                    tx.execute(
                        "UPDATE access_cleanup SET user_id=? WHERE discord_id=?",
                        params![user, id],
                    )?;
                    tx.commit()?;
                    serde_json::from_str::<Vec<String>>(&ids.ok_or(Error::Conflict)?)
                        .map_err(|_| Error::Unavailable)?
                };
                while let Some(device) = ids.first() {
                    if device.is_empty()
                        || device.len() > 256
                        || !device
                            .bytes()
                            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'-'))
                    {
                        return Err(Error::Invalid);
                    }
                    cloud.request(
                        Method::DELETE,
                        &format!("access/users/{user}/mfa_authenticators/{device}"),
                        None,
                    )?;
                    ids.remove(0);
                    self.database.lock()?.execute(
                        "UPDATE access_cleanup SET mfa_ids=? WHERE discord_id=?",
                        params![json!(ids).to_string(), id],
                    )?;
                }
                self.advance(id, "mfa", "identity", "complete")
            }
            "identity" => {
                let users = cloud.users(email)?;
                if !users.is_empty() {
                    let expected: Option<String> = self.database.lock()?.query_row(
                        "SELECT user_id FROM access_cleanup WHERE discord_id=?",
                        [id],
                        |r| r.get(0),
                    )?;
                    let expected = expected.ok_or(Error::Conflict)?;
                    if users[0]["id"] != expected {
                        return Err(Error::Conflict);
                    }
                    let uid = uuid::Uuid::parse_str(&expected).map_err(|_| Error::Invalid)?;
                    cloud.request(Method::DELETE, &format!("access/users/{uid}"), None)?;
                    if !cloud.users(email)?.is_empty() {
                        return Err(Error::Unavailable);
                    }
                }
                self.advance(id, "identity", "complete", "complete")
            }
            _ => Err(Error::Invalid),
        }
    }
    fn drain(&self) -> Result<()> {
        self.maintenance()?;
        let _guard = self.external.lock().map_err(|_| Error::Unavailable)?;
        // The invited Access group follows the roster (docs/settings-spa-plan.md); a failure
        // here is recorded in access_sync and retried, and never blocks the logouts below.
        let _ = crate::identity_access_sync::tick(|| self.database.lock());
        let logout = {
            let db = self.database.lock()?;
            db.prepare("SELECT discord_id,email,cutoff_ns FROM deauth_outbox WHERE cloudflare='pending' LIMIT 100")?.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,u64>(2)?)))?.collect::<std::result::Result<Vec<_>,_>>()?
        };
        for (id, email, cutoff) in logout {
            if Cloudflare::open(false)
                .and_then(|api| api.sessions(&email))
                .is_ok()
            {
                let mut db = self.database.lock()?;
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                if tx.execute("UPDATE deauth_outbox SET cloudflare='complete' WHERE discord_id=? AND cutoff_ns=?",params![id,cutoff])?==1{audit(&tx,&id,Some(&email),"deauth_cloudflare",Some("complete"),"")?;}
                tx.commit()?;
            }
        }
        let now = jsonwebtoken::get_current_timestamp();
        let rows = {
            let db = self.database.lock()?;
            db.prepare("SELECT discord_id,email,phase,attempts FROM access_cleanup WHERE phase NOT IN ('complete','released') AND retry_at<=? LIMIT 20")?.query_map([now],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,u32>(3)?)))?.collect::<std::result::Result<Vec<_>,_>>()?
        };
        for (id, email, phase, attempts) in rows {
            discord(&id)?;
            crate::identity_projection::publish(&self.database)?;
            if Cloudflare::open(true)
                .and_then(|api| self.cleanup_one(&id, &email, &phase, &api))
                .is_err()
            {
                self.database.lock()?.execute("UPDATE access_cleanup SET error='external_cleanup_pending',attempts=?,retry_at=?,updated_at=? WHERE discord_id=?",params![attempts.saturating_add(1),now+(15u64<<attempts.saturating_add(1).min(8)).min(3600),now,id])?;
            }
        }
        Ok(())
    }
    pub(crate) async fn run_worker(
        self: Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> std::result::Result<(), &'static str> {
        loop {
            if *stop.borrow() {
                return Ok(());
            }
            let api = self.clone();
            let result = tokio::task::spawn_blocking(move || api.drain()).await;
            if !matches!(result, Ok(Ok(()))) {
                eprintln!("native identity outbox retry pending");
            }
            tokio::select! {_=tokio::time::sleep(Duration::from_secs(15))=>{},_=stop.changed()=>{return Ok(())}}
        }
    }
}
