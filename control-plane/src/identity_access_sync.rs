//! Keeps the Cloudflare Access group "Vulkan invited" equal to the roster.
//!
//! Access is the door to the agent host; the allow policy on that application
//! includes this group and excludes the offboarded group. The roster (`auth_principals`)
//! is the invitation list, so the group is derived from it here and never edited by hand:
//! rostered emails, minus anyone mid-offboarding (`access_cleanup` not released) or with a
//! pending Cloudflare logout (`deauth_outbox`). The worker in `identity_cleanup` calls
//! [`tick`] every 15 s; it talks to Cloudflare only when the desired set changed or the
//! last confirmed sync is older than ten minutes, and verifies the shape of the policies on
//! the configured applications before touching the group, as `block` does for offboarding.
use crate::{Error, Result, identity_cleanup::Cloudflare, identity_writes::audit};
use reqwest::Method;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const GROUP_NAME: &str = "Vulkan invited";
const STALE_SECONDS: u64 = 600;
const RETRY_SECONDS: u64 = 60;

static OUTCOMES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
const OUTCOME_NAMES: [&str; 4] = ["unchanged", "updated", "failed", "unconfigured"];

fn count(outcome: &str) {
    if let Some(i) = OUTCOME_NAMES.iter().position(|v| *v == outcome) {
        OUTCOMES[i].fetch_add(1, Ordering::Relaxed);
    }
}

/// `control_plane_access_sync_total{outcome}` for `metrics.rs`.
pub(crate) fn outcome_counts() -> Vec<(&'static str, u64)> {
    OUTCOME_NAMES
        .iter()
        .zip(OUTCOMES.iter())
        .map(|(n, c)| (*n, c.load(Ordering::Relaxed)))
        .collect()
}

/// The emails that should be able to pass Access today.
pub(crate) fn desired(db: &Connection) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let mut rows = db.prepare(
        "SELECT lower(email) FROM auth_principals WHERE email NOT IN \
         (SELECT email FROM access_cleanup WHERE phase!='released') AND email NOT IN \
         (SELECT email FROM deauth_outbox WHERE cloudflare='pending') ORDER BY email",
    )?;
    for row in rows.query_map([], |r| r.get::<_, String>(0))? {
        let email = row?;
        if email.contains('@') && email.len() <= 254 {
            out.insert(email);
        }
    }
    Ok(out)
}

fn fingerprint(emails: &BTreeSet<String>) -> String {
    let mut joined = String::new();
    for e in emails {
        joined.push_str(e);
        joined.push('\n');
    }
    crate::identity_writes::hash(&joined)
}

/// The group's current members, refusing a group that is not the one this module owns.
pub(crate) fn members(group: &Value) -> Result<BTreeSet<String>> {
    let g = &group["result"];
    if g["name"] != GROUP_NAME
        || g["exclude"].as_array().is_none_or(|v| !v.is_empty())
        || g["require"].as_array().is_none_or(|v| !v.is_empty())
    {
        return Err(Error::Unavailable);
    }
    let mut emails = BTreeSet::new();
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
    Ok(emails)
}

/// Every allow policy on an application must include the invited group and exclude the
/// offboarded group; anything else means someone edited Access by hand, and the sync stops
/// rather than widen a door it does not understand.
pub(crate) fn policies_ok(app: &Value, invited: &str, offboarded: &str) -> bool {
    let include = json!({"group":{"id":invited}});
    let exclude = json!({"group":{"id":offboarded}});
    let Some(policies) = app["policies"].as_array().filter(|p| !p.is_empty()) else {
        return false;
    };
    policies.iter().all(|p| {
        p["decision"] == "allow"
            && p["include"]
                .as_array()
                .is_some_and(|v| v == std::slice::from_ref(&include))
            && p["exclude"]
                .as_array()
                .is_some_and(|v| v.contains(&exclude))
    })
}

fn body(emails: &BTreeSet<String>) -> Value {
    json!({"name":GROUP_NAME,"include":emails.iter().map(|e|json!({"email":{"email":e}})).collect::<Vec<_>>(),"exclude":[],"require":[]})
}

/// One reconcile against Cloudflare. `Ok(true)` when the group was changed.
fn reconcile(cf: &Cloudflare, want: &BTreeSet<String>) -> Result<bool> {
    let invited = cf.invited_group.as_str();
    uuid::Uuid::parse_str(invited).map_err(|_| Error::Unavailable)?;
    uuid::Uuid::parse_str(&cf.group).map_err(|_| Error::Unavailable)?;
    if cf.invited_apps.is_empty() || cf.invited_apps.len() > 100 {
        return Err(Error::Unavailable);
    }
    for app in &cf.invited_apps {
        uuid::Uuid::parse_str(app).map_err(|_| Error::Unavailable)?;
        let data = cf.request(Method::GET, &format!("access/apps/{app}"), None)?;
        if !policies_ok(&data["result"], invited, &cf.group) {
            return Err(Error::Unavailable);
        }
    }
    let path = format!("access/groups/{invited}");
    let have = members(&cf.request(Method::GET, &path, None)?)?;
    if &have == want {
        return Ok(false);
    }
    let body = body(want);
    cf.request(Method::PUT, &path, Some(&body))?;
    let check = members(&cf.request(Method::GET, &path, None)?)?;
    if &check != want {
        return Err(Error::Unavailable);
    }
    Ok(true)
}

fn ensure_row(db: &Connection) -> Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO access_sync(singleton,fingerprint,synced_at,retry_at,error) VALUES (1,'',0,0,'')",
        [],
    )?;
    Ok(())
}

/// Called by the cleanup worker. Cheap when nothing changed; one Cloudflare round trip
/// every ten minutes otherwise, more when the roster moved.
pub(crate) fn tick<G>(lock: impl Fn() -> Result<G>) -> Result<()>
where
    G: std::ops::Deref<Target = Connection>,
{
    let now = jsonwebtoken::get_current_timestamp();
    let (want, due) = {
        let db = lock()?;
        ensure_row(&db)?;
        let want = desired(&db)?;
        let (fp, synced, retry): (String, u64, u64) = db
            .query_row(
                "SELECT fingerprint,synced_at,retry_at FROM access_sync WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .unwrap_or_default();
        let changed = fp != fingerprint(&want);
        let due = now >= retry && (changed || now.saturating_sub(synced) >= STALE_SECONDS);
        (want, due)
    };
    if !due {
        return Ok(());
    }
    let cf = match Cloudflare::open(true) {
        Ok(cf) if !cf.invited_group.is_empty() => cf,
        _ => {
            count("unconfigured");
            let db = lock()?;
            db.execute(
                "UPDATE access_sync SET retry_at=?,error='unconfigured' WHERE singleton=1",
                params![now + STALE_SECONDS],
            )?;
            return Ok(());
        }
    };
    let result = reconcile(&cf, &want);
    let db = lock()?;
    match result {
        Ok(changed) => {
            db.execute(
                "UPDATE access_sync SET fingerprint=?,synced_at=?,retry_at=0,error='' WHERE singleton=1",
                params![fingerprint(&want), now],
            )?;
            if changed {
                audit(
                    &db,
                    "",
                    None,
                    "access_invited_sync",
                    Some(&format!("{} invited", want.len())),
                    "",
                )?;
                count("updated");
            } else {
                count("unchanged");
            }
            Ok(())
        }
        Err(e) => {
            db.execute(
                "UPDATE access_sync SET retry_at=?,error='cloudflare' WHERE singleton=1",
                params![now + RETRY_SECONDS],
            )?;
            count("failed");
            eprintln!("access invited group sync failed; retry in {RETRY_SECONDS}s");
            Err(e)
        }
    }
}

/// `{"fingerprint","synced_at","retry_at","error","desired"}` for the status listing.
pub(crate) fn status(db: &Connection) -> Result<Value> {
    ensure_row(db)?;
    let (fp, synced, retry, error): (String, u64, u64, String) = db.query_row(
        "SELECT fingerprint,synced_at,retry_at,error FROM access_sync WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let want = desired(db)?;
    Ok(
        json!({"group":GROUP_NAME,"desired":want.len(),"in_sync":fp==fingerprint(&want)&&error.is_empty(),"synced_at":synced,"retry_at":retry,"error":error}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE auth_principals(email TEXT PRIMARY KEY, tier TEXT NOT NULL, since INTEGER NOT NULL);
             CREATE TABLE access_cleanup(discord_id TEXT PRIMARY KEY, email TEXT NOT NULL, phase TEXT NOT NULL);
             CREATE TABLE deauth_outbox(discord_id TEXT PRIMARY KEY, email TEXT NOT NULL, cutoff_ns INTEGER NOT NULL, cloudflare TEXT NOT NULL DEFAULT 'pending');
             CREATE TABLE access_sync(singleton INTEGER PRIMARY KEY CHECK(singleton=1), fingerprint TEXT NOT NULL, synced_at INTEGER NOT NULL, retry_at INTEGER NOT NULL, error TEXT NOT NULL);
             CREATE TABLE audit(at INTEGER, discord_id TEXT, google_email TEXT, action TEXT, detail TEXT, attempt_id TEXT);
             INSERT INTO auth_principals VALUES ('Owner@Example.com','admin',1),('reader@example.com','reader',1),('gone@example.com','reader',1),('out@example.com','reader',1);
             INSERT INTO access_cleanup VALUES ('1','gone@example.com','pending');
             INSERT INTO deauth_outbox VALUES ('2','out@example.com',5,'pending');",
        )
        .unwrap();
        db
    }

    #[test]
    fn desired_is_roster_minus_offboarding_lowercased() {
        let want = desired(&db()).unwrap();
        assert_eq!(
            want.into_iter().collect::<Vec<_>>(),
            ["owner@example.com", "reader@example.com"]
        );
    }

    #[test]
    fn released_cleanup_and_completed_logout_return_to_the_group() {
        let db = db();
        db.execute("UPDATE access_cleanup SET phase='released'", [])
            .unwrap();
        db.execute("UPDATE deauth_outbox SET cloudflare='complete'", [])
            .unwrap();
        assert_eq!(desired(&db).unwrap().len(), 4);
    }

    #[test]
    fn members_refuses_a_group_that_is_not_ours() {
        let ok = json!({"result":{"name":GROUP_NAME,"include":[{"email":{"email":"A@example.com"}}],"exclude":[],"require":[]}});
        assert_eq!(
            members(&ok).unwrap().into_iter().collect::<Vec<_>>(),
            ["a@example.com"]
        );
        let other = json!({"result":{"name":"Vulkan offboarded identities","include":[],"exclude":[],"require":[]}});
        assert!(members(&other).is_err());
        let rule = json!({"result":{"name":GROUP_NAME,"include":[{"everyone":{}}],"exclude":[],"require":[]}});
        assert!(members(&rule).is_err());
        let required = json!({"result":{"name":GROUP_NAME,"include":[],"exclude":[],"require":[{"login_method":{"id":"x"}}]}});
        assert!(members(&required).is_err());
    }

    #[test]
    fn policies_must_include_invited_and_exclude_offboarded() {
        let app = |include: Value, exclude: Value, decision: &str| json!({"policies":[{"decision":decision,"include":include,"exclude":exclude}]});
        let inv = json!([{"group":{"id":"inv"}}]);
        let off = json!([{"group":{"id":"off"}}]);
        assert!(policies_ok(
            &app(inv.clone(), off.clone(), "allow"),
            "inv",
            "off"
        ));
        assert!(!policies_ok(
            &app(inv.clone(), json!([]), "allow"),
            "inv",
            "off"
        ));
        assert!(!policies_ok(
            &app(
                json!([{"email":{"email":"a@example.com"}}]),
                off.clone(),
                "allow"
            ),
            "inv",
            "off"
        ));
        assert!(!policies_ok(
            &app(
                json!([{"group":{"id":"inv"}},{"everyone":{}}]),
                off.clone(),
                "allow"
            ),
            "inv",
            "off"
        ));
        assert!(!policies_ok(
            &app(inv.clone(), off.clone(), "bypass"),
            "inv",
            "off"
        ));
        assert!(!policies_ok(&json!({"policies":[]}), "inv", "off"));
    }

    #[test]
    fn status_reports_drift_until_a_sync_confirms() {
        let db = db();
        let s = status(&db).unwrap();
        assert_eq!(s["desired"], 2);
        assert_eq!(s["in_sync"], false);
        let fp = fingerprint(&desired(&db).unwrap());
        db.execute("UPDATE access_sync SET fingerprint=?,synced_at=7", [fp])
            .unwrap();
        assert_eq!(status(&db).unwrap()["in_sync"], true);
        db.execute(
            "INSERT INTO auth_principals VALUES ('new@example.com','reader',1)",
            [],
        )
        .unwrap();
        assert_eq!(status(&db).unwrap()["in_sync"], false);
    }

    #[test]
    fn tick_without_cloudflare_configuration_records_and_waits() {
        let db = std::sync::Mutex::new(db());
        tick(|| db.lock().map_err(|_| Error::Unavailable)).unwrap();
        let s = status(&db.lock().unwrap()).unwrap();
        assert_eq!(s["error"], "unconfigured");
        assert!(s["retry_at"].as_u64().unwrap() > 0);
    }
}
