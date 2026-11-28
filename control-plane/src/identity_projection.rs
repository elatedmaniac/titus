//! Serialize derived identity snapshots with the remaining Python publisher.
use crate::{Error, Result, identity_database::IdentityDatabase};
use rusqlite::Connection;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or(Error::Unavailable)?;
    let temp = parent.join(format!(".identity-{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)
            .map_err(|_| Error::Unavailable)?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|_| Error::Unavailable)?;
        // `path` is the projection file named in this service's configuration, not request input.
        // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        std::fs::rename(&temp, path).map_err(|_| Error::Unavailable)?;
        // `parent` is that configured file's directory.
        // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Unavailable)
    })();
    let _ = std::fs::remove_file(temp);
    result
}
fn map(db: &Connection, sql: &str) -> Result<std::collections::BTreeMap<String, u64>> {
    Ok(db
        .prepare(sql)?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?)
}
pub(crate) fn publish(database: &IdentityDatabase) -> Result<()> {
    let revocations =
        PathBuf::from(std::env::var("AUTH_REVOCATIONS_FILE").map_err(|_| Error::Unavailable)?);
    let roster = PathBuf::from(
        std::env::var("LINK_ROSTER_PATH").unwrap_or_else(|_| "/roster/principals".into()),
    );
    if !revocations.is_absolute() || !roster.is_absolute() {
        return Err(Error::Unavailable);
    }
    let result = (|| {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(revocations.with_file_name(".identity-publication.lock"))
            .map_err(|_| Error::Unavailable)?;
        lock.lock().map_err(|_| Error::Unavailable)?;
        let db = database.lock()?;
        let tx = db.unchecked_transaction()?;
        let mut cutoffs = map(&tx, "SELECT subject,cutoff_ns FROM credential_revocation")?;
        let jobs = map(&tx, "SELECT subject,cutoff_ns FROM job_revocation")?;
        for digest in tx.prepare("SELECT k.digest FROM ban_key k JOIN account_ban b USING(discord_id) WHERE b.active=1 AND k.kind IN ('email','principal')")?.query_map([],|r|r.get::<_,String>(0))? {cutoffs.insert(digest?,i64::MAX as u64);}
        for email in tx
            .prepare("SELECT email FROM access_cleanup WHERE phase!='released'")?
            .query_map([], |r| r.get::<_, String>(0))?
        {
            cutoffs.insert(
                format!(
                    "{:x}",
                    Sha256::digest(email?.trim().to_lowercase().as_bytes())
                ),
                i64::MAX as u64,
            );
        }
        let people = tx
            .prepare("SELECT email,tier FROM auth_principals ORDER BY email")?
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if people.iter().any(|(email, tier)| {
            email.chars().any(char::is_whitespace)
                || !["reader", "operator", "admin"].contains(&tier.as_str())
        }) {
            return Err(Error::Unavailable);
        }
        let mut text =
            String::from("# rendered by control-plane; change tiers through the authorized API\n");
        for (email, tier) in people {
            text.push_str(&format!("{email} {tier}\n"));
        }
        // `<channel_id> chat|exec  # label`: the grammar the bot's channels module parses.
        let rows = tx
            .prepare("SELECT channel_id,exec,label FROM allowed_channel ORDER BY channel_id")?
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut channels = String::from(
            "# rendered by control-plane; register channels through the authorized API\n",
        );
        for (id, exec, label) in rows {
            if id.chars().any(|c| !c.is_ascii_digit()) {
                return Err(Error::Unavailable);
            }
            let label: String = label.chars().filter(|c| !c.is_control()).collect();
            channels.push_str(&format!(
                "{id} {}{}\n",
                if exec == 1 { "exec" } else { "chat" },
                if label.is_empty() {
                    String::new()
                } else {
                    format!("  # {label}")
                }
            ));
        }
        let bytes = serde_json::to_vec(&json!({"version":1,"cutoffs":cutoffs,"job_cutoffs":jobs}))
            .map_err(|_| Error::Unavailable)?;
        replace(&roster, text.as_bytes())?;
        replace(&roster.with_file_name("channels"), channels.as_bytes())?;
        replace(&revocations, &bytes)?;
        tx.commit()?;
        Ok(())
    })();
    if result.is_err()
        && std::fs::remove_file(&revocations).is_err()
        && let Ok(mut file) = OpenOptions::new()
            .write(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&revocations)
    {
        let _ = file.write_all(b"{}").and_then(|_| file.sync_all());
    }
    result
}
