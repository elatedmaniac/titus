//! Native read-only compatibility endpoints over the authoritative identity tables.
use crate::{Error, Result, identity_database::IdentityDatabase};
use axum::{
    Json,
    extract::Query,
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub struct IdentityReads {
    database: IdentityDatabase,
    /// Grafana's static read-only credential (kept: its datasource cannot sign assertions).
    readonly: crate::workload::Secret,
    /// Transition only: the static internal bearer, honoured while configured.
    internal: crate::workload::Secret,
    keys: Value,
}
#[derive(Deserialize)]
struct Changes {
    #[serde(default = "default_limit")]
    limit: usize,
}
fn default_limit() -> usize {
    100
}
impl IdentityReads {
    pub fn from_environment() -> Result<Self> {
        let readonly = crate::workload::Secret::env("LINK_READONLY_TOKEN", 16)?;
        let internal = crate::workload::Secret::env("LINK_INTERNAL_TOKEN", 16)?;
        let root = std::env::var("LINK_DATA_DIR").unwrap_or_else(|_| "/data/link".into());
        Ok(Self {
            database: IdentityDatabase::open(PathBuf::from(root).join("bindings.sqlite"))?,
            readonly,
            internal,
            keys: crate::workload::verification_keys(None),
        })
    }
    pub fn matches(uri: &Uri) -> bool {
        matches!(uri.path(), "/principals" | "/changes")
            || ["/principals/", "/access/", "/bindings/"]
                .iter()
                .any(|prefix| {
                    uri.path()
                        .strip_prefix(prefix)
                        .is_some_and(|v| !v.is_empty() && !v.contains('/'))
                })
    }
    fn value(&self, headers: &HeaderMap, uri: &Uri) -> Result<Value> {
        // Binding lookup is internal-only; roster reads also admit the read-only credential.
        let internal = (&self.internal, crate::workload::Verifier::IdentityInternal);
        let readonly = (&self.readonly, crate::workload::Verifier::IdentityReadonly);
        let statics: &[(&crate::workload::Secret, crate::workload::Verifier)] =
            if uri.path().starts_with("/bindings/") {
                &[internal]
            } else {
                &[readonly, internal]
            };
        crate::workload::authenticate(
            headers,
            "authorization",
            true,
            &self.keys,
            "identity",
            crate::workload::route_clients("identity"),
            statics,
        )?;
        let connection = self.database.lock()?;
        let db = connection.unchecked_transaction()?;
        let result = match uri.path() {
            "/principals" => {
                let mut stmt = db.prepare_cached(
                    "SELECT email,tier FROM auth_principals ORDER BY email LIMIT 4097",
                )?;
                let values = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            Value::String(r.get::<_, String>(1)?),
                        ))
                    })?
                    .collect::<std::result::Result<serde_json::Map<String, Value>, _>>()?;
                if values.len() > 4096 {
                    return Err(Error::Unavailable);
                }
                Value::Object(values)
            }
            "/changes" => {
                let Query(query) =
                    Query::<Changes>::try_from_uri(uri).map_err(|_| Error::Invalid)?;
                if !(1..=1000).contains(&query.limit) {
                    return Err(Error::Invalid);
                }
                let mut stmt = db.prepare_cached("SELECT email,at,actor,old_tier,new_tier FROM auth_changes ORDER BY at DESC,id DESC LIMIT ?")?;
                Value::Array(stmt.query_map([crate::safe::i64_of(query.limit)], |r| Ok(json!({"email":r.get::<_,String>(0)?,"at":r.get::<_,i64>(1)?,"by":r.get::<_,String>(2)?,"from":r.get::<_,Option<String>>(3)?,"to":r.get::<_,String>(4)?})))?.collect::<std::result::Result<Vec<_>,_>>()?)
            }
            path if path.starts_with("/bindings/") => {
                let discord = percent_encoding::percent_decode_str(
                    path.strip_prefix("/bindings/").unwrap_or(""),
                )
                .decode_utf8()
                .map_err(|_| Error::Invalid)?;
                if discord.is_empty() || discord.len() > 32 || discord.contains(['/', '\0']) {
                    return Err(Error::Invalid);
                }
                let mut result: Value = db.prepare_cached("SELECT discord_id,google_email,linked_at,reattest_by,given_name,full_name,picture FROM binding WHERE discord_id=? AND reattest_by>?")?.query_row(params![discord, jsonwebtoken::get_current_timestamp()], |r| Ok(json!({"principal_id":null,"discord_id":r.get::<_,String>(0)?,"google_email":r.get::<_,String>(1)?,"linked_at":r.get::<_,i64>(2)?,"reattest_by":r.get::<_,i64>(3)?,"given_name":r.get::<_,Option<String>>(4)?,"full_name":r.get::<_,Option<String>>(5)?,"picture":r.get::<_,Option<String>>(6)?}))).optional()?.ok_or(Error::Missing)?;
                let email = result["google_email"].as_str().ok_or(Error::Unavailable)?;
                for (kind, subject) in [("discord", discord.as_ref()), ("email", email)] {
                    let value = if kind == "email" {
                        subject.trim().to_lowercase()
                    } else {
                        subject.to_owned()
                    };
                    let digest = format!("{:x}", Sha256::digest(value.as_bytes()));
                    if db.prepare_cached("SELECT 1 FROM ban_key k JOIN account_ban b USING(discord_id) WHERE b.active=1 AND k.kind=? AND k.digest=? LIMIT 1")?.query_row(params![kind,digest], |_| Ok(())).optional()?.is_some() { return Err(Error::Missing); }
                    let digest = format!(
                        "{:x}",
                        Sha256::digest(subject.trim().to_lowercase().as_bytes())
                    );
                    if db
                        .prepare_cached("SELECT 1 FROM privacy_blocks WHERE digest=?")?
                        .query_row([digest], |_| Ok(()))
                        .optional()?
                        .is_some()
                    {
                        return Err(Error::Missing);
                    }
                }
                if db
                    .query_row(
                        "SELECT 1 FROM identity_migration WHERE singleton=1",
                        [],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some()
                {
                    let principal: String = db.prepare_cached("SELECT id FROM stable_principal WHERE discord_id=? AND storage_alias=? AND issuer IS NOT NULL AND external_subject IS NOT NULL")?.query_row(params![discord,email], |r| r.get(0)).optional()?.ok_or(Error::Missing)?;
                    result["principal_id"] = Value::String(principal);
                }
                result
            }
            path => {
                let (access, encoded) = if let Some(value) = path.strip_prefix("/access/") {
                    (true, value)
                } else {
                    (
                        false,
                        path.strip_prefix("/principals/").ok_or(Error::Missing)?,
                    )
                };
                let email = percent_encoding::percent_decode_str(encoded)
                    .decode_utf8()
                    .map_err(|_| Error::Invalid)?
                    .to_lowercase();
                if email.len() > 320 || email.contains(['/', '\0']) {
                    return Err(Error::Invalid);
                }
                let (tier, since): (String, i64) = db
                    .prepare_cached("SELECT tier,since FROM auth_principals WHERE email=?")?
                    .query_row([&email], |r| Ok((r.get(0)?, r.get(1)?)))
                    .optional()?
                    .ok_or(Error::Missing)?;
                if access {
                    let tiers = ["reader", "operator", "admin"];
                    let rank = tiers
                        .iter()
                        .position(|v| *v == tier)
                        .ok_or(Error::Unavailable)?;
                    let mut stmt = db.prepare_cached("SELECT at,actor,old_tier,new_tier FROM auth_changes WHERE email=? ORDER BY at DESC,id DESC LIMIT 20")?;
                    let changes = stmt.query_map(params![email], |r| Ok(json!({"at":r.get::<_,i64>(0)?,"by":r.get::<_,String>(1)?,"from":r.get::<_,Option<String>>(2)?,"to":r.get::<_,String>(3)?})))?.collect::<std::result::Result<Vec<_>,_>>()?;
                    json!({"email":email,"tier":tier,"since":since,"reaches":tiers[..=rank],"changes":changes})
                } else {
                    json!({"email":email,"tier":tier})
                }
            }
        };
        db.commit()?;
        if serde_json::to_vec(&result)
            .map_err(|_| Error::Unavailable)?
            .len()
            > 1024 * 1024
        {
            return Err(Error::Unavailable);
        }
        Ok(result)
    }
    pub fn respond(&self, headers: &HeaderMap, uri: &Uri) -> Response {
        let (status, body) = match self.value(headers, uri) {
            Ok(value) => (StatusCode::OK, value),
            Err(Error::Denied) => (
                StatusCode::UNAUTHORIZED,
                json!({"detail":"Principal API requires a bearer token."}),
            ),
            Err(Error::Missing) => (
                StatusCode::NOT_FOUND,
                json!({"detail":if uri.path().starts_with("/bindings/") {"No live binding for this Discord account."} else {"No such principal."}}),
            ),
            Err(Error::Invalid) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"detail":"Invalid request."}),
            ),
            Err(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"detail":"Identity storage unavailable."}),
            ),
        };
        (status, [("Cache-Control","no-store"),("X-Frame-Options","DENY"),("X-Content-Type-Options","nosniff"),("Referrer-Policy","no-referrer"),("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")], Json(body)).into_response()
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::io::Read;

    #[test]
    #[ignore = "requires a private backup of actual identity tables and private input on stdin"]
    fn actual_binding_snapshot_refuses_inactive_identity() {
        let mut input = String::new();
        std::io::stdin()
            .take(32769)
            .read_to_string(&mut input)
            .unwrap();
        assert!(input.len() <= 32768);
        let input: Value = serde_json::from_str(&input).unwrap();
        // The harness mounts only a disposable backup, never the live identity volume.
        let path = PathBuf::from("/probe/bindings.sqlite");
        let reads = IdentityReads {
            database: IdentityDatabase::open(path.clone()).unwrap(),
            readonly: crate::workload::Secret::Env(Some(
                input["readonly"].as_str().unwrap().to_owned(),
            )),
            internal: crate::workload::Secret::Env(Some(
                input["internal"].as_str().unwrap().to_owned(),
            )),
            keys: crate::workload::verification_keys(None),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {}", input["internal"].as_str().unwrap()))
                .unwrap(),
        );
        let mut db = rusqlite::Connection::open(path).unwrap();
        let (discord, email, expiry): (String, String, i64) = db.query_row(
            "SELECT b.discord_id,b.google_email,b.reattest_by FROM binding b JOIN stable_principal p ON p.discord_id=b.discord_id AND p.storage_alias=b.google_email WHERE b.reattest_by>? AND p.issuer IS NOT NULL AND p.external_subject IS NOT NULL LIMIT 1",
            [jsonwebtoken::get_current_timestamp()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert!(discord.bytes().all(|v| v.is_ascii_digit()));
        let uri: Uri = format!("/bindings/{discord}").parse().unwrap();
        let status = || reads.respond(&headers, &uri).status();
        assert_eq!(status(), StatusCode::OK);
        let mut cases = 0;
        db.execute(
            "UPDATE binding SET reattest_by=0 WHERE discord_id=?",
            [&discord],
        )
        .unwrap();
        assert_eq!(status(), StatusCode::NOT_FOUND);
        db.execute(
            "UPDATE binding SET reattest_by=? WHERE discord_id=?",
            params![expiry, discord],
        )
        .unwrap();
        assert_eq!(status(), StatusCode::OK);
        cases += 1;
        for subject in [&discord, &email] {
            let hash = format!(
                "{:x}",
                Sha256::digest(subject.trim().to_lowercase().as_bytes())
            );
            assert_eq!(
                db.execute("INSERT INTO privacy_blocks(digest) VALUES (?)", [&hash])
                    .unwrap(),
                1
            );
            assert_eq!(status(), StatusCode::NOT_FOUND);
            db.execute("DELETE FROM privacy_blocks WHERE digest=?", [&hash])
                .unwrap();
            assert_eq!(status(), StatusCode::OK);
            cases += 1;
        }
        for (kind, subject) in [("discord", &discord), ("email", &email)] {
            let value = if kind == "email" {
                subject.trim().to_lowercase()
            } else {
                subject.clone()
            };
            let hash = format!("{:x}", Sha256::digest(value.as_bytes()));
            let tx = db.transaction().unwrap();
            tx.execute("INSERT INTO account_ban(discord_id,active,was_admin,changed_ns) VALUES (?,1,0,0) ON CONFLICT(discord_id) DO UPDATE SET active=1", [&discord]).unwrap();
            tx.execute(
                "INSERT OR IGNORE INTO ban_key(discord_id,kind,digest) VALUES (?,?,?)",
                params![discord, kind, hash],
            )
            .unwrap();
            tx.commit().unwrap();
            assert_eq!(status(), StatusCode::NOT_FOUND);
            db.execute(
                "UPDATE account_ban SET active=0 WHERE discord_id=?",
                [&discord],
            )
            .unwrap();
            assert_eq!(status(), StatusCode::OK);
            db.execute(
                "DELETE FROM ban_key WHERE discord_id=? AND kind=? AND digest=?",
                params![discord, kind, hash],
            )
            .unwrap();
            cases += 1;
        }
        for column in ["issuer", "external_subject"] {
            let old: String = db
                .query_row(
                    &format!("SELECT {column} FROM stable_principal WHERE discord_id=?"),
                    [&discord],
                    |r| r.get(0),
                )
                .unwrap();
            db.execute(
                &format!("UPDATE stable_principal SET {column}=NULL WHERE discord_id=?"),
                [&discord],
            )
            .unwrap();
            assert_eq!(status(), StatusCode::NOT_FOUND);
            db.execute(
                &format!("UPDATE stable_principal SET {column}=? WHERE discord_id=?"),
                params![old, discord],
            )
            .unwrap();
            assert_eq!(status(), StatusCode::OK);
            cases += 1;
        }
        println!(
            "actual binding backup: {cases} inactive-state refusals and fresh-snapshot recoveries passed; production database was not mounted"
        );
    }
}
