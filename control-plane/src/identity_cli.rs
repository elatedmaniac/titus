//! Operator subcommands that replaced the Python one-shots run inside the image:
//! token minting, key generation, inference issuer/workload keys, privacy
//! maintenance, the identity migration journal and offline storage preparation.
//! Every command reads the same environment and stdin contract as its predecessor
//! and prints the same JSON, so the host scripts only changed their entrypoint.
use crate::{
    Error, Result,
    identity_database::IdentityDatabase,
    identity_signing::{Signer, now_ns},
    identity_startup::{data_dir, migrate, open},
    identity_writes::present,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const COMMANDS: [&str; 6] = [
    "mint-token",
    "gen-token-key",
    "identity-keys",
    "privacy-maintenance",
    "identity-migration",
    "storage-prepare",
];

/// `CONTROL_IDENTITY` turns the 8110 listener on.
pub fn identity_enabled() -> bool {
    std::env::var("CONTROL_IDENTITY").as_deref() == Ok("true")
}

/// Run an operator subcommand; `None` means the arguments were not one.
pub fn run(args: Vec<String>) -> Option<i32> {
    let command = args.first()?;
    if !COMMANDS.contains(&command.as_str()) {
        return None;
    }
    let rest = &args[1..];
    let outcome = match command.as_str() {
        "mint-token" => mint_token(rest),
        "gen-token-key" => gen_token_key(),
        "identity-keys" => identity_keys(rest),
        "privacy-maintenance" => privacy_maintenance(),
        "identity-migration" => identity_migration(rest),
        _ => storage_prepare(),
    };
    Some(match outcome {
        Ok(()) => 0,
        Err(Failure::Usage(message)) => {
            eprintln!("usage: {message}");
            2
        }
        Err(Failure::Refused(message)) => {
            eprintln!("error: {message}");
            1
        }
    })
}

#[derive(Debug)]
enum Failure {
    Usage(String),
    Refused(String),
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Failure::Refused(
            match error {
                Error::Denied => "permission refused",
                Error::Missing => "unknown record",
                Error::Conflict => "state conflict",
                Error::Invalid => "invalid input",
                Error::Unavailable => "storage or configuration unavailable",
                Error::Busy => "busy",
                Error::Cancelled => "cancelled",
            }
            .into(),
        )
    }
}
impl From<rusqlite::Error> for Failure {
    fn from(_: rusqlite::Error) -> Self {
        Failure::Refused("identity storage operation failed".into())
    }
}
type Outcome = std::result::Result<(), Failure>;
fn usage(text: &str) -> Failure {
    Failure::Usage(text.into())
}
fn refused(text: &str) -> Failure {
    Failure::Refused(text.into())
}
fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}
fn digit_id(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}
fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn digest(value: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(value.trim().to_lowercase().as_bytes())
    )
}
fn stdin_bytes(limit: usize) -> std::result::Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refused("could not read stdin"))?;
    if bytes.len() > limit {
        return Err(refused("stdin exceeds the accepted size"));
    }
    Ok(bytes)
}
fn print_json(value: &Value) {
    println!("{value}");
}

// ── tokens ────────────────────────────────────────────────────────────────────

/// `mint-token <email> <audience> [ttl] [--svc NAME] [--rid ID]`
fn mint_token(args: &[String]) -> Outcome {
    let (Some(sub), Some(aud)) = (args.first(), args.get(1)) else {
        return Err(usage(
            "mint-token <email> <audience> [ttl-seconds] [--svc NAME] [--rid ID]",
        ));
    };
    let ttl: u64 = args
        .get(2)
        .filter(|v| !v.starts_with("--"))
        .map_or(Ok(900), |v| v.parse())
        .map_err(|_| usage("ttl must be a positive integer"))?;
    if !(1..=86400).contains(&ttl) {
        return Err(usage("ttl must be between 1 and 86400 seconds"));
    }
    let signer = Signer::configured()
        .map_err(|_| refused("LINK_TOKEN_SIGNING_KEY (or LINK_TOKEN_SIGNING_KEYS) is not set"))?;
    let issued_ns = now_ns()?;
    let now = issued_ns / 1_000_000_000;
    let mut claims = json!({"iss":"discord-link","sub":sub.trim().to_lowercase(),"aud":aud,"iat":now,"issued_ns":issued_ns,"exp":now+ttl,"jti":uuid::Uuid::new_v4().simple().to_string()});
    if let Some(rid) = option(args, "--rid").filter(|v| !v.is_empty()) {
        claims["rid"] = rid.chars().take(32).collect::<String>().into();
    }
    if let Some(svc) = option(args, "--svc")
        .map(str::to_owned)
        .or_else(|| std::env::var("MINT_SVC").ok())
        .filter(|v| !v.is_empty())
    {
        claims["svc"] = svc.into();
    }
    println!("{}", signer.sign("strands+jwt", &claims)?);
    Ok(())
}

/// Print a fresh Ed25519 seed and its public half, in the layout operators paste from.
fn gen_token_key() -> Outcome {
    let mut seed = [0u8; 32];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| refused("entropy unavailable"))?;
    let key =
        Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| refused("key generation failed"))?;
    println!();
    println!("  PRIVATE  ->  pass insert strands/LINK_TOKEN_SIGNING_KEY");
    println!("    {}", URL_SAFE_NO_PAD.encode(seed));
    println!();
    println!("  PUBLIC   ->  .env AGENT_TOKEN_PUBLIC_KEY   (docling + ds-kernel)");
    println!("    {}", URL_SAFE_NO_PAD.encode(key.public_key().as_ref()));
    println!();
    println!(
        "  Rotating: append the new seed to LINK_TOKEN_SIGNING_KEYS behind the current one, publish"
    );
    println!(
        "  the JWK set from GET /jwks to every AGENT_TOKEN_PUBLIC_KEY consumer, promote the new seed"
    );
    println!("  to the front, and drop the old seed after the longest token lifetime. See");
    println!("  docs/identity-key-rotation.md.");
    println!();
    seed.fill(0);
    Ok(())
}

// ── inference issuer and workload keys ────────────────────────────────────────

fn private_store(path: &Path, schema: &str) -> std::result::Result<Connection, Failure> {
    let parent = path
        .parent()
        .ok_or_else(|| refused("invalid key store path"))?;
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .map_err(|_| refused("cannot create the key store directory"))?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| refused("cannot secure the key store directory"))?;
    }
    if !path.exists() {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| refused("cannot create the key store"))?;
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|_| refused("key store unreadable"))?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(refused("Key store must be private"));
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_secs(10))?;
    db.execute_batch("PRAGMA secure_delete=ON")?;
    db.execute_batch(schema)?;
    Ok(db)
}
fn issuer_store() -> std::result::Result<Connection, Failure> {
    private_store(
        &data_dir().join("inference/issuer.sqlite3"),
        "CREATE TABLE IF NOT EXISTS signing_keys (kid TEXT PRIMARY KEY, seed BLOB, public TEXT NOT NULL, created INTEGER NOT NULL, activate INTEGER NOT NULL, retired INTEGER, revoked INTEGER NOT NULL DEFAULT 0, registered INTEGER NOT NULL DEFAULT 0)",
    )
}
fn client_store() -> std::result::Result<Connection, Failure> {
    private_store(
        &data_dir().join("inference/clients.sqlite3"),
        "CREATE TABLE IF NOT EXISTS clients(client TEXT PRIMARY KEY, enabled INTEGER NOT NULL, generation INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS client_keys(client TEXT NOT NULL,kid TEXT NOT NULL,jwk TEXT NOT NULL,expires INTEGER NOT NULL, PRIMARY KEY(client,kid));
         CREATE TABLE IF NOT EXISTS assertion_replay(client TEXT NOT NULL,jti TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(client,jti));",
    )
}

fn publish_if_configured() -> Outcome {
    if std::env::var_os("AUTH_REVOCATIONS_FILE").is_some() {
        let bindings = data_dir().join("bindings.sqlite");
        if bindings.is_file() {
            let db = IdentityDatabase::open(bindings)
                .map_err(|_| refused("cannot open identity database"))?;
            crate::identity_projection::publish(&db)
                .map_err(|_| refused("cannot publish revocation projection"))?;
        }
    }
    Ok(())
}

/// `identity-keys {enroll|reenroll|disable|status|revoke-key --kid K|recover-issuer} [--client NAME] [--public-file F]`
fn identity_keys(args: &[String]) -> Outcome {
    let action = args.first().map(String::as_str).unwrap_or("");
    let now = jsonwebtoken::get_current_timestamp();
    let client = option(args, "--client").unwrap_or("discord-bot");
    if !broker_authn::workload::CLIENTS.contains(&client) {
        return Err(refused("Unknown workload client"));
    }
    match action {
        "enroll" | "reenroll" => {
            let bytes = match option(args, "--public-file") {
                Some(path) => {
                    std::fs::read(path).map_err(|_| refused("cannot read --public-file"))?
                }
                None => stdin_bytes(65536)?,
            };
            let jwks =
                broker_authn::strict::parse(&bytes).map_err(|_| refused("invalid JWK set"))?;
            let keys = jwks["keys"]
                .as_array()
                .filter(|k| (1..=2).contains(&k.len()))
                .ok_or_else(|| refused("Unknown workload or invalid keys"))?;
            for key in keys {
                crate::identity_inference::valid_public(key)
                    .map_err(|_| refused("Invalid public key"))?;
            }
            let mut db = client_store()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if action == "reenroll" {
                if tx.execute(
                    "UPDATE clients SET enabled=1,generation=generation+1 WHERE client=?",
                    [client],
                )? != 1
                {
                    return Err(refused("Unknown workload"));
                }
                tx.execute("DELETE FROM client_keys WHERE client=?", [client])?;
            } else if tx
                .execute("INSERT INTO clients VALUES (?,1,1)", [client])
                .is_err()
            {
                return Err(refused(
                    "workload is already enrolled; use reenroll for explicit recovery",
                ));
            }
            for key in keys {
                tx.execute(
                    "INSERT INTO client_keys VALUES (?,?,?,?)",
                    params![
                        client,
                        key["kid"].as_str().unwrap_or(""),
                        key.to_string(),
                        now + 8 * 86400
                    ],
                )?;
            }
            tx.commit()?;
            publish_if_configured()?;
            Ok(())
        }
        "disable" => {
            if client_store()?.execute(
                "UPDATE clients SET enabled=0,generation=generation+1 WHERE client=?",
                [client],
            )? != 1
            {
                return Err(refused("Unknown workload"));
            }
            publish_if_configured()?;
            Ok(())
        }
        "revoke-key" => {
            let kid =
                option(args, "--kid").ok_or_else(|| usage("identity-keys revoke-key --kid KID"))?;
            if issuer_store()?.execute(
                "UPDATE signing_keys SET revoked=1,seed=NULL WHERE kid=?",
                [kid],
            )? != 1
            {
                return Err(refused("Unknown key"));
            }
            Ok(())
        }
        "recover-issuer" => {
            let mut db = issuer_store()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute("UPDATE signing_keys SET revoked=1,seed=NULL", [])?;
            crate::identity_inference::new_key(&tx, now, now)?;
            tx.commit()?;
            Ok(())
        }
        "status" => {
            let db = issuer_store()?;
            let mut stmt = db.prepare(
                "SELECT kid,created,activate,retired,revoked FROM signing_keys ORDER BY created",
            )?;
            let keys = stmt
                .query_map([], |r| {
                    Ok(json!({"kid":r.get::<_,String>(0)?,"created":r.get::<_,i64>(1)?,"activate":r.get::<_,i64>(2)?,"retired":r.get::<_,Option<i64>>(3)?,"revoked":r.get::<_,i64>(4)?}))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let clients = client_store()?;
            let mut stmt = clients.prepare(
                "SELECT c.client,c.enabled,c.generation,(SELECT count(*) FROM client_keys k WHERE k.client=c.client AND k.expires>?) FROM clients c ORDER BY c.client",
            )?;
            let workloads = stmt
                .query_map([now], |r| {
                    Ok(json!({"client":r.get::<_,String>(0)?,"enabled":r.get::<_,i64>(1)?==1,"generation":r.get::<_,i64>(2)?,"active_keys":r.get::<_,i64>(3)?}))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            print_json(&json!({"issuer_keys":keys,"workload_clients":workloads}));
            Ok(())
        }
        _ => Err(usage(
            "identity-keys {enroll|reenroll|disable|status|revoke-key --kid KID|recover-issuer} [--client discord-bot|docling-ingest|rag-mcp] [--public-file F]",
        )),
    }
}

// ── privacy maintenance ───────────────────────────────────────────────────────

fn row_json(db: &Connection, sql: &str, args: impl rusqlite::Params) -> Result<Option<Value>> {
    let mut stmt = db.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().iter().map(|v| v.to_string()).collect();
    Ok(stmt
        .query_row(args, |r| {
            let mut map = serde_json::Map::new();
            for (i, key) in names.iter().enumerate() {
                let value = match r.get_ref(i)? {
                    rusqlite::types::ValueRef::Integer(n) => json!(n),
                    rusqlite::types::ValueRef::Real(n) => json!(n),
                    rusqlite::types::ValueRef::Text(v) => json!(String::from_utf8_lossy(v)),
                    _ => Value::Null,
                };
                map.insert(key.clone(), value);
            }
            Ok(Value::Object(map))
        })
        .optional()?)
}
struct Privacy {
    owner: String,
}
impl Privacy {
    fn get(&self, db: &Connection, id: &str) -> std::result::Result<Value, Failure> {
        if !lower_hex(id, 32) {
            return Err(refused("Invalid request ID"));
        }
        row_json(db, "SELECT * FROM privacy_requests WHERE id=?", [id])?
            .ok_or_else(|| refused("Unknown request"))
    }
    fn owner_check(&self, db: &Connection, actor: &str) -> Outcome {
        let tier: Option<String> = db
            .query_row(
                "SELECT tier FROM auth_principals WHERE email=?",
                [actor],
                |r| r.get(0),
            )
            .optional()?;
        if self.owner.is_empty() || actor != self.owner || tier.as_deref() != Some("admin") {
            return Err(refused("Current configured owner/admin approval required"));
        }
        if !present(
            db,
            "SELECT 1 FROM binding WHERE google_email=? AND reattest_by>?",
            params![actor, jsonwebtoken::get_current_timestamp()],
        )? {
            return Err(refused("Owner must have a current linked identity"));
        }
        Ok(())
    }
    fn request(
        &self,
        db: &mut Connection,
        email: &str,
        discord_id: &str,
    ) -> std::result::Result<Value, Failure> {
        if !digit_id(discord_id, 32) {
            return Err(refused("Invalid Discord ID"));
        }
        let email = email.trim().to_lowercase();
        let valid = email.split_once('@').is_some_and(|(local, domain)| {
            (1..=128).contains(&local.len())
                && (1..=125).contains(&domain.len())
                && !email
                    .chars()
                    .any(|c| c.is_whitespace() || "@/\\".contains(c) && c != '@')
                && email.matches('@').count() == 1
        });
        if !valid {
            return Err(refused("Invalid target email"));
        }
        if email == self.owner
            || present(
                db,
                "SELECT 1 FROM privacy_blocks WHERE digest=?",
                [digest(&email)],
            )?
        {
            return Err(refused(
                "Owner self-erasure and blocked identities require separate recovery",
            ));
        }
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut stmt = tx.prepare(
            "SELECT google_email,discord_id FROM binding WHERE google_email=? OR discord_id=?",
        )?;
        let mismatch = stmt
            .query_map(params![email, discord_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
            .iter()
            .any(|(e, d)| *e != email || *d != discord_id);
        drop(stmt);
        if mismatch {
            return Err(refused("Target email and Discord identity do not match"));
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT id FROM privacy_requests WHERE email=? AND state!='complete'",
                [&email],
                |r| r.get(0),
            )
            .optional()?;
        let id = match existing {
            Some(id) => id,
            None => {
                let id = uuid::Uuid::new_v4().simple().to_string();
                tx.execute(
                    "INSERT INTO privacy_requests(id,email,discord_id,state,created) VALUES (?,?,?,'requested',?)",
                    params![id, email, discord_id, jsonwebtoken::get_current_timestamp()],
                )?;
                id
            }
        };
        let row = self.get(&tx, &id)?;
        tx.commit()?;
        Ok(row)
    }
    fn plan(
        &self,
        db: &mut Connection,
        id: &str,
        plan: &Value,
    ) -> std::result::Result<Value, Failure> {
        let payload = canonical(plan);
        if payload.len() > 2 * 1024 * 1024 {
            return Err(refused(
                "Plan exceeds the private review size limit; no partial plan accepted",
            ));
        }
        let sha = format!("{:x}", Sha256::digest(payload.as_bytes()));
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = self.get(&tx, id)?;
        if !["requested", "planned", "approved"].contains(&row["state"].as_str().unwrap_or("")) {
            return Err(refused("Execution started; resume the approved plan"));
        }
        tx.execute(
            "UPDATE privacy_requests SET plan=?,sha=?,state='planned',approved_by='',expires=0 WHERE id=?",
            params![payload, sha, id],
        )?;
        let row = self.get(&tx, id)?;
        tx.commit()?;
        Ok(row)
    }
    fn approved(
        &self,
        db: &Connection,
        id: &str,
        sha: &str,
    ) -> std::result::Result<Value, Failure> {
        let row = self.get(db, id)?;
        self.owner_check(db, row["approved_by"].as_str().unwrap_or(""))?;
        let state = row["state"].as_str().unwrap_or("");
        if sha.is_empty()
            || row["sha"] != sha
            || !["approved", "applying", "review"].contains(&state)
        {
            return Err(refused("Matching owner-approved plan required"));
        }
        if state == "approved"
            && row["expires"].as_u64().unwrap_or(0) < jsonwebtoken::get_current_timestamp()
        {
            return Err(refused("Approval expired; plan and approve again"));
        }
        Ok(row)
    }
    fn claim(
        &self,
        db: &mut Connection,
        id: &str,
        sha: &str,
    ) -> std::result::Result<Value, Failure> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = self.approved(&tx, id, sha)?;
        let email = row["email"].as_str().unwrap_or("");
        let discord_id = row["discord_id"].as_str().unwrap_or("");
        for subject in [email, discord_id] {
            tx.execute(
                "INSERT OR IGNORE INTO privacy_blocks VALUES (?)",
                [digest(subject)],
            )?;
        }
        tx.execute("DELETE FROM auth_changes WHERE email=?", [email])?;
        tx.execute("DELETE FROM auth_principals WHERE email=?", [email])?;
        tx.execute(
            "INSERT INTO job_revocation VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET cutoff_ns=max(job_revocation.cutoff_ns,excluded.cutoff_ns)",
            params![digest(email), now_ns()?],
        )?;
        tx.execute(
            "UPDATE privacy_requests SET state='applying' WHERE id=?",
            [id],
        )?;
        let row = self.get(&tx, id)?;
        tx.commit()?;
        Ok(row)
    }
    fn finish(
        &self,
        db: &mut Connection,
        id: &str,
        result: &Value,
    ) -> std::result::Result<Value, Failure> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = self.get(&tx, id)?;
        if row["state"] != "applying" {
            return Err(refused("No active erasure"));
        }
        let email = row["email"].as_str().unwrap_or("").to_owned();
        let discord_id = row["discord_id"].as_str().unwrap_or("").to_owned();
        if present(
            &tx,
            "SELECT 1 FROM deauth_outbox WHERE (email=? OR discord_id=?) AND cloudflare!='complete'",
            params![email, discord_id],
        )? {
            return Err(refused(
                "Cloudflare logout is pending; resolve it before finishing erasure",
            ));
        }
        tx.execute(
            "DELETE FROM deauth_outbox WHERE email=? OR discord_id=?",
            params![email, discord_id],
        )?;
        tx.execute("DELETE FROM nonce WHERE discord_id=?", [&discord_id])?;
        tx.execute(
            "DELETE FROM binding WHERE google_email=? OR discord_id=?",
            params![email, discord_id],
        )?;
        tx.execute(
            "DELETE FROM audit WHERE google_email=? OR discord_id=? OR instr(coalesce(detail,''),?)>0",
            params![email, discord_id, email],
        )?;
        tx.execute("DELETE FROM auth_changes WHERE actor=?", [&email])?;
        let principal: Option<String> = tx
            .query_row(
                "SELECT id FROM stable_principal WHERE storage_alias=?",
                [&email],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(principal) = principal {
            tx.execute(
                "INSERT INTO credential_revocation VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET cutoff_ns=max(cutoff_ns,excluded.cutoff_ns)",
                params![digest(&principal), now_ns()?],
            )?;
            tx.execute(
                "DELETE FROM task_authorization WHERE principal_id=?",
                [&principal],
            )?;
        }
        tx.execute(
            "DELETE FROM stable_principal WHERE storage_alias=?",
            [&email],
        )?;
        tx.execute(
            "UPDATE privacy_requests SET state='review',result=? WHERE id=?",
            params![result.to_string(), id],
        )?;
        let row = self.get(&tx, id)?;
        tx.commit()?;
        Ok(row)
    }
}
/// Python's `json.dumps(sort_keys=True, separators=(",", ":"))`: keys sorted at every
/// level, no whitespace. Only non-ASCII escaping differs, and operators review a plan by
/// SHA within one runtime, never across both.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort();
            format!(
                "{{{}}}",
                keys.into_iter()
                    .map(|key| format!("{}:{}", json!(key), canonical(&map[key])))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        _ => value.to_string(),
    }
}

/// JSON on stdin: `{"service":"identity","action":...,"id":...}`; the row on stdout.
fn privacy_maintenance() -> Outcome {
    let body = broker_authn::strict::parse(&stdin_bytes(4 * 1024 * 1024)?)
        .map_err(|_| refused("Invalid maintenance request"))?;
    if body["service"] != "identity" {
        return Err(refused("Invalid maintenance request"));
    }
    let id = body["id"].as_str().unwrap_or("");
    let privacy = Privacy {
        owner: std::env::var("LINK_DASHBOARD_OWNER")
            .unwrap_or_default()
            .trim()
            .to_lowercase(),
    };
    let path = data_dir().join("bindings.sqlite");
    let mut db = open(&path)?;
    migrate(&mut db)?;
    let action = body["action"].as_str().unwrap_or("get");
    let row = match action {
        "request" => privacy.request(&mut db, body["email"].as_str().unwrap_or(""), id)?,
        "plan" => privacy.plan(&mut db, id, &body["plan"])?,
        "claim" => privacy.claim(&mut db, id, body["sha"].as_str().unwrap_or(""))?,
        "check" => privacy.approved(&db, id, body["sha"].as_str().unwrap_or(""))?,
        "finish" => privacy.finish(&mut db, id, &body["result"])?,
        _ => privacy.get(&db, id)?,
    };
    drop(db);
    if ["claim", "finish"].contains(&action) {
        crate::identity_projection::publish(&IdentityDatabase::writer(path)?)?;
    }
    print_json(&row);
    Ok(())
}

// ── identity migration journal ────────────────────────────────────────────────

fn migration_active(db: &Connection) -> Result<bool> {
    if !present(
        db,
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_migration'",
        [],
    )? {
        return Ok(false);
    }
    present(db, "SELECT 1 FROM identity_migration WHERE singleton=1", [])
}
fn inventory(db: &Connection) -> std::result::Result<Value, Failure> {
    let mut stmt = db.prepare("SELECT email,tier FROM auth_principals ORDER BY email")?;
    let people = stmt
        .query_map([], |r| {
            Ok(json!([r.get::<_, String>(0)?, r.get::<_, String>(1)?]))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut stmt = db.prepare(
        "SELECT discord_id,google_email,linked_at,reattest_by FROM binding ORDER BY discord_id",
    )?;
    let bindings = stmt
        .query_map([], |r| {
            Ok(json!([
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?
            ]))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let known: std::collections::HashSet<&str> =
        people.iter().filter_map(|p| p[0].as_str()).collect();
    if bindings
        .iter()
        .any(|b| !known.contains(b[1].as_str().unwrap_or("")))
    {
        return Err(refused("Unrostered bindings require owner reconciliation"));
    }
    if migration_active(db)? {
        return Err(refused("Identity migration is already active"));
    }
    let encoded = json!([people, bindings]).to_string();
    Ok(json!({
        "sha256": format!("{:x}", Sha256::digest(encoded.as_bytes())),
        "principals": people.len(),
        "bindings": bindings.len(),
    }))
}
fn activate(db: &mut Connection, expected: &str) -> std::result::Result<Value, Failure> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let report = inventory(&tx)?;
    if report["sha256"] != expected {
        return Err(refused("Identity inventory changed; regenerate the plan"));
    }
    if present(&tx, "SELECT 1 FROM stable_principal LIMIT 1", [])? {
        return Err(refused("Unexpected preexisting identity mapping"));
    }
    let now = now_ns()?;
    let mut stmt = tx.prepare("SELECT email FROM auth_principals ORDER BY email")?;
    let aliases = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);
    for alias in aliases {
        let discord: Option<String> = tx
            .query_row(
                "SELECT discord_id FROM binding WHERE google_email=?",
                [&alias],
                |r| r.get(0),
            )
            .optional()?;
        let ident = uuid::Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO stable_principal VALUES (?,?,?,NULL,NULL)",
            params![ident, alias, discord],
        )?;
        for subject in [alias.as_str(), ident.as_str()] {
            tx.execute(
                "INSERT INTO credential_revocation VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET cutoff_ns=max(cutoff_ns,excluded.cutoff_ns)",
                params![digest(subject), now],
            )?;
        }
    }
    tx.execute("UPDATE binding SET reattest_by=0", [])?;
    tx.execute(
        "UPDATE nonce SET consumed_at=? WHERE consumed_at IS NULL",
        [now / 1_000_000_000],
    )?;
    tx.execute("INSERT INTO identity_migration VALUES (1,?)", [now])?;
    tx.commit()?;
    Ok(report)
}
fn backup_name_valid(name: &str) -> bool {
    name.strip_prefix("identity-backup-")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}
fn existing_database(path: &Path, writable: bool) -> std::result::Result<Connection, Failure> {
    // Never create an empty identity database because a path was mistyped.
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| refused("identity database not found"))?;
    if !metadata.is_file() {
        return Err(refused("identity database must be a regular file"));
    }
    let flags = if writable {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let db = Connection::open_with_flags(path, flags)?;
    db.busy_timeout(std::time::Duration::from_secs(15))?;
    Ok(db)
}
fn invalidate_projection() {
    if let Ok(path) = std::env::var("AUTH_REVOCATIONS_FILE")
        && !path.is_empty()
    {
        let _ = std::fs::remove_file(path);
    }
}
fn publish_identity(path: &Path) -> Outcome {
    if crate::identity_projection::publish(&IdentityDatabase::writer(path.to_path_buf())?).is_err()
    {
        invalidate_projection();
        return Err(refused(
            "projection publication failed; revocation projection invalidated",
        ));
    }
    Ok(())
}

/// `identity-migration {plan|apply --sha S [--backup-name N]|rollback --backup-name N|associate --email E --discord-id D}`
fn identity_migration(args: &[String]) -> Outcome {
    let action = args.first().map(String::as_str).unwrap_or("");
    let root = data_dir();
    let database = root.join("bindings.sqlite");
    match action {
        "plan" => {
            let db = existing_database(&database, false)?;
            print_json(&inventory(&db)?);
            Ok(())
        }
        "associate" => {
            let email = option(args, "--email")
                .map(|v| v.trim().to_lowercase())
                .filter(|v| !v.is_empty());
            let discord = option(args, "--discord-id").filter(|v| digit_id(v, 32));
            let (Some(alias), Some(discord)) = (email, discord) else {
                return Err(usage(
                    "identity-migration associate --email E --discord-id D",
                ));
            };
            let mut db = existing_database(&database, true)?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !migration_active(&tx)?
                || !present(&tx, "SELECT 1 FROM auth_principals WHERE email=?", [&alias])?
            {
                return Err(refused(
                    "Active migration and current roster principal required",
                ));
            }
            let row: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT id,discord_id FROM stable_principal WHERE storage_alias=?",
                    [&alias],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if row.as_ref().is_some_and(|(_, d)| d.is_some()) {
                return Err(refused(
                    "Existing Discord association cannot be overwritten",
                ));
            }
            if present(
                &tx,
                "SELECT 1 FROM binding WHERE discord_id=? AND google_email!=?",
                params![discord, alias],
            )? {
                return Err(refused("Discord account has a different binding"));
            }
            let ident = match row {
                Some((id, _)) => {
                    tx.execute(
                        "UPDATE stable_principal SET discord_id=? WHERE id=?",
                        params![discord, id],
                    )?;
                    id
                }
                None => {
                    let id = uuid::Uuid::new_v4().to_string();
                    tx.execute(
                        "INSERT INTO stable_principal VALUES (?,?,?,NULL,NULL)",
                        params![id, alias, discord],
                    )?;
                    id
                }
            };
            tx.commit()?;
            print_json(&json!({"principal_id":ident,"relink_required":true}));
            Ok(())
        }
        "rollback" => {
            let name = option(args, "--backup-name")
                .filter(|n| backup_name_valid(n))
                .ok_or_else(|| usage("A migration backup name is required"))?;
            let backup_file = root.join(name).join("bindings.sqlite");
            if !std::fs::symlink_metadata(&backup_file).is_ok_and(|m| m.is_file()) {
                return Err(usage("Backup must be a regular local migration snapshot"));
            }
            let mut db = existing_database(&database, true)?;
            let mut stmt = db.prepare("SELECT subject FROM credential_revocation")?;
            let mut revoked = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);
            let backup = existing_database(&backup_file, false)?;
            let integrity: String = backup.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
            if integrity != "ok" {
                return Err(refused("Backup integrity check failed"));
            }
            {
                let restore = rusqlite::backup::Backup::new(&backup, &mut db)?;
                restore.run_to_completion(64, std::time::Duration::from_millis(5), None)?;
            }
            let mut stmt = db.prepare("SELECT email FROM auth_principals")?;
            let emails = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);
            revoked.extend(emails.iter().map(|e| digest(e)));
            let now = now_ns()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            for subject in revoked {
                tx.execute(
                    "INSERT INTO credential_revocation VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET cutoff_ns=max(cutoff_ns,excluded.cutoff_ns)",
                    params![subject, now],
                )?;
            }
            tx.commit()?;
            drop(db);
            publish_identity(&database)?;
            print_json(&json!({"restored":true,"old_credentials_revoked":true}));
            Ok(())
        }
        "apply" => {
            let sha = option(args, "--sha")
                .ok_or_else(|| usage("--sha must match the current reviewed inventory"))?;
            let mut db = existing_database(&database, true)?;
            if inventory(&db)?["sha256"] != sha {
                return Err(usage("--sha must match the current reviewed inventory"));
            }
            let name = option(args, "--backup-name")
                .map(str::to_owned)
                .unwrap_or_else(|| format!("identity-backup-{}", now_ns().unwrap_or(0)));
            if !backup_name_valid(&name) {
                return Err(usage("Invalid backup name"));
            }
            let backup = root.join(&name);
            std::fs::create_dir(&backup)
                .map_err(|_| refused("cannot create the backup directory"))?;
            std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| refused("cannot secure the backup directory"))?;
            let snapshot = backup.join("bindings.sqlite");
            {
                let mut destination = Connection::open(&snapshot)?;
                let copy = rusqlite::backup::Backup::new(&db, &mut destination)?;
                copy.run_to_completion(64, std::time::Duration::from_millis(5), None)?;
            }
            std::fs::set_permissions(&snapshot, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| refused("cannot secure the backup snapshot"))?;
            migrate(&mut db)?;
            let report = activate(&mut db, sha)?;
            drop(db);
            publish_identity(&database)?;
            let mut result = report;
            result["backup"] = backup.to_string_lossy().into_owned().into();
            result["relink_required"] = true.into();
            print_json(&result);
            Ok(())
        }
        _ => Err(usage(
            "identity-migration {plan|apply --sha S [--backup-name N]|rollback --backup-name N|associate --email E --discord-id D}",
        )),
    }
}

// ── offline storage preparation ───────────────────────────────────────────────

fn walk(root: &Path, out: &mut Vec<PathBuf>) -> Outcome {
    let metadata =
        std::fs::symlink_metadata(root).map_err(|_| refused("authority volume unreadable"))?;
    if metadata.file_type().is_symlink() {
        return Err(refused("Symlink in authority volume"));
    }
    out.push(root.to_path_buf());
    if metadata.is_dir() {
        for entry in std::fs::read_dir(root).map_err(|_| refused("authority volume unreadable"))? {
            let entry = entry.map_err(|_| refused("authority volume unreadable"))?;
            walk(&entry.path(), out)?;
        }
    }
    Ok(())
}

/// Move identity files from the retired UID 10002 to the control plane's 10001; runs as
/// root inside a throwaway container.
fn storage_prepare() -> Outcome {
    use std::os::unix::fs::MetadataExt;
    for root in ["/data/link", "/roster"] {
        let mut paths = Vec::new();
        walk(Path::new(root), &mut paths)?;
        for path in paths {
            let stat = std::fs::symlink_metadata(&path).map_err(|_| refused("stat failed"))?;
            if stat.uid() == 10002 {
                let gid = if stat.gid() == 10002 {
                    10001
                } else {
                    stat.gid()
                };
                std::os::unix::fs::chown(&path, Some(10001), Some(gid))
                    .map_err(|_| refused("ownership change failed"))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("identity-cli-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    #[test]
    fn unknown_commands_are_not_claimed_and_usage_errors_exit_two() {
        assert!(run(vec![]).is_none());
        assert!(run(vec!["ds-supervisor".into()]).is_none());
        assert_eq!(run(vec!["mint-token".into()]), Some(2));
        assert_eq!(run(vec!["identity-keys".into(), "bogus".into()]), Some(2));
        assert_eq!(run(vec!["identity-migration".into()]), Some(2));
    }
    #[test]
    fn inventory_hash_is_stable_and_refuses_unrostered_bindings() {
        let dir = scratch();
        let mut db = open(&dir.join("bindings.sqlite")).unwrap();
        migrate(&mut db).unwrap();
        db.execute_batch("INSERT INTO auth_principals VALUES ('a@x.io','admin',1);INSERT INTO binding(discord_id,google_email,linked_at,reattest_by) VALUES ('100000000000001','a@x.io',1,2)").unwrap();
        let first = inventory(&db).unwrap();
        assert_eq!(first["principals"], 1);
        assert_eq!(first["bindings"], 1);
        assert_eq!(first["sha256"], inventory(&db).unwrap()["sha256"]);
        let expected = format!(
            "{:x}",
            Sha256::digest(
                r#"[[["a@x.io","admin"]],[["100000000000001","a@x.io",1,2]]]"#.as_bytes()
            )
        );
        assert_eq!(first["sha256"], expected);
        let sha = first["sha256"].as_str().unwrap().to_owned();
        assert!(matches!(
            activate(&mut db, "wrong"),
            Err(Failure::Refused(_))
        ));
        let report = activate(&mut db, &sha).unwrap();
        assert_eq!(report["sha256"], sha);
        assert!(migration_active(&db).unwrap());
        let (reattest, principal): (i64, String) = db
            .query_row(
                "SELECT (SELECT reattest_by FROM binding),(SELECT discord_id FROM stable_principal WHERE storage_alias='a@x.io')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((reattest, principal.as_str()), (0, "100000000000001"));
        assert!(matches!(inventory(&db), Err(Failure::Refused(_))));
        db.execute("INSERT INTO binding(discord_id,google_email,linked_at,reattest_by) VALUES ('100000000000002','ghost@x.io',1,2)",[]).unwrap();
        db.execute("DELETE FROM identity_migration", []).unwrap();
        assert!(matches!(inventory(&db), Err(Failure::Refused(_))));
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn privacy_lifecycle_blocks_then_erases_the_target() {
        let dir = scratch();
        let mut db = open(&dir.join("bindings.sqlite")).unwrap();
        migrate(&mut db).unwrap();
        let far = 9_999_999_999i64;
        db.execute_batch(&format!("INSERT INTO auth_principals VALUES ('owner@x.io','admin',1),('t@x.io','reader',1);
            INSERT INTO binding(discord_id,google_email,linked_at,reattest_by) VALUES ('100000000000001','owner@x.io',1,{far}),('100000000000002','t@x.io',1,{far});
            INSERT INTO identity_migration VALUES (1,1);
            INSERT INTO stable_principal VALUES ('p-2','t@x.io','100000000000002','iss','sub');
            INSERT INTO audit(at,discord_id,google_email,action,detail,attempt_id) VALUES (1,'100000000000002','t@x.io','link',NULL,'');")).unwrap();
        let privacy = Privacy {
            owner: "owner@x.io".into(),
        };
        assert!(
            privacy
                .request(&mut db, "owner@x.io", "100000000000001")
                .is_err()
        );
        assert!(
            privacy
                .request(&mut db, "t@x.io", "100000000000001")
                .is_err()
        );
        let row = privacy
            .request(&mut db, "T@x.io", "100000000000002")
            .unwrap();
        let id = row["id"].as_str().unwrap().to_owned();
        assert_eq!(row["state"], "requested");
        assert_eq!(
            privacy
                .request(&mut db, "t@x.io", "100000000000002")
                .unwrap()["id"],
            id
        );
        let planned = privacy
            .plan(&mut db, &id, &json!({"version":2,"remove_shared":false}))
            .unwrap();
        let sha = planned["sha"].as_str().unwrap().to_owned();
        assert_eq!(
            sha,
            format!(
                "{:x}",
                Sha256::digest(r#"{"remove_shared":false,"version":2}"#.as_bytes())
            )
        );
        assert!(
            privacy.claim(&mut db, &id, &sha).is_err(),
            "unapproved plan must not be claimable"
        );
        db.execute("UPDATE privacy_requests SET state='approved',approved_by='owner@x.io',expires=? WHERE id=?", params![far, id]).unwrap();
        assert!(privacy.approved(&db, &id, "other").is_err());
        let claimed = privacy.claim(&mut db, &id, &sha).unwrap();
        assert_eq!(claimed["state"], "applying");
        assert!(
            present(
                &db,
                "SELECT 1 FROM privacy_blocks WHERE digest=?",
                [digest("t@x.io")]
            )
            .unwrap()
        );
        assert!(
            !present(
                &db,
                "SELECT 1 FROM auth_principals WHERE email='t@x.io'",
                []
            )
            .unwrap()
        );
        let finished = privacy
            .finish(&mut db, &id, &json!({"primary_verified":true}))
            .unwrap();
        assert_eq!(finished["state"], "review");
        assert!(
            !present(
                &db,
                "SELECT 1 FROM binding WHERE discord_id='100000000000002'",
                []
            )
            .unwrap()
        );
        assert!(!present(&db, "SELECT 1 FROM stable_principal WHERE id='p-2'", []).unwrap());
        assert!(
            !present(
                &db,
                "SELECT 1 FROM audit WHERE discord_id='100000000000002'",
                []
            )
            .unwrap()
        );
        assert!(
            present(
                &db,
                "SELECT 1 FROM credential_revocation WHERE subject=?",
                [digest("p-2")]
            )
            .unwrap()
        );
        assert!(privacy.finish(&mut db, &id, &json!({})).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn backup_names_and_identifiers_are_validated() {
        assert!(backup_name_valid("identity-backup-1700000000000"));
        assert!(!backup_name_valid("identity-backup-"));
        assert!(!backup_name_valid("../identity-backup-1"));
        assert!(digit_id("123456789012345", 32));
        assert!(!digit_id("12a", 32));
        assert!(lower_hex(&"a".repeat(32), 32));
        assert!(!lower_hex(&"A".repeat(32), 32));
    }
}
