//! Offline operator command; never exposed through an agent route.
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::path::Path;
use titus_control_plane::{Error, Store};
use uuid::Uuid;

const USAGE: &str = "usage:\n  catalog-migrate --offline-apply GRAPH_REGISTRY IDENTITY_DATABASE\n  catalog-migrate --plan-collections GRAPH_REGISTRY IDENTITY_DATABASE TENANTS_DATABASE\n  catalog-migrate --offline-apply-collections GRAPH_REGISTRY IDENTITY_DATABASE TENANTS_DATABASE\n(stop writers and back up first; INGEST_PUBLIC_CORPUS_OWNER, INGEST_COLLECTION, INGEST_WORK_COLLECTION and INGEST_EMBEDDING_DIM describe the deployment)";

fn identities(path: &str) -> Result<Connection, &'static str> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| "identity database unavailable")
}
fn principal_by_id(identities: &Connection, owner: Uuid) -> titus_control_plane::Result<bool> {
    identities
        .query_row(
            "SELECT 1 FROM stable_principal WHERE id=?",
            [owner.to_string()],
            |_| Ok(()),
        )
        .optional()
        .map(|v| v.is_some())
        .map_err(|_| Error::Unavailable)
}
fn principal_by_alias(
    identities: &Connection,
    alias: &str,
) -> titus_control_plane::Result<Option<Uuid>> {
    identities
        .query_row(
            "SELECT id FROM stable_principal WHERE storage_alias=? AND issuer IS NOT NULL AND external_subject IS NOT NULL",
            [alias.trim().to_lowercase()],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|_| Error::Unavailable)?
        .map(|id| Uuid::parse_str(&id).map_err(|_| Error::Invalid))
        .transpose()
}
fn main() -> Result<(), &'static str> {
    let arguments: Vec<_> = std::env::args().collect();
    match arguments.get(1).map(String::as_str) {
        Some("--offline-apply") if arguments.len() == 4 => {
            let identities = identities(&arguments[3])?;
            let mut catalog =
                Store::open(Path::new(&arguments[2])).map_err(|_| "catalog unavailable")?;
            let count = catalog
                .adopt_graphs(|owner| principal_by_id(&identities, owner))
                .map_err(|_| "migration refused; existing graphs preserved")?;
            println!(
                "Adopted {count} graphs; compatibility view installed; IDs and backend secrets preserved."
            );
            Ok(())
        }
        Some(mode @ ("--plan-collections" | "--offline-apply-collections"))
            if arguments.len() == 5 =>
        {
            let identities = identities(&arguments[3])?;
            let mut catalog =
                Store::open(Path::new(&arguments[2])).map_err(|_| "catalog unavailable")?;
            catalog
                .require_catalog()
                .map_err(|_| "apply the graph catalog migration first")?;
            let mut legacy = Connection::open_with_flags(
                &arguments[4],
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(|_| "tenants database unavailable")?;
            let env =
                |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.into());
            let dimension: u64 = env("INGEST_EMBEDDING_DIM", "768")
                .parse()
                .map_err(|_| "invalid embedding dimension")?;
            let corpus_owner =
                principal_by_alias(&identities, &env("INGEST_PUBLIC_CORPUS_OWNER", ""))
                    .map_err(|_| "identity database unavailable")?;
            let public = env("INGEST_COLLECTION", "research-docs");
            let plan = catalog
                .plan_collections(
                    &legacy,
                    corpus_owner,
                    &[public.as_str()],
                    dimension,
                    |alias| principal_by_alias(&identities, alias),
                )
                .map_err(|_| {
                    "adoption refused: a collection owner could not be resolved to a linked stable principal"
                })?;
            println!(
                "{}",
                serde_json::to_string_pretty(&plan).map_err(|_| "plan serialization failed")?
            );
            if mode == "--plan-collections" {
                println!("Dry run: {} collections would be adopted.", plan.len());
                return Ok(());
            }
            let count = catalog
                .adopt_collections(&mut legacy, &plan, dimension)
                .map_err(|_| "adoption refused; legacy registry preserved")?;
            println!(
                "Adopted {count} collections as protected resources; tenant registry moved into the catalog."
            );
            Ok(())
        }
        _ => Err(USAGE),
    }
}
