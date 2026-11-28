"""Export identity data from the old discord-link image while the live service is stopped."""

import json
import os
import sqlite3
from datetime import datetime, UTC
from pathlib import Path

from neo4j import GraphDatabase

root = Path(os.environ.get("LINK_DATA_DIR", "/data/link"))
directory = root / ("authz-backup-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ"))
directory.mkdir(mode=0o700)
with (
    sqlite3.connect(root / "bindings.sqlite") as source,
    sqlite3.connect(directory / "bindings.sqlite") as backup,
):
    source.backup(backup)
with (
    GraphDatabase.driver(
        os.environ["LINK_NEO4J_URL"], auth=("neo4j", os.environ["LINK_NEO4J_PASSWORD"])
    ) as driver,
    driver.session() as session,
):

    def export(tx):
        people = tx.run(
            "MATCH (p:Principal)-[:IN]->(t:Tier) RETURN p.email AS email, p.since AS since, t.name AS tier ORDER BY email"
        ).data()
        count = tx.run("MATCH (p:Principal) RETURN count(p) AS n").single()["n"]
        if count != len(people) or len({p["email"] for p in people}) != count:
            raise RuntimeError("principal/tier cardinality mismatch; refusing export")
        changes = tx.run(
            "MATCH (p:Principal)-[c:CHANGED]->(p) RETURN p.email AS email,c.at AS at,c.by AS by,c.from AS from,c.to AS to ORDER BY at"
        ).data()
        return {"version": 1, "principals": people, "changes": changes}

    snapshot = session.execute_read(export)
path = directory / "authorization.json"
path.write_text(json.dumps(snapshot, indent=2) + "\n")
path.chmod(0o600)
(directory / "bindings.sqlite").chmod(0o600)
print(
    json.dumps(
        {
            "backup": str(directory),
            "principals": len(snapshot["principals"]),
            "changes": len(snapshot["changes"]),
        }
    )
)
