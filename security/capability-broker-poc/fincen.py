"""Pinned FinCEN CSV fixture, explicit graph model, and independent Python oracles."""

import csv
import datetime
import hashlib
import json
import urllib.request
from collections import Counter, defaultdict
from decimal import Decimal

COMMIT = "a181043d74a0100202f30ed87ffb7f58de86de84"
FILES = {
    "download_transactions_map.csv": "19ec521e46a376f54a2cc01c1a560ffabe20e8a16cd25e8315c2104d8b410442",
    "download_bank_connections.csv": "c37a74108a28e90a937fee1a3bee700d08ae22f7f98c7498013e2a97efc7dad8",
}

QUERIES = {
    "entity_lookup": (
        "MATCH (e:FinEntity {id: $entity}) RETURN e.id AS id, e.name AS name",
        {"entity": "deutsche-bank-ag"},
    ),
    "largest_filings": (
        "MATCH (f:FinFiling) RETURN f.id AS id, f.sar_id AS sar_id, f.amount_cents AS amount_cents "
        "ORDER BY amount_cents DESC, id LIMIT $limit",
        {"limit": 10},
    ),
    "bank_flows": (
        "MATCH (source:FinEntity)<-[:ORIGINATOR]-(f:FinFiling)-[:BENEFITS]->(target:FinEntity) "
        "RETURN source.id AS source, target.id AS target, sum(f.amount_cents) AS amount_cents, "
        "count(f) AS filing_rows ORDER BY amount_cents DESC, source, target LIMIT $limit",
        {"limit": 10},
    ),
    "country_flows": (
        "MATCH (source:FinCountry)<-[:ORIGIN_COUNTRY]-(f:FinFiling)-[:BENEFICIARY_COUNTRY]->(target:FinCountry) "
        "RETURN source.code AS source, target.code AS target, sum(f.amount_cents) AS amount_cents, "
        "count(f) AS filing_rows ORDER BY amount_cents DESC, source, target LIMIT $limit",
        {"limit": 10},
    ),
    "annual_totals": (
        "MATCH (f:FinFiling) WHERE f.begin_date >= $start AND f.begin_date < $end "
        "RETURN substring(f.begin_date, 0, 4) AS year, sum(f.amount_cents) AS amount_cents, "
        "count(f) AS filing_rows, sum(f.transactions) AS reported_transactions, "
        "count(f) - count(f.transactions) AS missing_transaction_counts ORDER BY year",
        {"start": "2010-01-01", "end": "2016-01-01"},
    ),
    "two_hop_counterparties": (
        "MATCH (s:FinEntity {id: $entity})<-[:ORIGINATOR]-(f1:FinFiling)-[:BENEFITS]->(m:FinEntity)"
        "<-[:ORIGINATOR]-(f2:FinFiling)-[:BENEFITS]->(t:FinEntity) "
        "WHERE m <> s AND t <> s AND f1 <> f2 "
        "RETURN DISTINCT t.id AS id, t.name AS name ORDER BY id LIMIT $limit",
        {"entity": "deutsche-bank-ag", "limit": 20},
    ),
    "sar_neighborhood": (
        "MATCH (:FinSAR {id: $sar})-[:CONCERNS]->(e:FinEntity) "
        "RETURN e.id AS id, e.name AS name ORDER BY id LIMIT $limit",
        {"sar": "2338", "limit": 20},
    ),
}


def acquire(destination):
    destination.mkdir(parents=True, exist_ok=True)
    receipt = {"repository": "https://github.com/jexp/fincen", "commit": COMMIT, "files": {}}
    for name, expected in FILES.items():
        path = destination / name
        url = f"https://raw.githubusercontent.com/jexp/fincen/{COMMIT}/{name}"
        if not path.exists():
            # Literal https raw.githubusercontent.com URL; pinned COMMIT, names from FILES.
            with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310
                data = response.read(4_000_001)
            if len(data) > 4_000_000 or hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"unexpected dataset content: {name}")
            path.write_bytes(data)
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError(f"dataset checksum mismatch: {name}")
        receipt["files"][name] = {"url": url, "sha256": actual, "bytes": path.stat().st_size}
    (destination / "provenance.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def source_rows(directory):
    rows = []
    for name, expected in FILES.items():
        data = (directory / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"dataset checksum mismatch: {name}")
        with (directory / name).open(encoding="utf-8-sig", newline="") as source:
            rows.append(list(csv.DictReader(source)))
    return rows


def cents(value):
    scaled = Decimal(value) * 100
    if not scaled.is_finite() or scaled != scaled.to_integral_value():
        raise ValueError("amount is not an exact number of cents")
    return int(scaled)


def iso_date(value):
    if not value:
        return None
    parsed = datetime.datetime.strptime(value, "%b %d, %Y").replace(tzinfo=datetime.UTC)
    return parsed.date().isoformat()


def expectations(directory):
    """Compute answers from CSV records, without reading Neo4j or an import projection."""
    transfers, connections = source_rows(directory)
    names = {}
    for row in transfers:
        for id_col, name_col in (
            ("filer_org_name_id", "filer_org_name"),
            ("originator_bank_id", "originator_bank"),
            ("beneficiary_bank_id", "beneficiary_bank"),
        ):
            names.setdefault(row[id_col], row[name_col])
    for row in connections:
        names.setdefault(row["filer_org_name_id"], row["filer_org_name"])
        names.setdefault(row["entity_b_id"], row["entity_b"])
    answers = {}
    entity = QUERIES["entity_lookup"][1]["entity"]
    answers["entity_lookup"] = [{"id": entity, "name": names[entity]}]
    biggest = sorted(transfers, key=lambda r: (-cents(r["amount_transactions"]), r["id"]))[:10]
    answers["largest_filings"] = [
        {"id": r["id"], "sar_id": r["icij_sar_id"], "amount_cents": cents(r["amount_transactions"])}
        for r in biggest
    ]
    for kind, source, target in (
        ("bank_flows", "originator_bank_id", "beneficiary_bank_id"),
        ("country_flows", "originator_iso", "beneficiary_iso"),
    ):
        amounts, counts = defaultdict(int), Counter()
        for row in transfers:
            pair = (row[source], row[target])
            amounts[pair] += cents(row["amount_transactions"])
            counts[pair] += 1
        pairs = sorted(amounts, key=lambda pair: (-amounts[pair], *pair))[:10]
        answers[kind] = [
            {"source": s, "target": t, "amount_cents": amounts[s, t], "filing_rows": counts[s, t]}
            for s, t in pairs
        ]
    years = {}
    for row in transfers:
        date = iso_date(row["begin_date"])
        if date and "2010-01-01" <= date < "2016-01-01":
            year = date[:4]
            entry = years.setdefault(
                year,
                {
                    "year": year,
                    "amount_cents": 0,
                    "filing_rows": 0,
                    "reported_transactions": 0,
                    "missing_transaction_counts": 0,
                },
            )
            entry["amount_cents"] += cents(row["amount_transactions"])
            entry["filing_rows"] += 1
            entry["reported_transactions"] += (
                int(row["number_transactions"]) if row["number_transactions"] else 0
            )
            entry["missing_transaction_counts"] += not bool(row["number_transactions"])
    answers["annual_totals"] = [years[year] for year in sorted(years)]
    adjacency = defaultdict(set)
    for row in transfers:
        adjacency[row["originator_bank_id"]].add(row["beneficiary_bank_id"])
    start = QUERIES["two_hop_counterparties"][1]["entity"]
    targets = {
        target
        for middle in adjacency[start]
        if middle != start
        for target in adjacency[middle]
        if target != start
    }
    answers["two_hop_counterparties"] = [
        {"id": target, "name": names[target]} for target in sorted(targets)[:20]
    ]
    sar = QUERIES["sar_neighborhood"][1]["sar"]
    neighbors = {r["entity_b_id"] for r in connections if r["icij_sar_id"] == sar}
    answers["sar_neighborhood"] = [
        {"id": key, "name": names[key]} for key in sorted(neighbors)[:20]
    ]
    empty = [name for name, rows in answers.items() if not rows]
    if empty:
        raise ValueError(f"benchmark workloads have empty oracles: {empty}")
    return answers


def ingest(driver, directory):
    transfers, connections = source_rows(directory)
    if len({r["id"] for r in transfers}) != len(transfers):
        raise ValueError("duplicate filing ID")
    entities, countries, sars, filings = {}, set(), set(), []
    relationships = defaultdict(set)
    name_variants = defaultdict(set)

    def entity(identifier, name):
        entities.setdefault(identifier, {"id": identifier, "name": name})
        name_variants[identifier].add(name)

    for row in transfers:
        filing, sar = row["id"], row["icij_sar_id"]
        sars.add(sar)
        filings.append(
            {
                "id": filing,
                "sar_id": sar,
                "amount_cents": cents(row["amount_transactions"]),
                "transactions": int(row["number_transactions"])
                if row["number_transactions"]
                else None,
                "begin_date": iso_date(row["begin_date"]),
                "end_date": iso_date(row["end_date"]),
            }
        )
        for id_col, name_col in (
            ("filer_org_name_id", "filer_org_name"),
            ("originator_bank_id", "originator_bank"),
            ("beneficiary_bank_id", "beneficiary_bank"),
        ):
            entity(row[id_col], row[name_col])
        relationships["IN_SAR"].add((filing, sar))
        relationships["FILED"].add((row["filer_org_name_id"], filing))
        relationships["FILED_SAR"].add((row["filer_org_name_id"], sar))
        relationships["ORIGINATOR"].add((filing, row["originator_bank_id"]))
        relationships["BENEFITS"].add((filing, row["beneficiary_bank_id"]))
        for col, rel in (
            ("originator_iso", "ORIGIN_COUNTRY"),
            ("beneficiary_iso", "BENEFICIARY_COUNTRY"),
        ):
            countries.add(row[col])
            relationships[rel].add((filing, row[col]))
    for row in connections:
        sar = row["icij_sar_id"]
        sars.add(sar)
        entity(row["filer_org_name_id"], row["filer_org_name"])
        entity(row["entity_b_id"], row["entity_b"])
        countries.add(row["entity_b_iso_code"])
        relationships["FILED_SAR"].add((row["filer_org_name_id"], sar))
        relationships["CONCERNS"].add((sar, row["entity_b_id"]))
        relationships["COUNTRY"].add((row["entity_b_id"], row["entity_b_iso_code"]))
    node_sets = {
        "FinEntity": list(entities.values()),
        "FinCountry": [{"code": key} for key in sorted(countries)],
        "FinSAR": [{"id": key} for key in sorted(sars)],
        "FinFiling": filings,
    }
    endpoints = {
        "IN_SAR": ("FinFiling", "FinSAR", "id"),
        "FILED": ("FinEntity", "FinFiling", "id"),
        "FILED_SAR": ("FinEntity", "FinSAR", "id"),
        "ORIGINATOR": ("FinFiling", "FinEntity", "id"),
        "BENEFITS": ("FinFiling", "FinEntity", "id"),
        "ORIGIN_COUNTRY": ("FinFiling", "FinCountry", "code"),
        "BENEFICIARY_COUNTRY": ("FinFiling", "FinCountry", "code"),
        "CONCERNS": ("FinSAR", "FinEntity", "id"),
        "COUNTRY": ("FinEntity", "FinCountry", "code"),
    }
    with driver.session(database="neo4j") as session:
        for label, rows in node_sets.items():
            key = "code" if label == "FinCountry" else "id"
            session.run(
                f"CREATE CONSTRAINT {label}_key IF NOT EXISTS FOR (n:{label}) REQUIRE n.{key} IS UNIQUE"
            ).consume()
            for offset in range(0, len(rows), 500):
                session.run(
                    f"UNWIND $rows AS row CREATE (n:{label}) SET n = row",
                    rows=rows[offset : offset + 500],
                ).consume()
        for rel, pairs in relationships.items():
            start, end, key = endpoints[rel]
            rows = [{"start": a, "end": b} for a, b in sorted(pairs)]
            for offset in range(0, len(rows), 500):
                session.run(
                    f"UNWIND $rows AS row MATCH (a:{start} {{id: row.start}}), (b:{end} {{{key}: row.end}}) CREATE (a)-[:{rel}]->(b)",
                    rows=rows[offset : offset + 500],
                ).consume()
        session.run(
            "CREATE INDEX fin_begin IF NOT EXISTS FOR (n:FinFiling) ON (n.begin_date)"
        ).consume()
        session.run(
            "CREATE INDEX fin_amount IF NOT EXISTS FOR (n:FinFiling) ON (n.amount_cents)"
        ).consume()
        session.run("CALL db.awaitIndexes(30)").consume()
        observed = {
            r["label"]: r["n"]
            for r in session.run(
                "MATCH (n) UNWIND labels(n) AS label WITH label, count(*) AS n WHERE label STARTS WITH 'Fin' RETURN label,n"
            )
        }
        expected = {label: len(rows) for label, rows in node_sets.items()}
        if observed != expected:
            raise ValueError("import node reconciliation failed")
        rel_counts = {
            r["type"]: r["n"]
            for r in session.run(
                "MATCH (a)-[r]->() WHERE any(label IN labels(a) WHERE label STARTS WITH 'Fin') RETURN type(r) AS type, count(*) AS n"
            )
        }
        if rel_counts != {rel: len(pairs) for rel, pairs in relationships.items()}:
            raise ValueError("import relationship reconciliation failed")
    transfer_sars = {r["icij_sar_id"] for r in transfers}
    return {
        "source_rows": {"amount_summaries": len(transfers), "bank_connections": len(connections)},
        "nodes": expected,
        "relationships": rel_counts,
        "total_amount_cents": sum(cents(r["amount_transactions"]) for r in transfers),
        "quality": {
            "duplicate_amount_ids": 0,
            "duplicate_connection_rows": len(connections)
            - len({tuple(r.values()) for r in connections}),
            "collapsed_sar_entity_connections": len(connections) - len(relationships["CONCERNS"]),
            "connections_without_amount_sar": sum(
                r["icij_sar_id"] not in transfer_sars for r in connections
            ),
            "missing_transaction_counts": sum(not r["number_transactions"] for r in transfers),
            "missing_begin_dates": sum(not r["begin_date"] for r in transfers),
            "missing_end_dates": sum(not r["end_date"] for r in transfers),
            "connection_rows_with_replacement_characters": sum(
                "\ufffd" in str(r) for r in connections
            ),
            "entity_ids_with_name_variants": sum(
                len(names) > 1 for names in name_variants.values()
            ),
        },
        "semantics": "One FinFiling per amount-summary CSV row; FinSAR joins preserve all connection SARs. Exact duplicate edges collapsed. First source name retained, transaction CSV before connections CSV. Dates/counts missing remain null. Amounts use exact integer cents; no claim that every record is an individual transaction or proven laundering.",
    }
