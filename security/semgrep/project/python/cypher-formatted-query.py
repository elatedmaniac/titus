def f(session, tx, label, name, duckdb, subprocess):
    # ruleid: cypher-formatted-query
    session.run(f"MATCH (n:{label}) RETURN n")
    # ruleid: cypher-formatted-query
    tx.run("MATCH (n) WHERE n.name = '%s' RETURN n" % name)
    # ruleid: cypher-formatted-query
    tx.run("MATCH (n:" + label + ") RETURN n")
    # ruleid: cypher-formatted-query
    duckdb.sql(f"SELECT * FROM {name}")
    # ok: cypher-formatted-query
    session.run("MATCH (n) WHERE n.name = $name RETURN n", name=name)
    # ok: cypher-formatted-query
    subprocess.run(f"ls {name}")
