# Congress store and graph

Everyone who has served in the House or Senate since the 100th Congress (1987): their terms, parties, districts, social accounts, committee and subcommittee seats, caucuses, sponsored bills and every roll-call vote. The data is loaded automatically from public sources and kept in Postgres. Neo4j holds a relationship graph rebuilt from it.

The bot reads both:
- **member_lookup** answers from the store first and calls congress.gov only for what the store lacks.
- **congress_graph** answers relationship questions through fixed query templates.

```mermaid
flowchart LR
  subgraph sources[Public sources]
    CL[congress-legislators<br/>members, committees, social]
    GH[congress-legislators<br/>git history 2013-]
    VV[Voteview<br/>roll calls, votes]
    GI[GovInfo BILLSTATUS<br/>bills 2003-]
    AC[Stewart-Woon, Nelson<br/>committees 1987-2021]
    CA[Caucus rosters<br/>CDTF, Victor, sites]
  end
  sources --> S[congress-sync<br/>stage, gate, swap]
  S --> DB[(congress-db<br/>Postgres)]
  DB --> G[(congress-graph<br/>Neo4j, by generation)]
  DB --> B[congress-backup<br/>nightly pg_dump]
  DB --> BOT[discord-bot<br/>member_lookup, congress_graph]
  G --> BOT
```

## Services

| Service | What it does |
|---|---|
| `congress-db` | Postgres 18, the system of record (`sync/schema.sql`). The bot connects as `congress_reader`: read-only transactions, 5 s statements. |
| `congress-sync` | Runs the jobs below on a schedule, rebuilds the graph after any load that changed rows, and serves `/metrics` and `/healthz` on port 8120. |
| `congress-graph` | Neo4j Community. The bot opens read sessions and runs only the templates in `discord-bot/app/congress_graph.py`. |
| `congress-backup` | A nightly custom-format `pg_dump` at 03:30 UTC, keeping the newest seven. |

All four sit on `congress-net`, an internal network shared only with the bot. congress-sync also joins `strands-network` to reach the sources. `congress-db` answers TCP only over TLS, and congress-sync, the backup and the bot each verify it against the project CA ([docs/encryption.md](../docs/encryption.md)). `congress-graph` answers bolt only over TLS, and congress-sync and the bot verify it the same way.

## Jobs

| Job | When (UTC) | Source | Loads |
|---|---|---|---|
| `legislators` | daily 04:00 | congress-legislators | members, ids, names, terms, party spans, leadership, social accounts, committees, current seats |
| `votes_current` | daily 05:00 | Voteview | roll calls and votes for the current Congress |
| `bills_current` | daily 05:00 | GovInfo BILLSTATUS | bills, cosponsors, committees and subjects for the current Congress |
| `votes_full` | Sundays 06:00 | Voteview | the 100th Congress onward; a Congress whose files are unchanged is skipped |
| `bills_full` | Sundays 07:00 | GovInfo BILLSTATUS | the 108th to the last complete Congress |
| `caucus_sites` | Mondays 06:00 | caucus websites | current rosters, matched by the member's official site |
| `committee_history` | once | congress-legislators git history | committee seats for the 113th to the last complete Congress |
| `committee_backfill` | once | Stewart-Woon, Nelson | committee seats for the 100th to the 117th Congress |
| `caucus_backfill` | once | Data Task Force workbook, Victor | caucus membership for the 109th to 111th and the 117th onward |

A job is due when nothing has loaded successfully since its last slot. State lives in `congress.loads`, so a restart neither skips nor repeats work. A failure backs off for 15 minutes, doubling up to 6 hours.

## How a load stays safe

1. **One transaction.** Rows are copied into temporary tables, gated, then swapped into the live tables. A refused or failed load rolls back whole.
2. **Gates.** A load is refused when any of these hold:
   - a table would lose more than 2% of the source's rows (30% for caucus sites);
   - the sitting House has fewer than 425 or more than 441 members;
   - the Senate has fewer than 95 or more than 100 members;
   - more than 2% of rows match no member;
   - a vote names no roll call.
3. **No guessing.** People are matched by bioguide or ICPSR id. A name match is used only when it is unique among members who sat in that chamber in that Congress, and such rows are marked `matched_by_name`. Everything else goes to `congress.unmatched`.
4. **Coverage.** `congress.coverage` records what each source covers and the gaps, and the bot quotes it with every answer.
5. **Graph generations.** A rebuild writes a complete new generation, checks its counts against Postgres, flips `(:Meta {name: 'congress'}).gen`, then deletes the old one. Readers never see a partial graph.

## Coverage

| Data | Congresses | Notes |
|---|---|---|
| Members, terms, parties, districts | 100th on | All of congress-legislators. Party switches come from `party_affiliations`. |
| Social accounts | current members | congress-legislators publishes current accounts only. The store keeps handles it has seen, with first and last seen dates. |
| Committee seats | 100th-102nd | Nelson: standing and select committees, no subcommittees. |
| | 103rd-112th | Stewart-Woon: standing committees only. The Senate runs to the 115th and the House to the 117th. |
| | 113th on | congress-legislators history: committees and subcommittees. Dates are the first and last commit listing the seat. |
| Roll calls and votes | 100th on | Voteview. Presidents' announced positions are excluded. |
| Bills | 108th on | GovInfo BILLSTATUS. Earlier bills appear only as a roll call's bill number. |
| Caucuses | 109th-111th | Victor: every House member organization. Non-commercial research use only, and answers say so. |
| | 117th on | Data Task Force: ten House caucuses, one snapshot per Congress. |
| | current | Caucus sites, weekly, for seven caucuses. CAPAC, the Freedom Caucus, the RSC, Justice Democrats, the Republican Governance Group and the Main Street Partnership have no roster page the job can read. |

There are no caucus rosters for the 100th to 108th or the 112th to 116th Congresses. The bot says so rather than implying no membership.

## Hand-downloaded source

congressionaldata.org refuses automated downloads. Download the Data Task Force workbook once by hand into `congress/data/`, which is git-ignored and mounted read-only:

```sh
curl -o congress/data/Member-Data-by-Faction-117th-119th-Congress.xlsx \
  https://congressionaldata.org/wp-content/uploads/2025/12/Member-Data-by-Faction-117th-119th-Congress.xlsx
```

## Operating it

```sh
# What ran, and why anything was refused
docker exec congress-db psql -U congress_sync -d congress -c \
  "select job, status, rows_in, rows_changed, reason, finished_at from congress.loads order by load_id desc limit 20"

# Re-run a run-once backfill: delete its successful load rows, then restart congress-sync
docker exec congress-db psql -U congress_sync -d congress -c "delete from congress.loads where job like 'committee_history%'"

# Restore a backup (stop congress-sync first). congress-backup's environment makes libpq verify
# congress-db against the project CA (docs/encryption.md), for this command as for the dump.
docker exec congress-backup ls -1t /var/lib/postgresql/backups
docker exec -e PGPASSWORD="$CONGRESS_DB_PASSWORD" congress-backup pg_restore -h congress-db -U congress_sync \
  -d congress --clean --if-exists /var/lib/postgresql/backups/<file>
```

Query the graph by hand, over TLS verified against the project CA:

```sh
echo "MATCH (m:Meta {name: 'congress'}) RETURN m.gen, toString(m.built);" \
  | docker exec -i congress-graph bash /neo4jconf/cypher.sh
```

Run the sync tests in the image, with a scratch Postgres for the loader tests:

```sh
docker build -t strands-agents-congress-sync congress/sync      # runs the unit tests
docker run --rm --network <net> -e CONGRESS_TEST_DB_URL=postgresql://postgres:t@<pg>/postgres \
  --entrypoint python strands-agents-congress-sync -m unittest discover -s tests -t . -p "test_*.py"
```

Alerts are `CongressSyncStale`, `CongressSyncRefused` and `CongressGraphBehind`, in `monitoring/prometheus/rules/alerts.yml`.

## Sources and terms

- congress-legislators: public domain (CC0).
- Voteview: free use with citation (Lewis, Poole, Rosenthal, Boche, Rudkin and Sonnet).
- GovInfo: US government work.
- Stewart-Woon (Harvard Dataverse, CC0) and Nelson: cite the collectors.
- Congressional Data Task Force: no license stated.
- Jennifer Victor: non-commercial research use only, and cite the source.
