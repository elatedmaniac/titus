# Sanctions cache: OpenSanctions on premise (yente)

<!-- kind: runbook -->

A local copy of the OpenSanctions datasets (sanctions lists, politically exposed persons, wanted
and debarred lists, and others) that can be searched and matched by name without a call to a
paid API. It is the self-hosted route in
<https://www.opensanctions.org/docs/on-premise/>: yente, the matching API, in front of an
Elasticsearch index. Services, networks, volumes and limits are in [SYSTEM.md](SYSTEM.md).

The bot's `sanctions_screen` tool reads it (see "The tool").

## Why this and not the hosted API

The hosted API is paid per call (the reason the first OpenSanctions integration was removed,
see the integrity tools). The software is open source and the data is free for non-commercial
use, so a local index costs only disk and memory, and a screening query never leaves the host.

## Licence

The data is licensed. The compose file runs `civic.yml`, the non-commercial manifest, which
needs no token. This is correct for a hobby project. **Commercial use needs a paid bulk-data
licence**: switch `YENTE_MANIFEST` on `sanctions-yente` to `/app/manifests/commercial.yml` and
supply `OPENSANCTIONS_DELIVERY_TOKEN` from the OpenSanctions customer portal (put it in `pass`
like the other secrets, never in compose).

## Shape

```mermaid
flowchart LR
    web[(data.opensanctions.org)] -->|hourly check, bulk download| yente[sanctions-yente]
    yente -->|index and query| es[sanctions-index<br/>Elasticsearch]
    es --- vol[(sanctions-index-data)]
    subgraph sanctions-net [sanctions-net, internal]
      yente
      es
    end
    bot[discord-bot] -->|sanctions-api-net, internal| yente
```

- `sanctions-index` is on the internal network `sanctions-net` only: it has no route out, and its
  security is switched off because nothing but yente can connect.
- `sanctions-yente` is on `sanctions-net`, on `sanctions-api-net` (shared with the bot) and on
  `strands-network`; the last is its only way to download the data. The bot is on
  `sanctions-api-net` only, so it reaches yente's API and not the Elasticsearch index behind it.
  Neither container publishes a port on the host.
- Both are in the `discord` compose profile, pinned by image digest, non-root with every
  capability dropped. `sanctions-index` is writable because Elasticsearch writes its keystore into
  its config directory at start, and `memory_lock` is off because it needs a privilege the
  container does not have. The policy exception for its data mount is in
  `security/container-policy/inventory.json`.

## What decides what

- **Which data:** the manifest (`YENTE_MANIFEST`). `civic.yml` points at the public catalog and
  indexes its default scope.
- **When it updates:** yente checks for a new release on a schedule (hourly by default,
  `YENTE_CRONTAB`) and builds a new index beside the old one, swapping when it is ready. During a
  rebuild the volume holds two copies.
- **How big:** read it from the index: `docker exec sanctions-index curl -s
  'localhost:9200/_cat/indices/yente-*?v&h=index,docs.count,store.size'`. The first build on this
  host took about a quarter of an hour; the heap is `SANCTIONS_INDEX_HEAP` (default 4g) inside an
  8 GiB container limit.
- **Whether it is ready:** `/readyz` answers `{"status":"ok"}` once an index is serving; until the
  first build ends it says "Index not ready". `/healthz` (the container health check) only says
  the process is up.

## Using it

From a container on `sanctions-api-net` (the bot) or `sanctions-net`:

```bash
# search by text
curl 'http://sanctions-yente:8000/search/default?q=Viktor+Bout&limit=5'
# match a described person or company (the scored, screening form)
curl -X POST http://sanctions-yente:8000/match/default -H 'content-type: application/json' \
  -d '{"queries":{"q1":{"schema":"Person","properties":{"name":["Victor Bout"],"birthDate":["1967"]}}}}'
```

From the host, no port is published, so run curl inside the container:
`docker exec sanctions-yente curl -s localhost:8000/readyz`.

## The tool

`sanctions_screen(name, kind, birth_year, country, limit)` in `app/tools.py` (client and
rendering in `app/sanctions.py`) posts one query to `/match/default` and returns the candidates
best first. It is offered to operators and admins while `sanctions_url` is set in
`discord-bot/config.yaml`, and sits in the `integrity` domain with the other ownership and fraud
tools.

- **What it sends:** the schema for the kind (`any` is `LegalEntity`, which covers a person, a
  company and an organization), the name, and a birth year and country only when given.
- **Browsing (no name):** with a `country` and/or `topic` (sanction, role.pep, crime,
  crime.terror, crime.fin, wanted, debarment, export.control) it lists examples through
  `/search` with an empty query, unscored, with the total. yente's `countries` filter matches any
  country field (an address or a listing country counts), so each line says which field holds the
  country; `citizens_only` filters on `properties.citizenship` instead. This exists because "tell
  me about sanctioned Americans" is a category question: before it, the model screened the word
  "America" as a name and got companies called America.
- **The check under a web search:** on a question with a sanctions word (`sanctions.CUE`),
  `web_search` pulls the phrases that look like a person's name out of its own results
  (`sanctions.names_in`: a run of two to four capitalized words, titles stripped, common
  places and agencies dropped, a longer run dropped whole as a headline, thirty at most) and
  sends them to `/match` in one request, as people, by name alone. The index is the judge of
  what is a name: on real results most candidates are phrases such as "Digital Asset Markets",
  which match nobody. Under the results it lists the names yente counts as a match with their listing, and
  the names that did not match. This is in code because the model, told in the prompt to check
  the names a search found, did so in one run of four. The same words load the tool without
  holding the web back (`tool_provider.TOPIC_CUES`): a category question needs the search first.
  A name with a middle initial or a single-word name is not picked up.
- **What it shows:** per candidate, the caption and schema, the score, whether yente counts it as
  a match, why it is listed (topics, in words), countries, birth years, the dataset ids, which
  features scored, when it was first and last seen, and the OpenSanctions link. Notes and aliases
  are never rendered: they are free text from the source lists.
- **What it will not say:** a hit is a lead, not a finding, and an empty answer proves nothing (a
  different spelling, a transliteration or a missing date of birth hides a listing). The tool
  result tells the model both; an empty answer is the `empty` outcome with that text.
- **Grounding:** `prose`. The claim checker has no sanctions predicates, so nothing the tool
  returns is recorded as a checked fact; a sentence quoting a score is checked like any prose
  figure. Recording facts would mean new predicates in the reasoner.
- **Tests:** `discord-bot/tests/boot/sanctions_test.py` stubs yente. The live path was checked by
  asking the agent to screen a known listed name and a made-up one.

## Operating it

- **Start/stop:** `direnv exec . docker compose --profile discord up -d sanctions-index
  sanctions-yente`. A plain `up` without the profile skips both.
- **It is a cache.** The volume `sanctions-index-data` is rebuilt from the public data, so it is
  not backed up. To rebuild from scratch, stop both, `docker volume rm
  strands-agents_sanctions-index-data`, and start them.
- **Updates:** the images are pinned by digest. To move to a newer yente or Elasticsearch, change
  the tag and digest together and re-run `python3 scripts/container-policy.py`. The new
  reference goes in the inventory's `image_users` with the user the image itself declares
  (`root` when it declares none); the script reads that from the pulled image and fails when the
  two differ.
- **Not set:** yente's `YENTE_UPDATE_TOKEN` (for `/updatez`) and API key. Only containers on
  `sanctions-net` can reach it, so add them before putting any consumer outside that network.
