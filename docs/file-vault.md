# File vault: uploads up to 15 GB for analysis

Added 2026-11-11 as step 4 of `docs/ticket-workspace.md`. Security research files (disk
images, firmware, memory dumps, archives, large executables) are too big for Discord. A
person uploads one from a ticket's page; it is stored once under its sha256, kept for a year,
put on the ticket, and triaged in the analysis sandbox. It is never run.

```mermaid
sequenceDiagram
  participant P as Ticket page
  participant N as nginx (Access)
  participant B as discord-bot
  participant V as file-vault
  participant C as control plane
  participant S as binary-analysis (gVisor)
  P->>B: POST /api/tickets/{ref}/uploads {name, size}
  B->>C: the ticket exists, the person may write
  B->>V: POST /v1/uploads {owner, ticket, name, size}
  V-->>P: upload id, chunk size (through the bot)
  loop each chunk, at most 64 MB
    P->>N: PATCH /uploads/{id} with Upload-Offset
    N->>V: streamed, with the verified email
    V-->>P: 204, the new offset (the sha256 on the last)
  end
  P->>B: POST /api/tickets/{ref}/files {upload}
  B->>V: the upload is complete and this person's; register it
  B->>C: file event on the ticket (sha256, size, expires)
  B->>S: POST /v1/triage/{sha256}
  S->>S: read /vault read-only: type, entropy, strings, contents
  B->>C: file event, state triaged
```

## The parts

| part | where | does |
|---|---|---|
| `file-vault` | `file-vault/`, port 8140, `vault-net` | Resumable uploads into a content-addressed store on the `file-vault` volume. Stores bytes; never reads them |
| nginx `/uploads/` | `nginx/nginx.conf` | Streams a signed-in person's chunks to the vault, unbuffered, with the email Access verified |
| bot routes | `discord-bot/app/tickets_api.py`, `app/file_vault.py` | Open an upload, register a finished one on its ticket, read a file with its triage |
| triage | `binary-analysis/app/triage.py` | Reads the vault volume read-only inside the sandbox |
| members, analysis | `binary-analysis/app/members.py`, `app/server.py` | Takes one member out of a container; analyses a file's code as a background job |
| following the work | `discord-bot/app/ticket_files.py` | Records on the ticket how triage and analysis ended |
| the page | `settings-ui/src/upload.ts`, `tickets.ts` | Chooses a file, sends it in chunks, resumes, shows triage |

## Uploading

The page asks the bot to open an upload, then sends the file itself to `/uploads/{id}` in
chunks. The protocol follows tus 1.0: `HEAD` reports `Upload-Offset`; `PATCH` appends one
chunk at the offset it names; `DELETE` gives up.

- **Chunks.** Cloudflare refuses a request body over 100 MB. The vault tells clients to send
  48 MiB and accepts up to 64 MiB. A 15 GB file is about 300 requests.
- **Resuming.** The vault holds the offset. A chunk at the wrong offset is 409, and the page
  asks where the upload is and continues. A dropped connection loses only the chunk in
  flight. The page remembers an upload by file name, size and date in the browser, so
  choosing the same file again after a reload continues it.
- **Integrity.** The vault hashes the bytes as they land and names the file by that sha256.
  After a restart it re-reads the part from disk to rebuild the hash.
- **The same bytes twice** are stored once. Each registration is its own holding.

## Who can do what

- Opening an upload and registering it need operator or admin tier, and a ticket that is not
  closed. The bot names the owner and ticket to the vault; the browser cannot.
- A chunk is accepted only from nginx's address on `vault-net`, only for the upload's owner
  (the email nginx verified), and only with the page's `X-Requested-With` header, the site's
  `Origin` and a non-form content type: what a cross-site page cannot send.
- The bot's routes (`/v1/*`) answer only the bot's address.
- There is no route that returns a file's bytes. The vault is a one-way store.
- The agent reads a file's triage only when its sha256 is on the ticket of the thread it is
  working in.

## Limits and retention

| limit | default | setting |
|---|---|---|
| one file | 15 GiB | `VAULT_MAX_FILE_BYTES` |
| one person's stored files, including uploads in progress | 100 GiB | `VAULT_MAX_OWNER_BYTES` |
| the whole store | 400 GiB | `VAULT_MAX_TOTAL_BYTES` |
| free disk that must remain after an upload | 20 GiB | `VAULT_FREE_MARGIN_BYTES` |
| uploads in progress per person | 4 | `VAULT_MAX_OPEN_UPLOADS` |
| kept after registration | 1 year | `VAULT_RETAIN_SECONDS` |
| an unfinished upload, idle | 7 days | `VAULT_PARTIAL_IDLE_SECONDS` |
| a finished upload never registered | 1 day | `VAULT_UNREGISTERED_SECONDS` |

An hourly sweep deletes the bytes of a file once its last holding has expired. The ticket
keeps the `file` event and the triage result; the page shows the file as expired from its
date. No event is written at expiry.

## Triage

`POST /v1/triage/{sha256}` on the sidecar starts it; `GET` reports
`absent | queued | running | done | failed` with the result. One file is triaged at a time
and results are kept on the `analysis-results` volume by sha256, so a file is triaged once
and its result outlives its bytes.

| part | what it reads | budget |
|---|---|---|
| type | what `file` says | 30 s |
| entropy | 256 samples of 64 KiB spread across the file | whole file |
| strings | ASCII runs of six or more characters, filed as URLs, paths, commands and so on, with file offsets | the first 4 GiB or 10 minutes, whichever ends first; the result says how far it got |
| contents | the members 7-Zip lists (archives, many disk, firmware and filesystem images) | 180 s; lists only, extracts nothing |

Each part fails alone. A file 7-Zip cannot read still gets its type, entropy and strings.

The agent reads triage with `binary_inspect(sha256, view="triage")`; `pattern` filters
strings and member paths. The ticket context lists the ticket's files.

## Extracting a member

A program inside an archive or image is taken out to be read on its own:
`POST /v1/extract {sha256, member}` on the sidecar, the Extract button beside a member on the
page, or the agent's `binary_extract(sha256, member)`.

- 7-Zip writes the one member to a pipe. Nothing is written under a name from the archive,
  so `../../x` is only a name, and the name is matched exactly, never as a pattern.
- The bytes are counted as they arrive and 7-Zip is stopped at 2 GiB
  (`REA_MAX_MEMBER_BYTES`) or 15 minutes, so an archive that expands without end cannot fill
  the disk.
- The member is named by its own sha256 and becomes a `file` event on the ticket with
  `parent` set. It can be triaged, analysed and extracted from like an uploaded file.
- Members live on the sidecar's `analysis-work` volume, not in the vault: they are a cache
  capped at 40 GiB (`REA_MAX_MEMBERS_BYTES`), oldest first out, with no expiry of their own.
  Eviction skips a member with a triage queued or running, an analysis running, or the
  analysis the engine has open (`server._pinned`), so the store can sit over the cap until
  that work ends.
  A member that was dropped is extracted again from its parent.

## Code analysis

The code views (`functions`, `function`, `strings`, `xrefs` and the rest of
`docs/binary-analysis.md`) work on a ticket file or member of up to 1 GiB
(`REA_DEEP_MAX_BYTES`). The analysis is a background job:

| call | does |
|---|---|
| `POST /v1/analyze/{sha256}` | Starts it: 202 `{"state": "running"}`. 413 over the limit, 429 while another file is being analysed |
| `GET /v1/analyze/{sha256}` | `absent`, `running`, `ready`, `failed` (with `error`) or `replaced` |
| `POST /v1/inspect {"source": "ticket", "sha256", "view", ...}` | One view. 409 with the analysis state unless it is `ready` |

Two facts about the engine shape this, both measured:

- Opening a file is instant; the first real view runs the whole analysis. So "analyse" is
  one engine call made in the background with a one-hour limit (`REA_DEEP_TIMEOUT`).
- The engine keeps the analysis of the one file it has open. Analysing another file
  discards it, and the first reports `replaced` and must be analysed again.

The agent does not wait: the first code view of a file starts its analysis and says so, a
view while it runs says to come back, and a failed analysis is reported and not retried. The
page has an "Analyse its code" button per file and shows where the analysis stands. The
ticket's file keeps triage and code analysis apart, so neither outcome overwrites the other
(analysis may start before triage ends): `state` is `registered` -> `triaged` | `failed`, and
`analysis` is `analyzing` -> `analyzed` | `failed` | `replaced`. Entries written before the
split carry `analyzing`/`analyzed` in `state`; the bot reads both forms
(`ticket_files.analysis_of`) and moves an old entry to the new form when it settles.

The engine's scratch (a copy of the file and its Ghidra project) is on the `analysis-work`
volume and is cleared when the container starts. The container has 12 GiB of memory, a 6 GiB
Ghidra heap and 4 CPUs.

## What keeps it contained

- `file-vault` has no capabilities, a read-only root, an internal network and no route out.
  It parses nothing it stores.
- Stored files are mode 0444 in a directory other containers can only read. Upload parts and
  the records of who holds what are private to the vault.
- The sandbox mounts the volume read-only, under gVisor, with no route out. 7-Zip parses
  untrusted input there and nowhere else.
- Member names, strings and file names reach the model as untrusted content.

## Operating it

```sh
direnv exec . docker compose --profile discord build file-vault
bash scripts/test.sh boot file-vault      # 90 checks
direnv exec . docker compose --profile discord up -d file-vault
bash scripts/test.sh status
```

Erasure: a person's holdings are rows in `/vault/meta/vault.sqlite3` keyed by email. They are
not removed by `scripts/privacy.py`; it lists them as a manual step.

Not built: a hash lookup against VirusTotal at registration, downloads, any upload path
other than the ticket page, and readers for disk images 7-Zip cannot list or for memory dumps
(The Sleuth Kit, a firmware unpacker, Volatility).
