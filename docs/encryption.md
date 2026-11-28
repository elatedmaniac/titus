<!-- kind: rationale -->
# Encryption: in transit and at rest

What is encrypted, by what mechanism, where to read the live state, and what is not covered.
The services, networks and volumes named here are listed in [SYSTEM.md](SYSTEM.md); this
document says which of the hops between them are encrypted and why the rest are not yet.

## In transit

| hop | mechanism | read the live state |
|---|---|---|
| Browser, VS Code or Discord to the host | Cloudflare terminates TLS; `cloudflared` holds an outbound TLS tunnel to Cloudflare, so the host publishes no port | `docker compose logs cloudflared` |
| A service to an outside API | HTTPS against the public CA bundle of the calling image | the client's own log |
| Any client to `qdrant` | HTTPS; the server's certificate comes from the project CA and each client is given `ca-pub` to verify it | `curl --cacert certs/ca.crt https://localhost:6333/` after `bash scripts/ca-export.sh` |
| Any client to `tickets-db` or `congress-db` | TLS 1.3; the server answers TCP only over TLS and every client verifies the certificate and the name ([below](#postgresql)) | `pg_stat_ssl` ([below](#reading-the-live-state)) |
| Every other hop between containers | none: plaintext on a bridge network of this one host ([not covered](#not-covered)) | - |

The plaintext hops never leave the host. Each bridge network is a kernel bridge local to it,
most are `internal` (no route out), and every container drops all capabilities, so none can
open a raw socket to read another's traffic. What TLS adds on such a hop is defence in depth:
a process that reaches the network namespace of a bridge still learns no password or token
from it, and a client cannot be pointed at something that merely answers on the right name.
That is why the hops that carry credentials are being moved first.

## The certificate issuer

One service holds the CA key: `tls-issuer` (`tls-issuer/issue.sh`), a container with no
network that runs once before every service that serves TLS and exits. Those services wait
for it with `depends_on: condition: service_completed_successfully`, so a refusal by the
issuer stops them from starting rather than letting them serve something stale or absent.

```mermaid
flowchart LR
    subgraph issuer [tls-issuer: no network, runs once]
        I[issue.sh]
    end
    CA[(qdrant-tls<br/>ca.key, ca.crt)] <--> I
    L[leaves.conf] --> I
    I --> PUB[(ca-pub<br/>ca.crt)]
    I --> LQ[(tls-qdrant)]
    I --> LT[(tls-tickets-db)]
    I --> LC[(tls-congress-db)]
    LQ -->|read-only| Q[qdrant]
    LT -->|read-only| T[tickets-db]
    LC -->|read-only| C[congress-db]
    PUB -->|read-only| V[every verifying client]
```

What it does, in order:

1. **The CA, once.** In an empty CA volume it mints a key and a self-signed certificate. In
   any other state it mints nothing: a volume with one of the two files, a key that is not the
   certificate's, a certificate that is not a CA or has expired, or files but no CA each stop
   the run with a message. A CA certificate from before the `keyUsage` extension was set is
   re-issued once from the same key with the same subject and expiry, because strict
   verifiers (Python 3.13 and later) refuse it otherwise; certificates it already signed stay
   valid.
2. **The public certificate.** `ca.crt` is copied to `ca-pub` when it differs. Verifiers mount
   `ca-pub` read-only; the container policy lets nothing else write it.
3. **One leaf per line of `tls-issuer/leaves.conf`.** A leaf is issued when it is missing,
   when the names in its certificate differ from the line, when it expires within the renewal
   window, when the CA did not sign it, or when key and certificate do not belong together.
   Otherwise nothing is written: a second run changes no file, owner, mode or timestamp. The
   serial is random, so an ordinary run writes nothing beside the CA key either.

The lifetimes are the issuer's `TLS_CA_DAYS`, `TLS_LEAF_DAYS` and `TLS_RENEW_DAYS`; their
defaults are at the top of `issue.sh`.

**The CA volume is still called `qdrant-tls`.** The CA began in Qdrant's entrypoint and its key
lives in that volume. The issuer took the duty over using the same key and certificate, so
everything that trusted `ca-pub` before still does. Renaming the volume would mean copying a
private key between volumes for a name; the container policy (CP019) instead says the volume
belongs to `tls-issuer` alone. Qdrant no longer mounts it: it reads its leaf from `tls-qdrant`
like any other server, and a server that faces the network no longer holds the key that signs
for all of them.

### Who can read a key

Each leaf has its own volume, `tls-<name>`, mounted by the issuer (to write) and by the one
service it names (read-only). The container policy enforces that (CP023).

The issuer runs as an ordinary user with no capabilities, like every container here, so it
cannot create a file owned by another user. A key is therefore owned by the issuer, mode
0640, with the *group* of the service that serves it; the directory is 0750 with the same
group. `leaves.conf` names that group and the issuer has it in `group_add`. The readers of a
key are the issuer and members of that group that mount the volume, which is the one service.

PostgreSQL refuses a key file its own user does not own. `postgres/tls-start.sh` copies the
key at start into a tmpfs only the server's user can enter, as a file that user owns, and
points the server at the copy. The copy is in memory and gone when the container stops.

### Renewal

The issuer runs whenever Compose starts a service that depends on it, which every deploy
does (`docker compose --profile discord up -d`). It does **not** run when Docker restarts a
container by its restart policy, for example after a reboot: the servers then start with the
certificates already in their volumes. A leaf is renewed by the first issuer run inside the
renewal window, and a server uses the new one from its next start (PostgreSQL reads its
certificate at start; Qdrant re-reads it on the interval its `tls.cert_ttl` setting gives).
A host left without a deploy for longer than a leaf's life would let the leaves expire;
running the issuer and restarting the servers is the remedy, and the issuer's log names each
leaf's expiry on every run.

### Adding a server

Later stages add a line, not a mechanism:

1. a line in `tls-issuer/leaves.conf`: the service, its group, the names clients dial;
2. in `docker-compose.yml`: the volume `tls-<name>`, its mount in `tls-issuer` at
   `/leaf/<name>` and read-only in the service, the group in the issuer's `group_add`, and
   the service's `depends_on` on the issuer;
3. rebuild the issuer (its image creates `/leaf/<name>`, which is what gives a new volume
   the issuer as owner).

`tests/cross/tls_test.py` fails while any of these disagree with the others, and checks that
each name in a certificate is one the compose file gives that service.

### Replacing the CA

Deliberate, never automatic: stop the stack, empty the CA volume (and nothing else), start it.
The issuer mints a new CA, republishes it and re-issues every leaf, since none verifies under
the new one. Every verifier must be recreated to read the new `ca.crt`, and
`bash scripts/ca-export.sh` re-exports it for clients on the host.

## PostgreSQL

**Server.** `tickets-db` and `congress-db` start through `postgres/tls-start.sh`, which hands
the image's own entrypoint the command plus `ssl=on`, the certificate and key, a minimum of
TLS 1.3 and `hba_file=/pgconf/pg_hba.conf`. They are command-line settings so that they apply
to a data directory initialised before TLS existed exactly as to a new one: nothing in the
data directory is edited, and starting the server without the script restores what the
directory itself describes. `postgres/pg_hba.conf` has two rules. The Unix socket inside the
container is trusted (the image's first-start scripts, the healthcheck, an operator's
`docker exec ... psql`). TCP is answered only by a `hostssl` rule with a SCRAM password, and
there is no `host` rule, so a connection without TLS matches nothing and is refused before a
password is asked for.

**Clients.** A server cannot make a client check who it is talking to, and libpq's default
(`prefer`) encrypts when it can and verifies nothing. So every client is made to verify, and
refuses to run otherwise:

| client | how it verifies | what refuses a weaker setting |
|---|---|---|
| control plane (shadow follower, `ticket-pg-migrate`, `ticket-pg-import`) | rustls, trusting only the file `TICKETS_DB_CA` names; `SslMode::Require`, so no plaintext fallback | there is no other code path (`control-plane/src/ticket/pg.rs`) |
| `tickets-backup`, `congress-backup` | `PGSSLMODE=verify-full`, `PGSSLROOTCERT` in the service's environment | `tickets/backup.sh`, `congress/backup.sh` exit without them |
| `congress-sync` | `sslmode=verify-full&sslrootcert=` in `CONGRESS_DB_URL` | `congress_sync.db.verified` at start |
| the bot's congress reader | `sslmode="verify-full"` in `discord-bot/app/congress_store.py` | there is no setting for it |
| `scripts/tickets-pg.sh` | runs the control plane's image with `ca-pub` mounted | as the control plane |

**What holds this.** `tests/cross/tls_test.py` (part of `bash scripts/test.sh cross`): every
PostgreSQL server in the compose file uses the TLS entrypoint; the authentication file has
no rule that answers TCP without TLS; every other service on a network with such a server is
listed with how it verifies, and does; no tracked source asks libpq for less than
`verify-full`. The container policy (CP022) refuses a service that joins `tickets-net` or
`congress-net` without review. The behaviour is exercised by `bash scripts/ticket-contract.sh`,
whose scratch server is started the way the stack starts its own
(`scripts/scratch-postgres.sh`): the suite connects over verified TLS and is refused without
TLS, under another CA, and by a name the certificate lacks.

## At rest

| what | mechanism | read the live state |
|---|---|---|
| Every Docker volume, image and container layer | The deployment host's system disk is LUKS-encrypted and Docker's data root is on it | `docker info -f '{{.DockerRootDir}}'`, then `findmnt -T` on that path and `lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT` for the `crypt` device under it |
| Memory paged out | Swap is zram: compressed memory, never written to disk | `swapon --show` |
| People's own API keys (BYOK) | Sealed with AES-256-GCM by the control plane before they reach its database (`control-plane/src/identity_credentials.rs`, [byok.md](byok.md)) | `GET /api/keys` lists names, never values |

Disk encryption protects a machine that is off: a stolen or discarded disk. It protects
**nothing on a running, unlocked host**, where every volume is ordinary files to anyone who
can read them. The sealed credentials are the one store with a second layer, and its key is
a file on the same disk.

## Reading the live state

```sh
# The last issuer run: each leaf's expiry and names, the CA's expiry, any refusal
docker compose logs tls-issuer

# A server's certificate as a client sees it
docker exec tickets-backup sh -c 'openssl s_client -starttls postgres -connect tickets-db:5432 \
  -CAfile /certs/ca.crt -verify_return_error </dev/null 2>/dev/null | openssl x509 -noout -subject -enddate -ext subjectAltName'

# Who is connected to a store, and how (every TCP session must show ssl = t)
docker exec tickets-db psql -U tickets_owner -d tickets -c \
  "select usename, application_name, client_addr, ssl, version, cipher from pg_stat_activity join pg_stat_ssl using (pid) where client_addr is not null"
docker exec congress-db psql -U congress_sync -d congress -c "show ssl" -c "show hba_file"

# The public CA certificate, for a client on the host
bash scripts/ca-export.sh
```

## Not covered

- **The other hops between containers** are plaintext today; see the stages below. They carry
  service tokens and passwords across bridge networks of this host only.
- **Databases and graphs the control plane launches on demand**
  ([postgres-resources.md](postgres-resources.md)): the control plane connects to them
  without TLS (`control-plane/src/postgres_provisioner.rs`), on their own internal network.
  They are not in the compose file, so the issuer's list does not reach them yet.
- **Server authentication only.** Clients still prove themselves with a password or token
  inside the TLS session; no client presents a certificate.
- **The CA key is an unencrypted file** (mode 0600, in a volume one container mounts). There
  is no revocation list: a leaked leaf key is good until the leaf expires, and the remedy for
  a leaked CA key is a new CA.
- **Expiry is not alerted on.** Renewal depends on the issuer running, as described above.
- **The Unix socket inside a PostgreSQL container** is trusted without a password, as the
  image ships it. Whoever can `docker exec` into the container is the database's superuser,
  which was already true of whoever controls Docker.
- **A running host.** Disk encryption is not access control; nothing here encrypts a volume
  separately from the disk. Dumps written by the backup services are files in volumes like
  any other.
- **Qdrant's loopback port** is published to the host for the local MCP server; it serves the
  same certificate and needs the same API key as inside.

## Planned stages

Stage 1 is what this document describes as done: the issuer, Qdrant taking its leaf from it,
and both PostgreSQL servers. The rest are planned, not built. Each adds lines to
`leaves.conf` and converts the clients of one server:

1. **The control plane's listeners**: the identity service (`discord-link:8110`), the broker
   (`:8113`), the provisioner (`:8120`) and the data-science API (`:8100`). The largest
   stage, because of the clients: the bot, docling, rag-mcp, nginx's auth subrequests,
   ws-guard and Prometheus.
2. **llama-cpp** (`:8000`): the control plane's inference gateway and Prometheus.
3. **Neo4j bolt**: `congress-graph` and `offshore-graph`, then the graphs and databases the
   control plane launches on demand.
