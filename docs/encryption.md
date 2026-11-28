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
| Any client to `congress-graph` or `offshore-graph` | TLS 1.3 on bolt; the server answers bolt only over TLS, HTTP and HTTPS are off, and every client verifies the certificate and the name ([below](#neo4j)) | the container's health, and `openssl s_client` ([below](#reading-the-live-state)) |
| The control plane's inference gateway, or Prometheus, to `llama-cpp` | HTTPS, TLS 1.3; the server has no plaintext start and both clients verify the certificate and the name ([below](#llama-cpp)) | the container's health, and Prometheus `up{job="llama-cpp"}` ([below](#reading-the-live-state)) |
| Any client to the control plane: its identity service (`discord-link:8110`), broker (`data-broker:8113`), provisioner (`rag-provisioner:8120`) or data-science API (`data-broker:8100`) | HTTPS, TLS 1.3; the listener has no plaintext side and every client verifies the certificate and the name ([below](#the-control-plane)) | the control plane's health, and Prometheus `up{job="control-plane"}` ([below](#reading-the-live-state)) |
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
    I --> LG[(tls-congress-graph)]
    I --> LO[(tls-offshore-graph)]
    I --> LL[(tls-llama-cpp)]
    LQ -->|read-only| Q[qdrant]
    LT -->|read-only| T[tickets-db]
    LC -->|read-only| C[congress-db]
    LG -->|read-only| G[congress-graph]
    LO -->|read-only| O[offshore-graph]
    LL -->|read-only| M[llama-cpp]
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
Neo4j makes no such demand: it runs with group 7474, the key's group, and reads the key in
place. So does llama-server. Its group is 1000, which is also Qdrant's and the issuer's own:
a group names who *may* read a key, and the volume decides who *can*, so each of the two
still reads only the key in the one volume it mounts.

### Renewal

The issuer runs whenever Compose starts a service that depends on it, which every deploy
does (`docker compose --profile discord up -d`). It does **not** run when Docker restarts a
container by its restart policy, for example after a reboot: the servers then start with the
certificates already in their volumes. A leaf is renewed by the first issuer run inside the
renewal window, and a server uses the new one from its next start (PostgreSQL reads its
certificate at start, as do Neo4j and llama-server; Qdrant re-reads it on the interval its `tls.cert_ttl`
setting gives).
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

## Neo4j

**Server.** `congress-graph` and `offshore-graph` take their settings from the service's
environment in `docker-compose.yml`, which the image turns into configuration at each start:
`server.bolt.tls_level=REQUIRED`, and an SSL policy for bolt that names the issuer's
certificate and key in `/tls`, asks no certificate of the client, and allows TLS 1.3 only.
With `REQUIRED` there is no plaintext bolt: a client that opens the port without TLS is
disconnected before it can send a password. Nothing in the data directory is edited, so a
store written before TLS existed is served exactly as a new one, and starting the server
without these settings restores what it was. No start script is needed: Neo4j reads a key
its group may read, and it refuses to start when the policy is enabled and the key or the
certificate is missing.

**The HTTP port (7474) stays off, and HTTPS is not turned on.** Both servers already ran
with `server.http.enabled=false`; this stage adds `server.https.enabled=false` so that the
state is written down rather than a default. Nothing uses the HTTP API or the browser on
these two servers: the bot and congress-sync speak bolt, and an operator has `cypher-shell`.
A listener nobody dials is one more thing to give a certificate, a healthcheck and a review,
so it is left closed rather than served over TLS.

**Clients.** As with PostgreSQL, the server cannot make a client check who it is talking to.
With the Neo4j drivers the URL scheme decides: `bolt://` is plaintext, `bolt+ssc://`
encrypts and accepts any certificate, `bolt+s://` encrypts and verifies the certificate and
the name. Every configured URL is `bolt+s://`, and each client refuses any other scheme
before it connects. The Python driver accepts a custom CA only beside a plain scheme, so the
two helpers below rewrite a verified `bolt+s://host` into what means the same to the driver:
`bolt://host` with `encrypted=True` and `TrustCustomCAs` holding the project CA alone. The
image's public CA bundle is not trusted for these servers.

| client | how it verifies | what refuses a weaker setting |
|---|---|---|
| `congress-sync` (the graph rebuild) | `CONGRESS_GRAPH_URL=bolt+s://congress-graph:7687` and `CONGRESS_GRAPH_CA` in the service's environment | `congress_sync.graph.connect` at start: the only place the image makes a driver |
| the bot's `congress_graph` tool | `congress_graph_url: bolt+s://...` in `discord-bot/config.yaml`, the CA in `settings.bolt_ca` | `discord-bot/app/bolt.py`: the only place the image makes a driver; the tool reports the graph as unavailable |
| the bot's `offshore_*` tools | `offshore_graph_url: bolt+s://...`, the same CA | `discord-bot/app/bolt.py`; the tool reports the graph as misconfigured |
| `offshore-leaks/load.sh`, an operator's `cypher-shell` | `neo4j/cypher.sh` inside the graph's container: `bolt+s://` to the container's own name, with a keystore that holds the project CA and nothing else | the script has no other address; `localhost` is not in the certificate |
| the container healthcheck | `neo4j/healthcheck.sh`: a TLS 1.3 handshake that must verify under the project CA for the container's name; it sends no password | a server with no TLS, or an expired or foreign certificate, is unhealthy |

Neither graph is scraped by Prometheus, and neither has a backup job: `congress-graph` is
rebuilt from `congress-db` and `offshore-graph` is reloaded from the ICIJ release. The bulk
import in `load.sh` (`neo4j-admin database import`) writes the stopped server's volume and
opens no connection.

**What holds this.** `tests/cross/tls_test.py`: every Neo4j server in the compose file has
exactly these settings and no other that speaks for bolt, TLS or the HTTP ports; it publishes
no port; every other service on a network with such a server is listed with how it verifies,
and does; each image makes a driver in one place, which passes encryption and the CA and
nothing weaker; no tracked source names either server in a `bolt://` or `+ssc` URL. The
container policy refuses a Neo4j server whose bolt TLS level is not `REQUIRED` (CP025), a
second reader of its key (CP023), and an unreviewed service on `congress-net` or
`offshore-net` (CP022). The behaviour is exercised by `bash scripts/test.sh congress`, whose
scratch server is started with the settings the compose file gives `congress-graph`
(`scripts/scratch-neo4j.sh`): congress-sync's own connection succeeds over verified TLS and
is refused without TLS, under another CA, and by a name the certificate lacks
(`congress/sync/tests/test_graph_tls.py`). The bot's two drivers are held by the boot suite
`discord-bot/tests/boot/graph_tls_test.py`.

## llama-cpp

**Server.** The image is `scratch` plus llama-server and one static program, `/launch`
(`llama-cpp/launch/src/main.rs`), which builds the server's arguments and execs it. The
launcher always passes the issuer's certificate and key (`/tls/cert.pem`, `/tls/key.pem`)
and refuses to start the server when either is missing. It has no setting that leaves them
out, so there is no plaintext start to fall back to or to configure by mistake; the server
then answers a plaintext request with nothing. llama-server has no option for the protocol
version and the HTTP library inside it allows TLS 1.2, so the floor is set one level down:
the image ships `llama-cpp/openssl.cnf`, which leaves TLS 1.3 as the only protocol OpenSSL
negotiates, the launcher names it in `OPENSSL_CONF` for the server and refuses to start
without that file too. The API key is unchanged: it is asked for inside the TLS session.

**Clients.** Two services share `llm-net` with the server, and the server's own healthcheck
is a third client:

| client | how it verifies | what refuses a weaker setting |
|---|---|---|
| the control plane's inference gateway (`broker-authn/src/inference.rs`), which sends the API key with each completion | a client used for this server alone: HTTPS only, TLS 1.3, trusting the project CA (`/certs/ca.crt`) and not the public authorities the binary ships with; the address is a constant | the client refuses an `http://` URL before it connects, and the broker does not start without the CA file |
| Prometheus (`monitoring/prometheus/prometheus.yml`, job `llama-cpp`), which sends the API key with each scrape | `scheme: https`, `tls_config` with the project CA and `min_version: TLS13`; the name verified is the target's | there is no plaintext listener to scrape |
| the container healthcheck (`/launch health`) | a TLS 1.3 request for `/health` on loopback that must verify under the project CA for the name `llama-cpp`; it sends no key | a server with an expired or foreign certificate is unhealthy |

The bot is not a client: it is not on `llm-net`, and reaches the model through the gateway,
over TLS as well ([the control plane](#the-control-plane)). The benchmark scripts in `discord-bot/evals` that can dial the server
directly take the CA file from `DISCORD_MODEL_CA`.

The gateway's other outbound requests go to the identity service (to authorize each
completion, and for its key set at readiness). That service is a listener of the gateway's
own process, so the gateway asks it at `127.0.0.1:8110`, over TLS like every other client
([the control plane](#the-control-plane)): those requests never reach a container network.

**What holds this.** `tests/cross/tls_test.py`: the service starts through the image's
launcher with its certificate and the CA mounted and no port published; the launcher passes
the certificate and key unconditionally and names the OpenSSL settings; those settings leave
TLS 1.3 only; every other service on `llm-net` is listed with how it verifies, and does; the
gateway names the server once and reaches it only through its verifying client; no tracked
source names the server in an `http://` URL. The container policy refuses a second reader of
the key (CP023) and an unreviewed service on `llm-net` (CP022). The behaviour is exercised
in three places. The launcher's tests (run by the image build) and the gateway's
(the tests of `broker-authn/src/tls.rs`, run by the control plane's image build) each start real TLS servers and
check that a certificate from the CA for the name is accepted and that another CA, another
name, a TLS 1.2-only server and a plaintext server are refused. The server itself is tried
by `bash scripts/llama-tls-check.sh MODEL.gguf`, which starts the built image the way the
compose file does (no GPU, a model of your choosing) on a throwaway network: verified
TLS 1.3 is answered, TLS 1.2, plaintext, another CA and another name are refused, the
healthcheck passes, Prometheus scrapes it with the repository's configuration, and a server
without its certificate exits. That script is run by hand, before a deploy that changes the
image; it needs a model file and is not part of `scripts/test.sh`.

## The control plane

The control plane (compose service `data-broker`) is one process with several listeners.
They share one certificate, `data-broker` in `leaves.conf`, which names the service and its
network aliases (`rag-provisioner`, `discord-link`) and, because the process dials its own
listeners, `localhost` and `127.0.0.1`.

A listener is converted together with every client it has, one listener at a time, because
a listener cannot speak both. `CONTROL_PLANE_TLS` and `CONTROL_PLANE_PLAINTEXT` in
`tests/cross/tls_test.py` say which ports are which; `control-plane/src/main.rs` is where
they are bound. All four are converted: the identity service (`:8110`), the broker
(`:8113`), the provisioner (`:8120`) and the data-science API (`:8100`).

**The server.** `control-plane/src/tls.rs` wraps the TCP listener: a connection reaches the
router only after a TLS 1.3 handshake with the issuer's certificate (`/tls/cert.pem`,
`/tls/key.pem`). Plaintext, an older protocol or silence is closed without a byte of HTTP
read. Handshakes run beside each other and time out, so a stalled peer delays nobody. No
client certificate is asked for: callers prove themselves with tokens, inside the session.
Without the certificate files the process does not start.

**The clients of `:8120`.**

| client | how it verifies | what refuses a weaker setting |
|---|---|---|
| docling (`docling/app/tenancy.py`), which asks for its Qdrant leases | `INGEST_PROVISIONER_URL=https://rag-provisioner:8120`; the request goes out through `beepboop_security.project_tls.context()`: the project CA alone, TLS 1.3 | there is no plaintext listener to answer an `http://` URL |
| nginx (`nginx/dashboards.conf`), for the Qdrant dashboard's lease | `proxy_ssl_verify on` against `/etc/nginx/ca/ca.crt`, `proxy_ssl_name rag-provisioner`, `proxy_ssl_protocols TLSv1.3` | as above |
| Prometheus (jobs `qdrant` and `control-plane`) | `scheme: https`, `tls_config` with the project CA and `min_version: TLS13` | as above |
| the broker in the same process (`broker-authn/src/managed_graph.rs`) | `GRAPH_RESOLVER_URL=https://127.0.0.1:8120/internal/graphs`, through `broker-authn/src/tls.rs`: HTTPS only, TLS 1.3, the project CA alone | the broker accepts no other resolver URL, and does not start without the CA file |

**The clients of `:8113` and `:8100`.**

| client | how it verifies | what refuses a weaker setting |
|---|---|---|
| the bot's model calls (`discord-bot/app/agent.py`, `inference_auth.py`) | `model_base_url: https://data-broker:8113/v1` in `discord-bot/config.yaml`; every OpenAI client the agent SDK builds is given its own HTTP client with `project_tls.verify(...)` | `inference_auth` offers the inference credential only to exactly that `https://` address |
| the bot's graph, resource and ticket calls (`graph.py`, `graph_provisioning.py`, `resources.py`, `ticket_client.py`) | `graph_broker_url` and `graph_provisioner_url`, both `https://data-broker:8113`; each client is built with `project_tls.verify(<its address>)` | there is no plaintext listener to answer an `http://` URL |
| the bot's data-science calls (`tools.py`, `bot.py`, `metrics.py`) | `ds_kernel_url: https://data-broker:8100`, the same way | as above |
| docling's ticket feed (`docling/app/ticket_index.py`) | `INGEST_TICKET_FEED_URL=https://data-broker:8113`, the same way | as above |
| the container healthcheck (`control-plane healthcheck`) | verified HTTPS to `127.0.0.1:8113` and `127.0.0.1:8100` through `broker-authn/src/tls.rs` | a control plane with an expired or foreign certificate is unhealthy |

**The clients of `:8110`**, the identity service, which issues every service token.

| client | how it verifies | what refuses a weaker setting |
|---|---|---|
| the bot (`discord-bot/app/identity.py`, `inference_auth.py`) | `link_url` defaults to `https://discord-link:8110`; both clients are built with `project_tls.verify(settings.link_url)` | `inference_auth` refuses an issuer address other than the shared `ISSUER_URL` |
| the bot, docling and rag-mcp asking for workload tokens (`shared/security/beepboop_security/workload.py`) | `ISSUER_URL = "https://discord-link:8110"`, both clients built with `project_tls.verify(ISSUER_URL)` | the address is a constant; the issuer accepts a client assertion only for the audience `ISSUER_URL` + path, so the two sides cannot disagree about it silently |
| nginx: the dashboard authorization subrequest and the two proxied identity routes (`nginx/dashboard-access.conf`, `nginx/nginx.conf`) | `proxy_ssl_verify on` against `/etc/nginx/ca/ca.crt`, `proxy_ssl_name discord-link`, `proxy_ssl_protocols TLSv1.3` | there is no plaintext listener to answer an `http://` upstream |
| nginx's WebSocket guard (`nginx/ws-guard`) | rustls, TLS 1.3, trusting only the CA file, for the name in its authorizer address | the plaintext transport exists in test builds only; without the CA file the guard does not start |
| Grafana's `discord-link` datasource | `url: https://discord-link:8110`, `tlsAuthWithCACert` with the CA read from `/certs/ca.crt` | as nginx |
| the inference gateway in the same process (`broker-authn/src/inference.rs`) | `https://127.0.0.1:8110` through `broker-authn/src/tls.rs` | the gateway builds no other kind of client |
| the container healthcheck and `scripts/test.sh status` | verified HTTPS to `127.0.0.1:8110` | - |

`project_tls.verify(url)` gives an `https://` URL the project context. If the CA file cannot
be read the client is still built, with a context that trusts nothing, so every request
fails rather than the import: the bot builds some of these clients when its modules load.

The Rust clients share `broker-authn/src/tls.rs`; the Python ones share
`shared/security/beepboop_security/project_tls.py`, which ships in the bot, docling,
rag-mcp and ds-kernel images.

**What holds this.** `tests/cross/tls_test.py`: every address `main.rs` binds is listed as
TLS or plaintext, and a converted one has no plaintext bind; the listener's configuration
is TLS 1.3 with the issued certificate; every service whose environment names the
provisioner is a listed client and verifies; both Prometheus jobs do; the bot's four
addresses are `https://` and on the certificate, and every bot module that builds a client
for one of them is listed and verifies; every client of the identity service has the CA
mounted, the shared client and the bot dial `https://` and verify, the issuer's audience
constants equal the address the clients send, nginx's three proxy blocks, the WebSocket
guard and Grafana's datasource verify; no tracked source names `http://rag-provisioner`,
`http://data-broker:8113` or `:8100`, or `http://discord-link:8110` (two files are excused
by name, with the reason beside them). The behaviour is exercised by tests that start real
servers: the listener's (`control-plane/src/tls.rs`, run by the image build) serve a
verified TLS 1.3 request by name and by loopback address and refuse TLS 1.2, plaintext and
a client trusting another CA; the Python client's
(`shared/security/tests/test_project_tls.py`, run in each image's boot suite) refuse another
CA, another name and a TLS 1.2-only server; the WebSocket guard's (`nginx/ws-guard`, run by
the nginx image build) refuse an authorizer under another CA, with another name, or in
plaintext.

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

# A graph's certificate as a client sees it, and that plaintext bolt is refused
docker exec congress-graph sh -c 'openssl s_client -connect congress-graph:7687 -tls1_3 \
  -CAfile /certs/ca.crt -verify_hostname congress-graph -verify_return_error </dev/null 2>/dev/null | openssl x509 -noout -subject -enddate -ext subjectAltName'
docker inspect -f '{{.State.Health.Status}}' congress-graph offshore-graph
echo "SHOW SETTINGS YIELD name, value WHERE name IN ['server.bolt.tls_level', 'server.http.enabled', 'server.https.enabled'] RETURN name, value;" \
  | docker exec -i congress-graph bash /neo4jconf/cypher.sh
docker exec congress-graph cypher-shell -a bolt://localhost:7687 -u neo4j -p x "RETURN 1"   # must fail: no plaintext

# The inference server: its health is a verified TLS request, and so is each scrape
docker inspect -f '{{.State.Health.Status}}' llama-cpp
docker exec llama-cpp /launch health; echo "exit $?"
docker exec prometheus wget -qO- 'http://127.0.0.1:9090/api/v1/query?query=up{job="llama-cpp"}'
docker logs llama-cpp 2>&1 | grep 'listening on'   # must say https://

# The control plane's provisioner: health includes a verified TLS request to it, and so is each scrape
docker inspect -f '{{.State.Health.Status}}' strands-agents-data-broker-1
docker exec prometheus wget -qO- 'http://127.0.0.1:9090/api/v1/query?query=up{job="control-plane"}'

# The public CA certificate, for a client on the host
bash scripts/ca-export.sh
```

## Not covered

- **The other hops between containers** are plaintext; no stage below covers them yet. They
  carry service tokens across bridge networks of this host only. The bot's are the
  `http://` addresses in `discord-bot/config.yaml` and `discord-bot/app/config.py`
  (guardrails, binary-analysis, file-vault, the sanctions API, the browser MCP, docling);
  the control plane's completion notice to the bot (`CONTROL_OPERATION_NOTIFY_URL`) is
  another, and so is every Prometheus job without `scheme: https`.
- **Databases and graphs the control plane launches on demand**
  ([postgres-resources.md](postgres-resources.md)): the control plane connects to them
  without TLS (`control-plane/src/postgres_provisioner.rs`, `control-plane/src/graph_runtime.rs`),
  on their own internal network. They are not in the compose file, so the issuer's list does
  not reach them yet, and no stage below covers them.
- **Scripts that name a graph by an environment variable** (`scripts/export-authz.py`,
  `scripts/ablation/ops.py`) were written for Neo4j servers the compose file no longer has.
  They pass whatever URL they are given to the driver; pointed at `congress-graph` or
  `offshore-graph` with `bolt://` they are refused by the server, and nothing makes them
  verify.
- **Server authentication only.** Clients still prove themselves with a password or token
  inside the TLS session; no client presents a certificate.
- **The CA key is an unencrypted file** (mode 0600, in a volume one container mounts). There
  is no revocation list: a leaked leaf key is good until the leaf expires, and the remedy for
  a leaked CA key is a new CA.
- **Expiry is not alerted on.** Renewal depends on the issuer running, as described above.
  The two Neo4j servers do turn unhealthy when their certificate no longer verifies, which
  `docker ps` shows; nothing pages on it. `llama-cpp` turns unhealthy the same way, and its
  scrape fails with it, so the existing alert for a running server that does not answer
  (`up{job="llama-cpp"} == 0` in `monitoring/prometheus/rules/alerts.yml`) fires; the alert
  does not say that the certificate is the reason.
- **Neo4j Community has one user.** TLS protects that user's password in transit; it does
  not separate the bot's read-only use of a graph from congress-sync's writes.
- **The Unix socket inside a PostgreSQL container** is trusted without a password, as the
  image ships it. Whoever can `docker exec` into the container is the database's superuser,
  which was already true of whoever controls Docker.
- **A running host.** Disk encryption is not access control; nothing here encrypts a volume
  separately from the disk. Dumps written by the backup services are files in volumes like
  any other.
- **Qdrant's loopback port** is published to the host for the local MCP server; it serves the
  same certificate and needs the same API key as inside.

## Planned stages

Stages 1 to 4 are what this document describes as done.
Each adds lines to `leaves.conf` and converts the clients of one server:

1. **Done: the issuer, Qdrant and PostgreSQL.** The issuer, Qdrant taking its leaf from it,
   and both PostgreSQL servers.
2. **Done: Neo4j bolt.** `congress-graph` and `offshore-graph`, and their clients.
3. **Done: llama-cpp** (`:8000`), and its clients: the control plane's inference gateway and
   Prometheus.
4. **The control plane's listeners**, one at a time, each with all of its clients
   ([above](#the-control-plane)):
   - **Done: the provisioner** (`:8120`), with the listener's TLS itself. Clients: docling,
     nginx's dashboard lease, Prometheus and the broker in the same process.
   - **Done: the broker** (`:8113`) **and the data-science API** (`:8100`). Clients: the
     bot and docling.
   - **Done: the identity service** (`discord-link:8110`). Clients: the bot, docling,
     rag-mcp, nginx's auth subrequests, the WebSocket guard and Grafana.

The graphs and databases the control plane launches on demand are in none of these stages;
they stay listed under [Not covered](#not-covered).
