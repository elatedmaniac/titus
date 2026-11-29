"""TLS between containers (docs/encryption.md), held as properties of the source.

What must stay true when someone adds a service, a client or a certificate:

* the issuer's list (tls-issuer/leaves.conf) and docker-compose.yml describe the same thing:
  each certificate has a service that waits for the issuer, runs with the group its key is
  given to, and is dialled by the names the certificate carries;
* every PostgreSQL server in the compose file starts through postgres/tls-start.sh, and the
  client authentication file answers TCP only over TLS;
* every other service on a network with such a server is listed here with how it verifies
  the server, and does. A new service on one of those networks fails until it is listed;
* every Neo4j server in the compose file answers bolt only over TLS, with HTTP and HTTPS
  off, and its clients are held the same way: listed, verifying against the project CA, and
  no tracked source dials one of these servers in plaintext or accepting any certificate;
* the inference server (llama-cpp) is started by a launcher that has no plaintext start,
  with OpenSSL defaults that leave TLS 1.3 only, and everything on its network is listed
  with how it verifies the server, and does. No tracked source names it in an http:// URL.

The behaviour itself (a plaintext connection refused, another CA refused, a wrong name
refused) is exercised against servers started the same way: PostgreSQL by
scripts/ticket-contract.sh, Neo4j by `bash scripts/test.sh congress`
(congress/sync/tests/test_graph_tls.py). For llama-cpp, the healthcheck and the gateway
are each exercised against real TLS servers by unit tests their image builds run (the
launcher's, and the tests of broker-authn/src/tls.rs), and the server itself and
Prometheus by scripts/llama-tls-check.sh.

Explicit invocation; the compose file is parsed by the Conftest image, as the container
policy does.
"""

import importlib.util
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "container_policy", ROOT / "scripts/container-policy.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

ISSUER = "tls-issuer"
CA = "/certs/ca.crt"
START = ["/bin/bash", "/pgconf/tls-start.sh"]

# How each service that shares a network with a PostgreSQL server verifies it. A service that
# is not a client says why. Anything on those networks that is missing here fails the suite.
CLIENTS = {
    "tickets-backup": ("libpq-env", "tickets-db"),
    "congress-backup": ("libpq-env", "congress-db"),
    "congress-sync": ("url", "congress-db", "CONGRESS_DB_URL"),
    "data-broker": ("rust", "tickets-db"),
    "discord-bot": ("psycopg", "congress-db"),
    "congress-graph": ("not-a-client", "the Neo4j server; it opens no PostgreSQL connection"),
}
WEAKER = r"(?:disable|allow|prefer|require|verify-ca)"

# The same for the Neo4j servers: every service that shares a network with one, and how it
# verifies it. "env": the URL and the CA are in the service's environment and the code path
# is congress_sync.graph.connect. "bot": the URLs are in discord-bot/config.yaml and the
# code path is app/bolt.py.
BOLT_CLIENTS = {
    "congress-sync": ("env", "congress-graph", "CONGRESS_GRAPH_URL", "CONGRESS_GRAPH_CA"),
    "discord-bot": (
        "bot",
        {"congress-graph": "congress_graph_url", "offshore-graph": "offshore_graph_url"},
    ),
    "congress-db": ("not-a-client", "the PostgreSQL server; it opens no bolt connection"),
    "congress-backup": ("not-a-client", "pg_dump of congress-db; it opens no bolt connection"),
}
# What makes a Neo4j server answer bolt only over TLS 1.3 with the issuer's certificate, and
# nothing over HTTP. Environment of the start, so it holds for any data directory.
BOLT_SERVER = {
    "NEO4J_server_bolt_tls__level": "REQUIRED",
    "NEO4J_dbms_ssl_policy_bolt_enabled": "true",
    "NEO4J_dbms_ssl_policy_bolt_base__directory": "/tls",
    "NEO4J_dbms_ssl_policy_bolt_private__key": "key.pem",
    "NEO4J_dbms_ssl_policy_bolt_public__certificate": "cert.pem",
    "NEO4J_dbms_ssl_policy_bolt_client__auth": "NONE",
    "NEO4J_dbms_ssl_policy_bolt_tls__versions": "TLSv1.3",
    "NEO4J_server_http_enabled": "false",
    "NEO4J_server_https_enabled": "false",
}
HEALTHCHECK = ["CMD", "bash", "/neo4jconf/healthcheck.sh"]

# The inference server and everything that shares its network. "gateway": the broker's
# inference gateway (broker-authn/src/inference.rs), the only place the server's API key is
# sent with a completion. "prometheus": the scrape job named by the second element.
INFERENCE = "llama-cpp"
INFERENCE_CLIENTS = {
    "data-broker": ("gateway",),
    "prometheus": ("prometheus", "llama-cpp"),
}
GATEWAY = "broker-authn/src/inference.rs"
# The one way the Rust services build a client for a server under the project CA.
RUST_CLIENT = "broker-authn/src/tls.rs"
LAUNCHER = "llama-cpp/launch/src/main.rs"

# The control plane: one process, one certificate, several listeners (control-plane/src/main.rs).
# A listener is converted together with every client it has, so the ports are listed by
# what they speak. None is plaintext since the last part of stage 4 (docs/encryption.md).
CONTROL_PLANE = "data-broker"
CONTROL_PLANE_TLS = {"8120", "8113", "8100", "8110"}
CONTROL_PLANE_PLAINTEXT = set()
# Services whose own process dials its listeners on loopback, so the certificate names
# localhost and 127.0.0.1: the control plane's broker asks the provisioner beside it.
LOOPBACK_CLIENTS = {CONTROL_PLANE}
# The provisioner (:8120) is dialled as rag-provisioner. Everything that dials it, and how:
# "env": the URL is in the service's environment and the request is made in the named file
# through beepboop_security.project_tls; "nginx": the proxy block in the named file;
# "prometheus": the scrape jobs named; "self": the broker in the same process, on loopback.
PROVISIONER = "rag-provisioner:8120"
PROVISIONER_CLIENTS = {
    "docling-ingest": ("env", "INGEST_PROVISIONER_URL", "docling/app/tenancy.py"),
    "nginx": ("nginx", "nginx/dashboards.conf"),
    "prometheus": ("prometheus", ["qdrant", "control-plane"]),
    CONTROL_PLANE: ("self", "GRAPH_RESOLVER_URL", "https://127.0.0.1:8120/internal/graphs"),
}
# The broker (:8113) and the data-science API (:8100) are dialled as data-broker, by the bot
# and by docling. The bot's addresses are in discord-bot/config.yaml; each module listed
# builds a client for one of them and must give it `project_tls.verify(<that address>)`.
BROKER_SETTINGS = {
    "model_base_url": "https://data-broker:8113/v1",
    "graph_provisioner_url": "https://data-broker:8113",
    "graph_broker_url": "https://data-broker:8113",
    "ds_kernel_url": "https://data-broker:8100",
}
BROKER_CLIENT_MODULES = {
    "discord-bot/app/inference_auth.py": ["model_base_url"],
    "discord-bot/app/agent.py": ["model_base_url"],
    "discord-bot/app/__main__.py": ["model_base_url"],
    "discord-bot/app/graph.py": ["graph_broker_url"],
    "discord-bot/app/graph_provisioning.py": ["graph_provisioner_url"],
    "discord-bot/app/resources.py": ["graph_provisioner_url"],
    "discord-bot/app/ticket_client.py": ["graph_provisioner_url"],
    "discord-bot/app/tools.py": ["ds_kernel_url"],
    "discord-bot/app/metrics.py": ["ds_kernel_url"],
    "discord-bot/app/bot.py": ["ds_kernel_url"],
}
# The identity service (:8110) is dialled as discord-link. Every compose service that dials
# it, and where the published CA is mounted for it. The Python ones go through
# beepboop_security.workload (ISSUER_URL) or, in the bot, settings.link_url.
IDENTITY = "https://discord-link:8110"
IDENTITY_CLIENTS = {
    "discord-bot": "/certs",
    "docling-ingest": "/certs",
    "rag-mcp": "/certs",
    "grafana": "/certs",
    "nginx": "/etc/nginx/ca",
}
# Tracked files that may still spell the plaintext address, and why.
IDENTITY_PLAINTEXT_ALLOWED = {
    # The configuration check of the standalone broker binary, which the control plane's
    # image does not ship: it accepts this one legacy value or an https:// authority.
    "broker-authn/src/production.rs",
    # The fixture of a Semgrep rule: the URL is what the rule must match.
    "security/semgrep/project/python/httpx-url-not-fixed.py",
}


def compose():
    return policy.parse(ROOT / "docker-compose.yml", "yaml")


def leaves():
    rows = {}
    for line in (ROOT / "tls-issuer/leaves.conf").read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            name, gid, sans = line.split()
            rows[name] = (gid, sans.split(","))
    return rows


def mounts(spec_):
    return [policy.mount(v, ROOT) for v in spec_.get("volumes", [])]


def environment(spec_):
    env = spec_.get("environment") or {}
    if isinstance(env, list):
        env = dict(item.partition("=")[::2] for item in env)
    return {k: str(v) for k, v in env.items()}


def names_of(service, spec_):
    names = {service, spec_.get("container_name"), spec_.get("hostname")}
    addresses = set()
    nets = spec_.get("networks") or {}
    for net in nets.values() if isinstance(nets, dict) else []:
        names.update((net or {}).get("aliases") or [])
        if (net or {}).get("ipv4_address"):
            addresses.add(net["ipv4_address"])
    return names - {None}, addresses


def is_postgres(spec_):
    return str(spec_.get("image", "")).startswith("postgres:")


def is_neo4j(spec_):
    return str(spec_.get("image", "")).startswith("neo4j:")


def tracked(*patterns):
    return subprocess.check_output(["git", "ls-files", *patterns], cwd=ROOT, text=True).splitlines()


class Issuer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]
        cls.volumes = compose().get("volumes") or {}
        cls.leaves = leaves()

    def test_the_issuer_has_no_network_and_is_the_only_holder_of_the_ca_key(self):
        issuer = self.services[ISSUER]
        self.assertEqual(issuer.get("network_mode"), "none")
        self.assertFalse(issuer.get("networks"))
        self.assertFalse(issuer.get("ports"))
        holders = [
            name
            for name, spec_ in self.services.items()
            if any(m["source"] == "qdrant-tls" for m in mounts(spec_))
        ]
        self.assertEqual(holders, [ISSUER])

    def test_every_certificate_has_its_volume_its_service_and_its_group(self):
        issuer = self.services[ISSUER]
        groups = {str(issuer["user"]).split(":")[1], *map(str, issuer.get("group_add") or [])}
        written = {m["target"]: m for m in mounts(issuer)}
        for name, (gid, _) in self.leaves.items():
            with self.subTest(leaf=name):
                self.assertIn(name, self.services, "leaves.conf names a service compose lacks")
                self.assertIn(f"tls-{name}", self.volumes)
                target = written.get(f"/leaf/{name}")
                self.assertIsNotNone(target, "the issuer does not mount this certificate's volume")
                self.assertEqual((target["source"], target["read_only"]), (f"tls-{name}", False))
                self.assertIn(gid, groups, "the issuer cannot give the key to this group")
                served = self.services[name]
                self.assertEqual(str(served["user"]).split(":")[1], gid)
                self.assertTrue(
                    any(m["source"] == f"tls-{name}" and m["read_only"] for m in mounts(served))
                )
                self.assertEqual(
                    (served.get("depends_on") or {}).get(ISSUER, {}).get("condition"),
                    "service_completed_successfully",
                )

    def test_every_certificate_volume_is_in_the_list(self):
        declared = {v.removeprefix("tls-") for v in self.volumes if v.startswith("tls-")}
        self.assertEqual(declared, set(self.leaves))

    def test_a_certificate_carries_only_names_its_service_answers_to(self):
        for name, (_, sans) in self.leaves.items():
            known, addresses = names_of(name, self.services[name])
            # A port published on the host's loopback is dialled as localhost, and so is a
            # listener by its own process (LOOPBACK_CLIENTS).
            published = self.services[name].get("ports") or []
            if name in LOOPBACK_CLIENTS or any(str(p).startswith("127.0.0.1:") for p in published):
                known |= {"localhost"}
                addresses |= {"127.0.0.1"}
            for san in sans:
                with self.subTest(leaf=name, san=san):
                    self.assertIn(san, addresses if re.fullmatch(r"[0-9.]+", san) else known)
            self.assertIn(name, sans, "clients dial the service by its compose name")


class PostgresServers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]
        cls.servers = {
            name: spec_
            for name, spec_ in cls.services.items()
            if is_postgres(spec_) and name not in CLIENTS
        }

    def test_there_are_servers_to_check(self):
        self.assertEqual(set(self.servers), {"tickets-db", "congress-db"})

    def test_every_server_starts_through_the_tls_entrypoint(self):
        for name, spec_ in self.servers.items():
            with self.subTest(server=name):
                self.assertEqual(spec_.get("entrypoint"), START)
                command = spec_.get("command") or []
                self.assertEqual(command[:1], ["postgres"])
                # The entrypoint's settings come last and win; the command must not try.
                self.assertFalse(
                    [a for a in command if re.match(r"(ssl|hba_file|listen_addresses)\b", str(a))]
                )
                found = {(m["source"], m["target"], m["read_only"]) for m in mounts(spec_)}
                self.assertIn(("./postgres", "/pgconf", True), found)
                self.assertIn((f"tls-{name}", "/tls", True), found)
                self.assertTrue(
                    any(str(t).startswith("/run/pgtls:") for t in spec_.get("tmpfs") or [])
                )
                self.assertIn(name, leaves())
                self.assertFalse(spec_.get("ports"), "a store is reached on its network only")

    def test_the_entrypoint_turns_tls_on_and_names_the_authentication_file(self):
        script = (ROOT / "postgres/tls-start.sh").read_text()
        for setting in (
            "-c ssl=on",
            "-c ssl_min_protocol_version=TLSv1.3",
            "-c hba_file=/pgconf/pg_hba.conf",
        ):
            self.assertIn(setting, script)

    def test_tcp_is_answered_only_over_tls_and_with_a_password(self):
        rules = [
            line.split()
            for line in (ROOT / "postgres/pg_hba.conf").read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertTrue(any(rule[0] == "hostssl" for rule in rules))
        for rule in rules:
            with self.subTest(rule=" ".join(rule)):
                self.assertIn(rule[0], ("local", "hostssl"))
                if rule[0] == "hostssl":
                    self.assertEqual(rule[-1], "scram-sha-256")


class Clients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]

    def networks_with_a_server(self):
        return {
            net: name
            for name, spec_ in self.services.items()
            if is_postgres(spec_) and name not in CLIENTS
            for net in policy.networks(spec_)
        }

    def test_everything_beside_a_server_is_accounted_for(self):
        beside = self.networks_with_a_server()
        self.assertTrue(beside)
        reviewed = policy.inputs()["network_members"]
        for net, server in beside.items():
            self.assertIn(f"docker-compose.yml:{net}", reviewed, "CP022 must guard this network")
            for name, spec_ in self.services.items():
                if name != server and net in policy.networks(spec_):
                    with self.subTest(network=net, service=name):
                        self.assertIn(
                            name, CLIENTS, "say in CLIENTS how this service verifies the server"
                        )

    def test_every_client_verifies_the_server_against_the_project_ca(self):
        for name, (kind, *rest) in CLIENTS.items():
            if kind == "not-a-client":
                continue
            spec_ = self.services[name]
            env = environment(spec_)
            with self.subTest(client=name, kind=kind):
                self.assertTrue(
                    any(
                        m["source"] == "ca-pub" and m["target"] == "/certs" and m["read_only"]
                        for m in mounts(spec_)
                    ),
                    "the client needs the published CA, read-only, at /certs",
                )
                if kind == "libpq-env":
                    self.assertEqual(env.get("PGSSLMODE"), "verify-full")
                    self.assertEqual(env.get("PGSSLROOTCERT"), CA)
                elif kind == "url":
                    url = env[rest[1]]
                    self.assertRegex(url, rf"@{re.escape(rest[0])}[:/]")
                    # The password placeholder holds a "?" of its own: the query is after the last one.
                    query = dict(p.split("=", 1) for p in url.rsplit("?", 1)[1].split("&"))
                    self.assertEqual(query.get("sslmode"), "verify-full")
                    self.assertEqual(query.get("sslrootcert"), CA)
                elif kind == "rust":
                    # Everything before the unit tests: the one place the store connects.
                    source = (ROOT / "control-plane/src/ticket/pg.rs").read_text()
                    source = source.split("#[cfg(test)]")[0]
                    self.assertNotIn("NoTls", source)
                    self.assertIn(".ssl_mode(SslMode::Require)", source)
                    self.assertIn("MakeRustlsConnect", source)
                    self.assertNotIn("dangerous()", source)
                elif kind == "psycopg":
                    source = (ROOT / "discord-bot/app/congress_store.py").read_text()
                    self.assertIn('sslmode="verify-full"', source)
                    self.assertIn("sslrootcert=settings.congress_db_ca", source)
                else:
                    self.fail(f"unknown kind {kind}")

    def test_no_tracked_source_asks_libpq_for_less_than_verify_full(self):
        files = tracked("*.py", "*.sh", "*.rs", "*.yml", "*.yaml", "*.toml")
        weaker = re.compile(rf"(?:sslmode|PGSSLMODE)\W{{1,4}}{WEAKER}\b")
        # The refusals themselves: tests that try a weaker mode and expect to be turned away.
        allowed = {
            "tests/cross/tls_test.py",
            "congress/sync/tests/test_connection.py",
            "control-plane/tests/ticket_contract.rs",
        }
        for name in files:
            if name in allowed or name.startswith("security/semgrep/community/"):
                continue
            path = ROOT / name
            if not path.is_file():
                continue
            for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                with self.subTest(file=name, line=number):
                    self.assertIsNone(weaker.search(line), line.strip()[:120])


class Neo4jServers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]
        cls.servers = {name: spec_ for name, spec_ in cls.services.items() if is_neo4j(spec_)}

    def test_there_are_servers_to_check(self):
        self.assertEqual(set(self.servers), {"congress-graph", "offshore-graph"})

    def test_every_server_answers_bolt_only_over_tls_and_nothing_over_http(self):
        for name, spec_ in self.servers.items():
            env = environment(spec_)
            for key, value in BOLT_SERVER.items():
                with self.subTest(server=name, setting=key):
                    self.assertEqual(env.get(key), value)
            with self.subTest(server=name):
                # Nothing else in the environment may speak for bolt, TLS or the HTTP ports.
                others = [
                    k
                    for k in env
                    if re.match(r"NEO4J_(server_bolt|server_https?|dbms_ssl)_", k)
                    and k not in BOLT_SERVER
                ]
                self.assertEqual(others, [])
                self.assertFalse(spec_.get("ports"), "a graph is reached on its network only")
                self.assertFalse(spec_.get("entrypoint"), "the image's own entrypoint")
                self.assertFalse(spec_.get("command"))

    def test_every_server_has_its_certificate_the_ca_and_the_helpers(self):
        rows = leaves()
        for name, spec_ in self.servers.items():
            with self.subTest(server=name):
                found = {(m["source"], m["target"], m["read_only"]) for m in mounts(spec_)}
                self.assertIn((f"tls-{name}", "/tls", True), found)
                self.assertIn(("ca-pub", "/certs", True), found)
                self.assertIn(("./neo4j", "/neo4jconf", True), found)
                self.assertIn(name, rows)
                self.assertEqual(rows[name][0], str(spec_["user"]).split(":")[1])
                # The healthcheck and cypher.sh dial the container's own name, and verify it.
                self.assertEqual(spec_.get("hostname"), name)
                self.assertIn(name, rows[name][1])
                self.assertEqual((spec_.get("healthcheck") or {}).get("test"), HEALTHCHECK)

    def test_the_healthcheck_verifies_the_certificate_and_the_name(self):
        script = (ROOT / "neo4j/healthcheck.sh").read_text()
        for part in (
            "-tls1_3",
            f"-CAfile {CA}",
            '-verify_hostname "$(hostname)"',
            "-verify_return_error",
        ):
            self.assertIn(part, script)

    def test_the_operator_shell_verifies_the_certificate_and_the_name(self):
        script = (ROOT / "neo4j/cypher.sh").read_text()
        self.assertIn(f"ca={CA}", script)
        self.assertIn('-a "bolt+s://$(hostname):7687"', script)
        # One keystore, holding the project CA, replaces Java's own trusted authorities.
        self.assertEqual(script.count("-importcert"), 1)
        self.assertIn('-file "$ca"', script)
        self.assertIn("-Djavax.net.ssl.trustStore=$work/ca.p12", script)
        self.assertNotRegex(script, r"(?:bolt|neo4j)(?:\+ssc)?://")
        loader = (ROOT / "offshore-leaks/load.sh").read_text()
        self.assertIn("docker exec -i offshore-graph bash /neo4jconf/cypher.sh", loader)
        self.assertNotIn("cypher-shell -a", loader)


class Neo4jClients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]

    def networks_with_a_server(self):
        return {
            net: name
            for name, spec_ in self.services.items()
            if is_neo4j(spec_)
            for net in policy.networks(spec_)
        }

    def clients_of(self, server):
        for name, (kind, *rest) in BOLT_CLIENTS.items():
            if kind == "env" and rest[0] == server:
                yield name
            if kind == "bot" and server in rest[0]:
                yield name

    def test_everything_beside_a_server_is_accounted_for(self):
        beside = self.networks_with_a_server()
        self.assertEqual(set(beside), {"congress-net", "offshore-net"})
        reviewed = policy.inputs()["network_members"]
        for net, server in beside.items():
            self.assertIn(f"docker-compose.yml:{net}", reviewed, "CP022 must guard this network")
            for name, spec_ in self.services.items():
                if name != server and net in policy.networks(spec_):
                    with self.subTest(network=net, service=name):
                        self.assertIn(
                            name, BOLT_CLIENTS, "say in BOLT_CLIENTS how this service verifies"
                        )
                        if BOLT_CLIENTS[name][0] != "not-a-client":
                            self.assertIn(name, set(self.clients_of(server)))

    def test_every_client_verifies_the_server_against_the_project_ca(self):
        for name, (kind, *rest) in BOLT_CLIENTS.items():
            if kind == "not-a-client":
                continue
            spec_ = self.services[name]
            env = environment(spec_)
            with self.subTest(client=name, kind=kind):
                self.assertTrue(
                    any(
                        m["source"] == "ca-pub" and m["target"] == "/certs" and m["read_only"]
                        for m in mounts(spec_)
                    ),
                    "the client needs the published CA, read-only, at /certs",
                )
                if kind == "env":
                    server, url, ca = rest
                    self.assertEqual(env.get(url), f"bolt+s://{server}:7687")
                    self.assertEqual(env.get(ca), CA)
                    main = (ROOT / "congress/sync/congress_sync/__main__.py").read_text()
                    self.assertIn("graph.connect(", main)
                    self.assertIn(f'os.environ["{url}"]', main)
                    self.assertIn(f'os.environ.get("{ca}", "{CA}")', main)
                elif kind == "bot":
                    config = (ROOT / "discord-bot/config.yaml").read_text().splitlines()
                    for server, setting in rest[0].items():
                        self.assertIn(f"{setting}: bolt+s://{server}:7687", config)
                        # No environment variable replaces the reviewed URL or the CA.
                        self.assertNotIn(f"DISCORD_{setting.upper()}", env)
                    self.assertNotIn("DISCORD_BOLT_CA", env)
                    settings = (ROOT / "discord-bot/app/config.py").read_text()
                    self.assertIn(f'bolt_ca: str = "{CA}"', settings)
                else:
                    self.fail(f"unknown kind {kind}")

    def test_the_one_place_each_image_makes_a_driver_verifies(self):
        """A custom CA goes to the driver beside a plain scheme, so the helpers translate a
        `+s` URL; what they hand over must be encryption with that CA and nothing else."""
        helpers = {
            "discord-bot/app/bolt.py": "settings.bolt_ca",
            "congress/sync/congress_sync/graph.py": "ca",
        }
        for path, ca in helpers.items():
            source = (ROOT / path).read_text()
            with self.subTest(helper=path):
                self.assertIn('VERIFIED_SCHEMES = {"bolt+s": "bolt", "neo4j+s": "neo4j"}', source)
                self.assertIn("if scheme not in VERIFIED_SCHEMES or not rest:", source)
                self.assertEqual(source.count("GraphDatabase.driver("), 1)
                self.assertIn("encrypted=True,", source)
                self.assertIn(f"trusted_certificates=neo4j.TrustCustomCAs({ca}),", source)
                for weaker in ("TrustAll", "TrustSystemCAs", "ssl_context", "encrypted=False"):
                    self.assertNotIn(weaker, source)
        # Nothing else in either image makes a driver of its own.
        for name in tracked("discord-bot/app/*.py", "congress/sync/congress_sync/*.py"):
            if name in helpers:
                continue
            with self.subTest(file=name):
                self.assertNotIn("GraphDatabase.driver(", (ROOT / name).read_text())

    def test_no_tracked_source_dials_a_graph_without_verifying_it(self):
        servers = "|".join(
            re.escape(name) for name, spec_ in self.services.items() if is_neo4j(spec_)
        )
        weaker = re.compile(rf"(?:bolt|neo4j)(?:\+ssc)?://(?:{servers})\b")
        # The refusals themselves: tests that try a weaker scheme and expect to be turned away.
        allowed = {
            "tests/cross/tls_test.py",
            "congress/sync/tests/test_graph_tls.py",
            "discord-bot/tests/boot/graph_tls_test.py",
        }
        for name in tracked("*.py", "*.sh", "*.rs", "*.yml", "*.yaml", "*.toml", "*.md"):
            if name in allowed or name.startswith("security/semgrep/community/"):
                continue
            path = ROOT / name
            if not path.is_file():
                continue
            for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                with self.subTest(file=name, line=number):
                    self.assertIsNone(weaker.search(line), line.strip()[:120])


class InferenceServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = compose()["services"][INFERENCE]
        cls.launcher = (ROOT / LAUNCHER).read_text().split("#[cfg(test)]")[0]

    def test_the_service_starts_through_the_launcher_with_its_certificate_and_the_ca(self):
        spec_ = self.spec
        found = {(m["source"], m["target"], m["read_only"]) for m in mounts(spec_)}
        self.assertIn((f"tls-{INFERENCE}", "/tls", True), found)
        self.assertIn(("ca-pub", "/certs", True), found)
        self.assertIn(INFERENCE, leaves())
        self.assertIn(INFERENCE, leaves()[INFERENCE][1])
        self.assertFalse(spec_.get("ports"), "inference is reached on its network only")
        # The image's own entrypoint (/launch run) and healthcheck (/launch health).
        self.assertFalse(spec_.get("entrypoint"))
        self.assertFalse(spec_.get("command"))
        self.assertEqual((spec_.get("healthcheck") or {}).get("test"), ["CMD", "/launch", "health"])
        dockerfile = (ROOT / "llama-cpp/Dockerfile").read_text()
        self.assertIn('ENTRYPOINT ["/launch", "run"]', dockerfile)
        # Nothing in the environment speaks for TLS: llama-server reads LLAMA_ARG_* itself.
        others = [k for k in environment(spec_) if re.match(r"LLAMA_ARG_SSL|OPENSSL|SSL_", k)]
        self.assertEqual(others, [])

    def test_the_launcher_has_no_plaintext_start(self):
        source = self.launcher
        for part in (
            'const CERTIFICATE: &str = "/tls/cert.pem";',
            'const KEY: &str = "/tls/key.pem";',
            'const OPENSSL_CONF: &str = "/etc/llama/openssl.cnf";',
            "for path in [CERTIFICATE, KEY, OPENSSL_CONF] {",
            '"--ssl-cert-file".into(),\n        CERTIFICATE.into(),',
            '"--ssl-key-file".into(),\n        KEY.into(),',
            '.env("OPENSSL_CONF", OPENSSL_CONF)',
        ):
            with self.subTest(part=part):
                self.assertIn(part, source)
        # The arguments are one list, built unconditionally: no branch leaves the pair out.
        arguments = source.split("let mut args: Vec<String> = vec![")[1].split("];")[0]
        self.assertNotRegex(arguments, r"\bif\b")
        self.assertEqual(source.count('Command::new("/app/llama-server")'), 1)

    def test_openssl_is_left_with_tls_1_3_only(self):
        settings = (ROOT / "llama-cpp/openssl.cnf").read_text()
        active = [
            line.strip()
            for line in settings.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertEqual(
            active,
            [
                "openssl_conf = init",
                "[init]",
                "ssl_conf = ssl",
                "[ssl]",
                "system_default = server",
                "[server]",
                "Protocol = -ALL,TLSv1.3",
            ],
        )
        dockerfile = (ROOT / "llama-cpp/Dockerfile").read_text()
        self.assertIn("COPY openssl.cnf /etc/llama/openssl.cnf", dockerfile)

    def test_the_healthcheck_verifies_the_certificate_and_the_name(self):
        source = self.launcher
        self.assertIn(f'const CA: &str = "{CA}";', source)
        self.assertIn(f'const NAME: &str = "{INFERENCE}";', source)
        self.assertIn("probe(addr, NAME, Path::new(CA))", source)
        self.assertIn(".with_protocol_versions(&[&rustls::version::TLS13])", source)
        self.assertIn(".with_root_certificates(roots)", source)
        self.assertNotIn("dangerous()", source)
        # The TLS library is built without TLS 1.2 and without the platform's authorities.
        manifest = (ROOT / "llama-cpp/launch/Cargo.toml").read_text()
        self.assertIn(
            'rustls = { version = "=0.23.46", default-features = false, '
            'features = ["ring", "std"] }',
            manifest,
        )
        # The image build runs the tests that try each refusal.
        dockerfile = (ROOT / "llama-cpp/Dockerfile").read_text()
        self.assertIn("&& cargo test --release --locked", dockerfile)


class InferenceClients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]

    def test_everything_beside_the_server_is_accounted_for(self):
        nets = policy.networks(self.services[INFERENCE])
        self.assertEqual(set(nets), {"llm-net"})
        reviewed = policy.inputs()["network_members"]
        for net in nets:
            self.assertIn(f"docker-compose.yml:{net}", reviewed, "CP022 must guard this network")
            for name, spec_ in self.services.items():
                if name != INFERENCE and net in policy.networks(spec_):
                    with self.subTest(network=net, service=name):
                        self.assertIn(
                            name, INFERENCE_CLIENTS, "say in INFERENCE_CLIENTS how it verifies"
                        )

    def test_every_client_has_the_published_ca(self):
        for name in INFERENCE_CLIENTS:
            with self.subTest(client=name):
                self.assertTrue(
                    any(
                        m["source"] == "ca-pub" and m["target"] == "/certs" and m["read_only"]
                        for m in mounts(self.services[name])
                    ),
                    "the client needs the published CA, read-only, at /certs",
                )

    def test_the_gateway_asks_the_identity_service_over_loopback(self):
        # The identity service is a listener of the gateway's own process, so it is asked on
        # loopback, over TLS like any other client. That holds while the binary that serves
        # the gateway is the one that binds the listener, on every address, loopback
        # included, and the certificate names that address (LOOPBACK_CLIENTS).
        source = (ROOT / GATEWAY).read_text().split("#[cfg(test)]")[0]
        self.assertIn('const IDENTITY: &str = "https://127.0.0.1:8110";', source)
        self.assertEqual(re.findall(r'http://[^"\s]*', source), [])
        main = (ROOT / "control-plane/src/main.rs").read_text()
        self.assertIn('tls::Listener::bind("0.0.0.0:8110", tls()?)', main)
        self.assertIn("broker_authn::managed_graph::application()", main)
        self.assertIn(
            ".merge(crate::inference::router()?)",
            (ROOT / GATEWAY).with_name("managed_graph.rs").read_text(),
        )

    def test_the_gateway_reaches_the_server_only_through_its_verifying_client(self):
        source = (ROOT / GATEWAY).read_text().split("#[cfg(test)]")[0]
        self.assertIn(f'const BACKEND: &str = "https://{INFERENCE}:8000";', source)
        client = (ROOT / RUST_CLIENT).read_text().split("#[cfg(test)]")[0]
        for part in (
            f'pub const CA: &str = "{CA}";',
            ".https_only(true)",
            ".min_tls_version(reqwest::tls::Version::TLS_1_3)",
            ".tls_built_in_root_certs(false)",
            "builder = builder.add_root_certificate(authority);",
        ):
            with self.subTest(part=part):
                self.assertIn(part, client)
        self.assertNotIn("danger_accept_invalid", source + client)
        # The server is named once, in BACKEND, and both uses of BACKEND go out through a
        # client `tls::client` builds, the only kind this file makes: the completion and the
        # readiness probe.
        self.assertEqual(source.count(INFERENCE), 1)
        self.assertEqual(source.count("{BACKEND}"), 2)
        self.assertRegex(
            source, r'\.client\s*\.post\(format!\("\{BACKEND\}/v1/chat/completions"\)\)'
        )
        self.assertIn('format!("{BACKEND}/health"),', source)
        self.assertNotIn("reqwest::Client::builder()", source)
        self.assertEqual(source.count("tls::client(Path::new(tls::CA))"), 2)
        # The control plane's image build runs the tests that try each refusal.
        dockerfile = (ROOT / "control-plane/Dockerfile").read_text()
        self.assertIn(
            "cargo test --manifest-path ../broker-authn/Cargo.toml --offline --locked",
            dockerfile,
        )

    def test_prometheus_scrapes_over_verified_tls(self):
        config = policy.parse(ROOT / "monitoring/prometheus/prometheus.yml", "yaml")
        hosts = set(leaves()[INFERENCE][1])
        jobs = [
            job
            for job in config["scrape_configs"]
            for group in job.get("static_configs") or []
            for target in group.get("targets") or []
            if target.rsplit(":", 1)[0] in hosts
        ]
        self.assertEqual([job["job_name"] for job in jobs], [INFERENCE_CLIENTS["prometheus"][1]])
        for job in jobs:
            self.assertEqual(job.get("scheme"), "https")
            # No server_name: the name verified is the one dialled.
            self.assertEqual(job.get("tls_config"), {"ca_file": CA, "min_version": "TLS13"})

    def test_no_tracked_source_dials_the_server_in_plaintext(self):
        weaker = re.compile(rf"http://{re.escape(INFERENCE)}\b")
        for name in tracked("*.py", "*.sh", "*.rs", "*.yml", "*.yaml", "*.toml", "*.md", "*.json"):
            if name == "tests/cross/tls_test.py" or name.startswith("security/semgrep/community/"):
                continue
            path = ROOT / name
            if not path.is_file():
                continue
            for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                with self.subTest(file=name, line=number):
                    self.assertIsNone(weaker.search(line), line.strip()[:120])


class ControlPlaneListeners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]
        cls.main = (ROOT / "control-plane/src/main.rs").read_text()
        cls.listener = (ROOT / "control-plane/src/tls.rs").read_text().split("#[cfg(test)]")[0]

    def test_every_listener_is_accounted_for(self):
        bound = re.findall(r'bind\("0\.0\.0\.0:(\d+)"', self.main)
        self.assertEqual(sorted(bound), sorted(CONTROL_PLANE_TLS | CONTROL_PLANE_PLAINTEXT))

    def test_a_converted_listener_has_no_plaintext_side(self):
        for port in CONTROL_PLANE_TLS:
            with self.subTest(port=port):
                self.assertIn(f'tls::Listener::bind("0.0.0.0:{port}", tls()?)', self.main)
                self.assertNotIn(f'TcpListener::bind("0.0.0.0:{port}")', self.main)
        for port in CONTROL_PLANE_PLAINTEXT:
            with self.subTest(port=port):
                self.assertIn(f'TcpListener::bind("0.0.0.0:{port}")', self.main)

    def test_the_listener_speaks_tls_1_3_with_the_issued_certificate(self):
        for part in (
            'pub const CERTIFICATE: &str = "/tls/cert.pem";',
            'pub const KEY: &str = "/tls/key.pem";',
            ".with_protocol_versions(&[&rustls::version::TLS13])?",
            ".with_no_client_auth()",
        ):
            with self.subTest(part=part):
                self.assertIn(part, self.listener)
        targets = {m["target"]: m for m in mounts(self.services[CONTROL_PLANE])}
        self.assertEqual(targets["/tls"]["source"], f"tls-{CONTROL_PLANE}")
        self.assertTrue(targets["/tls"]["read_only"])
        # The image build runs the tests that try each refusal against the listener.
        self.assertIn(
            "cargo test --all-features --offline --locked",
            (ROOT / "control-plane/Dockerfile").read_text(),
        )


class ProvisionerClients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]
        cls.host = PROVISIONER.split(":")[0]

    def test_the_name_dialled_is_on_the_certificate(self):
        self.assertIn(self.host, leaves()[CONTROL_PLANE][1])
        self.assertIn(self.host, names_of(CONTROL_PLANE, self.services[CONTROL_PLANE])[0])

    def test_every_environment_that_names_the_provisioner_is_a_known_client(self):
        naming = {
            name
            for name, spec_ in self.services.items()
            if any(
                ":8120" in v and "provisioner" in k.lower() for k, v in environment(spec_).items()
            )
            or environment(spec_).get("GRAPH_RESOLVER_URL")
        }
        expected = {n for n, how in PROVISIONER_CLIENTS.items() if how[0] in ("env", "self")}
        self.assertEqual(naming, expected)

    def test_every_client_verifies_the_provisioner_against_the_project_ca(self):
        for name, how in PROVISIONER_CLIENTS.items():
            with self.subTest(client=name):
                env = environment(self.services[name])
                if how[0] == "env":
                    self.assertEqual(env[how[1]], f"https://{PROVISIONER}")
                    source = (ROOT / how[2]).read_text()
                    self.assertIn("verify=project_tls.context()", source)
                    self.assertTrue(
                        any(
                            m["target"] == "/certs" and m["source"] == "ca-pub" and m["read_only"]
                            for m in mounts(self.services[name])
                        )
                    )
                elif how[0] == "self":
                    self.assertEqual(env[how[1]], how[2])
                    broker = (ROOT / "broker-authn/src/managed_graph.rs").read_text()
                    self.assertIn(f'"{how[2]}"', broker)
                    self.assertIn(
                        "crate::tls::client(std::path::Path::new(crate::tls::CA))?", broker
                    )
                elif how[0] == "nginx":
                    block = (ROOT / how[1]).read_text().split(f"https://{PROVISIONER};")[1]
                    block = block.split("}")[0]
                    for line in (
                        "proxy_ssl_verify on;",
                        "proxy_ssl_trusted_certificate /etc/nginx/ca/ca.crt;",
                        f"proxy_ssl_name {self.host};",
                        "proxy_ssl_protocols TLSv1.3;",
                    ):
                        self.assertIn(line, block)

    def test_prometheus_scrapes_the_provisioner_over_verified_tls(self):
        config = policy.parse(ROOT / "monitoring/prometheus/prometheus.yml", "yaml")
        jobs = [
            job
            for job in config["scrape_configs"]
            for group in job.get("static_configs") or []
            if PROVISIONER in (group.get("targets") or [])
        ]
        self.assertEqual([job["job_name"] for job in jobs], PROVISIONER_CLIENTS["prometheus"][1])
        for job in jobs:
            self.assertEqual(job.get("scheme"), "https")
            self.assertEqual(job.get("tls_config"), {"ca_file": CA, "min_version": "TLS13"})

    def test_no_tracked_source_dials_the_provisioner_in_plaintext(self):
        tracked = subprocess.run(
            ["git", "grep", "-l", "-e", f"http://{self.host}", "--", ":!*.md", ":!*/tests/*"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.split()
        self.assertEqual(tracked, [])


class BrokerClients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]
        cls.config = policy.parse(ROOT / "discord-bot/config.yaml", "yaml")

    def test_the_bot_is_configured_with_https_addresses_on_the_certificate(self):
        names = leaves()[CONTROL_PLANE][1]
        for setting, url in BROKER_SETTINGS.items():
            with self.subTest(setting=setting):
                self.assertEqual(self.config[setting], url)
                self.assertIn(url.split("//")[1].split(":")[0], names)

    def test_every_module_that_reads_an_address_verifies_what_it_dials(self):
        # Every bot module that names one of the settings is listed, so a new client cannot
        # appear without a decision about how it verifies.
        reading = {}
        for path in sorted((ROOT / "discord-bot/app").glob("*.py")):
            source = path.read_text()
            used = [
                setting
                for setting in BROKER_SETTINGS
                if re.search(rf"httpx\.[A-Za-z]*Client\([^)]*settings\.{setting}", source, re.S)
                or f"project_tls.verify(settings.{setting})" in source
            ]
            if used:
                reading[str(path.relative_to(ROOT))] = used
        self.assertEqual(reading, BROKER_CLIENT_MODULES)
        for name, settings_ in BROKER_CLIENT_MODULES.items():
            for setting in settings_:
                with self.subTest(module=name, setting=setting):
                    self.assertIn(
                        f"project_tls.verify(settings.{setting})", (ROOT / name).read_text()
                    )

    def test_the_bot_offers_its_inference_credential_to_the_https_broker_only(self):
        source = (ROOT / "discord-bot/app/inference_auth.py").read_text()
        self.assertIn(f'!= "{BROKER_SETTINGS["model_base_url"]}"', source)
        self.assertIn('or request.url.scheme != "https"', source)

    def test_docling_reads_the_ticket_feed_over_verified_tls(self):
        env = environment(self.services["docling-ingest"])
        self.assertEqual(env["INGEST_TICKET_FEED_URL"], "https://data-broker:8113")
        self.assertIn(
            "verify=project_tls.verify(self.base_url)",
            (ROOT / "docling/app/ticket_index.py").read_text(),
        )

    def test_the_bot_and_docling_have_the_published_ca(self):
        for name in ("discord-bot", "docling-ingest"):
            with self.subTest(client=name):
                self.assertTrue(
                    any(
                        m["target"] == "/certs" and m["source"] == "ca-pub" and m["read_only"]
                        for m in mounts(self.services[name])
                    )
                )

    def test_the_healthcheck_verifies_both_listeners_on_loopback(self):
        main = (ROOT / "control-plane/src/main.rs").read_text()
        for url in ("https://127.0.0.1:8113/graphs-readyz", "https://127.0.0.1:8100/healthz"):
            self.assertIn(f'.get("{url}")', main)
        self.assertNotRegex(main, r"http://127\.0\.0\.1:(8113|8100)")

    def test_no_tracked_source_dials_these_listeners_in_plaintext(self):
        found = subprocess.run(
            ["git", "grep", "-l", "-E", "http://data-broker:(8113|8100)"]
            + ["--", ":!*.md", ":!*/tests/*", ":!security/capability-broker-poc/*"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.split()
        self.assertEqual(found, [])


class IdentityClients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = compose()["services"]
        cls.host = IDENTITY.split("//")[1].split(":")[0]

    def test_the_name_dialled_is_on_the_certificate(self):
        self.assertIn(self.host, leaves()[CONTROL_PLANE][1])
        self.assertIn(self.host, names_of(CONTROL_PLANE, self.services[CONTROL_PLANE])[0])

    def test_every_client_has_the_published_ca(self):
        for name, target in IDENTITY_CLIENTS.items():
            with self.subTest(client=name):
                self.assertTrue(
                    any(
                        m["target"] == target and m["source"] == "ca-pub" and m["read_only"]
                        for m in mounts(self.services[name])
                    )
                )

    def test_the_shared_client_dials_https_and_verifies(self):
        source = (ROOT / "shared/security/beepboop_security/workload.py").read_text()
        self.assertIn(f'ISSUER_URL = "{IDENTITY}"', source)
        self.assertEqual(source.count("base_url=ISSUER_URL,"), 2)
        self.assertEqual(source.count("verify=project_tls.verify(ISSUER_URL),"), 2)

    def test_the_issuer_expects_the_audience_the_clients_send(self):
        # A client assertion's audience is ISSUER_URL + path (workload.assertion); the
        # issuer compares it with these constants.
        for name, paths in (
            ("identity_workload.rs", ("/oauth/workload/token", "/oauth/workload/keys")),
            ("identity_inference.rs", ("/oauth/inference/token", "/oauth/inference/keys")),
        ):
            source = (ROOT / "control-plane/src" / name).read_text()
            for path in paths:
                with self.subTest(file=name, path=path):
                    self.assertIn(f'"{IDENTITY}{path}"', source)

    def test_the_bot_dials_https_and_verifies(self):
        self.assertIn(
            f'link_url: str = "{IDENTITY}"', (ROOT / "discord-bot/app/config.py").read_text()
        )
        for name in ("identity.py", "inference_auth.py"):
            with self.subTest(module=name):
                source = (ROOT / "discord-bot/app" / name).read_text()
                self.assertIn("base_url=settings.link_url,", source)
                self.assertIn("verify=project_tls.verify(settings.link_url),", source)
        # No other bot module builds a client for the address.
        building = sorted(
            path.name
            for path in (ROOT / "discord-bot/app").glob("*.py")
            if "base_url=settings.link_url" in path.read_text()
        )
        self.assertEqual(building, ["identity.py", "inference_auth.py"])

    def test_nginx_verifies_every_request_it_proxies_to_the_identity_service(self):
        seen = 0
        for name in ("nginx/nginx.conf", "nginx/dashboard-access.conf", "nginx/dashboards.conf"):
            text = (ROOT / name).read_text()
            self.assertNotIn(f"http://{self.host}", text)
            for block in text.split(f"{IDENTITY};")[1:]:
                seen += 1
                block = block.split("}")[0]
                for line in (
                    "proxy_ssl_verify on;",
                    "proxy_ssl_trusted_certificate /etc/nginx/ca/ca.crt;",
                    f"proxy_ssl_name {self.host};",
                    "proxy_ssl_protocols TLSv1.3;",
                ):
                    with self.subTest(file=name, line=line):
                        self.assertIn(line, block)
        self.assertEqual(seen, 3)

    def test_the_websocket_guard_reaches_its_authorizer_only_over_verified_tls(self):
        main = (ROOT / "nginx/ws-guard/src/main.rs").read_text()
        self.assertIn(
            "transport: Transport::verified(std::path::Path::new(&ca), &authorizer)?", main
        )
        self.assertIn('setting("WS_GUARD_CA", "/etc/nginx/ca/ca.crt")', main)
        guard = (ROOT / "nginx/ws-guard/src/guard.rs").read_text()
        self.assertIn(".with_protocol_versions(&[&rustls::version::TLS13])?", guard)
        # The plaintext transport is compiled into test builds only.
        self.assertRegex(guard, r"#\[cfg\(test\)\]\n\s+Plain,")
        self.assertRegex(guard, r"#\[cfg\(test\)\]\n\s+Transport::Plain =>")
        self.assertEqual(guard.count("Plain"), 2)

    def test_the_live_harness_dials_no_listener_in_plaintext(self):
        # The by-hand harness (control-plane/tests/live) is outside the path filters of the
        # other plaintext checks, which skip test directories.
        weaker = re.compile(
            r"http://(data-broker|discord-link|rag-provisioner|127\.0\.0\.1|localhost):"
            r"(8110|8113|8100|8120)"
        )
        for path in sorted((ROOT / "control-plane/tests/live").glob("*.py")):
            with self.subTest(file=path.name):
                self.assertIsNone(weaker.search(path.read_text()))

    def test_grafana_reads_the_identity_service_over_verified_tls(self):
        config = policy.parse(
            ROOT / "monitoring/grafana/provisioning/datasources/datasources.yml", "yaml"
        )
        (source,) = [d for d in config["datasources"] if d["name"] == self.host]
        self.assertEqual(source["url"], IDENTITY)
        self.assertEqual(source["jsonData"]["allowedHosts"], [IDENTITY])
        self.assertEqual(source["jsonData"]["customHealthCheckUrl"], f"{IDENTITY}/healthz")
        self.assertIs(source["jsonData"]["tlsAuthWithCACert"], True)
        self.assertEqual(source["secureJsonData"]["tlsCACert"], "$__file{/certs/ca.crt}")

    def test_no_tracked_source_dials_the_identity_service_in_plaintext(self):
        found = subprocess.run(
            ["git", "grep", "-l", "-E", rf"http://({self.host}|127\.0\.0\.1):8110"]
            + ["--", ":!*.md", ":!*/tests/*", ":!security/capability-broker-poc/*"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.split()
        self.assertEqual(set(found), IDENTITY_PLAINTEXT_ALLOWED)


if __name__ == "__main__":
    unittest.main()
