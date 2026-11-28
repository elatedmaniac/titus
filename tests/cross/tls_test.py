"""TLS between containers (docs/encryption.md), held as properties of the source.

What must stay true when someone adds a service, a client or a certificate:

* the issuer's list (tls-issuer/leaves.conf) and docker-compose.yml describe the same thing:
  each certificate has a service that waits for the issuer, runs with the group its key is
  given to, and is dialled by the names the certificate carries;
* every PostgreSQL server in the compose file starts through postgres/tls-start.sh, and the
  client authentication file answers TCP only over TLS;
* every other service on a network with such a server is listed here with how it verifies
  the server, and does. A new service on one of those networks fails until it is listed.

The behaviour itself (a plaintext connection refused, another CA refused, a wrong name
refused) is exercised against a server started the same way by scripts/ticket-contract.sh.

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
            # A port published on the host's loopback is dialled as localhost.
            if any(str(p).startswith("127.0.0.1:") for p in self.services[name].get("ports") or []):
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
        files = subprocess.check_output(
            ["git", "ls-files", "*.py", "*.sh", "*.rs", "*.yml", "*.yaml", "*.toml"],
            cwd=ROOT,
            text=True,
        ).splitlines()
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


if __name__ == "__main__":
    unittest.main()
