"""The service's graph connection verifies the server (docs/encryption.md): the URL must ask
for verified TLS, and against a real congress-graph (CONGRESS_TEST_GRAPH_URL, started the way
the stack starts it) the driver connects with the project CA and is refused in plaintext,
under another CA, and by a name the certificate lacks. The live half is skipped without a
server."""

import os
import pathlib
import ssl
import unittest
import unittest.mock

from congress_sync import graph

URL = os.environ.get("CONGRESS_TEST_GRAPH_URL")
PASSWORD = os.environ.get("CONGRESS_TEST_GRAPH_PASSWORD", "")
CA = os.environ.get("CONGRESS_TEST_GRAPH_CA", "/certs/ca.crt")
# A second name the scratch server answers to on its network and its certificate lacks.
OTHER_NAME = os.environ.get("CONGRESS_TEST_GRAPH_OTHER_NAME", "")


class Verified(unittest.TestCase):
    def test_a_verified_scheme_is_accepted(self):
        for url in ("bolt+s://congress-graph:7687", "neo4j+s://congress-graph:7687"):
            self.assertEqual(graph.verified(url), url)

    def test_anything_weaker_is_refused(self):
        for url in (
            "bolt://congress-graph:7687",  # plaintext
            "neo4j://congress-graph:7687",
            "bolt+ssc://congress-graph:7687",  # encrypted, any certificate accepted
            "neo4j+ssc://congress-graph:7687",
            "congress-graph:7687",
            "bolt+s://",
            "",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                graph.verified(url)

    def test_the_driver_is_given_the_ca_and_nothing_weaker(self):
        import neo4j

        with unittest.mock.patch.object(neo4j.GraphDatabase, "driver") as opened:
            graph.connect("bolt+s://congress-graph:7687", "secret", "/certs/ca.crt")
        self.assertEqual(opened.call_args.args, ("bolt://congress-graph:7687",))
        asked = opened.call_args.kwargs
        self.assertIs(asked["encrypted"], True)
        self.assertIsInstance(asked["trusted_certificates"], neo4j.TrustCustomCAs)
        self.assertEqual(list(asked["trusted_certificates"].certs), ["/certs/ca.crt"])
        self.assertNotIn("ssl_context", asked)

    def test_a_weaker_url_makes_no_driver(self):
        import neo4j

        with (
            unittest.mock.patch.object(neo4j.GraphDatabase, "driver") as opened,
            self.assertRaises(ValueError) as refused,
        ):
            graph.connect("bolt://congress-graph:7687", "secret", "/certs/ca.crt")
        opened.assert_not_called()
        self.assertNotIn("secret", str(refused.exception))


@unittest.skipUnless(URL, "CONGRESS_TEST_GRAPH_URL not set")
class Server(unittest.TestCase):
    def one(self, driver):
        with driver, driver.session() as s:
            return s.run("RETURN 1 AS n").single()["n"]

    def refused(self, driver):
        import neo4j

        with self.assertRaises(neo4j.exceptions.ServiceUnavailable):
            self.one(driver)

    def test_the_service_connects_with_the_project_ca(self):
        self.assertEqual(self.one(graph.connect(URL, PASSWORD, CA)), 1)

    def test_plaintext_is_refused_by_the_server(self):
        import neo4j

        host = URL.partition("://")[2]
        self.refused(neo4j.GraphDatabase.driver(f"bolt://{host}", auth=("neo4j", PASSWORD)))

    def test_another_ca_is_refused(self):
        # The image's public CA bundle: real authorities, none of which signed this server.
        bundle = ssl.get_default_verify_paths().cafile or "/etc/ssl/certs/ca-certificates.crt"
        self.assertTrue(pathlib.Path(bundle).is_file(), bundle)
        self.refused(graph.connect(URL, PASSWORD, bundle))

    @unittest.skipUnless(OTHER_NAME, "CONGRESS_TEST_GRAPH_OTHER_NAME not set")
    def test_a_name_the_certificate_lacks_is_refused(self):
        port = URL.rpartition(":")[2]
        self.refused(graph.connect(f"bolt+s://{OTHER_NAME}:{port}", PASSWORD, CA))


if __name__ == "__main__":
    unittest.main()
