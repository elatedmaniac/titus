"""`project_tls.context` against real TLS servers on loopback, with certificates made here."""

import datetime
import ipaddress
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from beepboop_security import project_tls

NAME = "data-broker"


def _name(common):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def _certificate(subject, key, issuer, issuer_key, *, ca, names=()):
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        usage = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        )
        builder = builder.add_extension(usage, critical=True)
    if names:
        alternative = x509.SubjectAlternativeName(
            [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        )
        builder = builder.add_extension(alternative, critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _pem(path, certificate):
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return path


def issue(directory: Path, label: str, name: str):
    """A CA and a server certificate it signed for `name`: (ca file, certificate file, key file)."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _certificate(f"{label} CA", ca_key, _name(f"{label} CA"), ca_key, ca=True)
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = _certificate("leaf", key, ca.subject, ca_key, ca=False, names=[name])
    key_file = directory / f"{label}.key"
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return (
        _pem(directory / f"{label}-ca.crt", ca),
        _pem(directory / f"{label}.pem", leaf),
        key_file,
    )


class Server:
    """A TLS server on a free loopback port that answers one line to whoever completes a handshake."""

    def __init__(self, certificate, key, *, maximum=None):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(certificate), str(key))
        if maximum is not None:
            self.context.maximum_version = maximum
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                raw, _ = self.socket.accept()
            except OSError:
                return
            try:
                with self.context.wrap_socket(raw, server_side=True) as session:
                    session.sendall(b"served\n")
            except (ssl.SSLError, OSError):
                raw.close()

    def close(self):
        self.socket.close()


def dial(context, port, name=NAME):
    """What the server said, over a connection `context` accepted for `name`."""
    with (
        socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
        context.wrap_socket(raw, server_hostname=name) as session,
    ):
        return session.version(), session.recv(16)


class ProjectTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        cls.ca, cls.certificate, cls.key = issue(root, "own", NAME)
        cls.other_ca, cls.other_certificate, cls.other_key = issue(root, "other", NAME)
        cls.servers = []

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.close()
        cls.directory.cleanup()

    def serve(self, certificate=None, key=None, **options):
        server = Server(certificate or self.certificate, key or self.key, **options)
        self.servers.append(server)
        return server.port

    def test_a_certificate_from_the_ca_for_the_dialled_name_is_accepted_over_tls_1_3(self):
        version, said = dial(project_tls.context(self.ca), self.serve())
        self.assertEqual((version, said), ("TLSv1.3", b"served\n"))

    def test_a_certificate_from_another_ca_is_refused(self):
        port = self.serve(self.other_certificate, self.other_key)
        with self.assertRaises(ssl.SSLCertVerificationError):
            dial(project_tls.context(self.ca), port)

    def test_a_certificate_for_another_name_is_refused(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            dial(project_tls.context(self.ca), self.serve(), name="discord-link")

    def test_a_server_that_only_speaks_tls_1_2_is_refused(self):
        port = self.serve(maximum=ssl.TLSVersion.TLSv1_2)
        with self.assertRaises(ssl.SSLError):
            dial(project_tls.context(self.ca), port)

    def test_the_public_authorities_are_not_trusted(self):
        made = project_tls.context(self.ca)
        self.assertEqual(made.cert_store_stats()["x509_ca"], 1)
        self.assertEqual(made.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(made.check_hostname)

    def test_a_missing_ca_file_is_an_error(self):
        with self.assertRaises(OSError):
            project_tls.context(Path(self.directory.name) / "absent.crt")

    def test_verify_gives_an_https_url_the_project_context(self):
        made = project_tls.verify("https://data-broker:8113", self.ca)
        self.assertEqual(dial(made, self.serve()), ("TLSv1.3", b"served\n"))
        with self.assertRaises(ssl.SSLCertVerificationError):
            dial(made, self.serve(self.other_certificate, self.other_key))

    def test_verify_without_the_ca_file_trusts_nothing(self):
        made = project_tls.verify("https://data-broker:8113", Path(self.directory.name) / "absent")
        self.assertEqual(made.cert_store_stats()["x509_ca"], 0)
        with self.assertRaises(ssl.SSLCertVerificationError):
            dial(made, self.serve())

    def test_verify_leaves_a_url_without_tls_alone(self):
        self.assertIs(project_tls.verify("http://unit.test", self.ca), True)


if __name__ == "__main__":
    unittest.main()
