"""URL fetches reach only globally routable addresses, on every hop."""

import ipaddress
import socket
import unittest
from unittest.mock import patch

import httpx

import public_http
from app import fetch

REFUSED = [
    "10.0.0.1",
    "172.16.5.4",
    "192.168.1.1",
    "100.64.0.1",  # CGNAT / Tailscale
    "100.127.255.254",
    "127.0.0.1",
    "169.254.169.254",  # cloud metadata
    "0.0.0.0",
    "192.0.0.8",
    "192.0.2.1",  # documentation
    "198.18.0.1",  # benchmarking
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::1",
    "::",
    "fe80::1",
    "fc00::1",
    "fd12:3456::1",
    "ff02::1",
    "::ffff:10.0.0.1",  # IPv4-mapped private
    "::ffff:169.254.169.254",
    "64:ff9b::a00:1",  # NAT64 of 10.0.0.1
    "2002:a00:1::1",  # 6to4 of 10.0.0.1
    "2001:0:a00:1::1",  # Teredo
    "2001:db8::1",  # documentation
]
ALLOWED = ["93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"]


def resolving(*addresses: str):
    """getaddrinfo that answers with `addresses`, whatever the host."""

    def fake(host, port, *args, **kwargs):
        rows = []
        for a in addresses:
            family = socket.AF_INET6 if ":" in a else socket.AF_INET
            sockaddr = (a, port, 0, 0) if family == socket.AF_INET6 else (a, port)
            rows.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
        return rows

    return patch.object(public_http.socket, "getaddrinfo", side_effect=fake)


class AddressPolicy(unittest.TestCase):
    def test_non_global_addresses_are_refused(self):
        for address in REFUSED:
            with self.subTest(address):
                self.assertTrue(public_http._is_forbidden(ipaddress.ip_address(address)))

    def test_public_addresses_are_allowed(self):
        for address in ALLOWED:
            with self.subTest(address):
                self.assertFalse(public_http._is_forbidden(ipaddress.ip_address(address)))

    def test_one_private_answer_refuses_the_host(self):
        with resolving("93.184.216.34", "10.0.0.1"), self.assertRaises(public_http.UnsafeURLError):
            public_http._checked_addresses("https://mixed.example/")

    def test_only_http_schemes(self):
        for url in ("file:///etc/passwd", "gopher://x/", "ftp://example.org/", "https:///nohost"):
            with self.subTest(url), self.assertRaises(public_http.UnsafeURLError):
                public_http._checked_addresses(url)

    def test_literal_private_hosts_are_refused(self):
        for url in ("http://127.0.0.1/", "http://[::1]/", "http://100.64.1.1:8080/"):
            with self.subTest(url), self.assertRaises(public_http.UnsafeURLError):
                public_http._checked_addresses(url)

    def test_numeric_literal_spellings_are_refused(self):
        # inet_aton spellings of 127.0.0.1 / 169.254.169.254 / 10.0.0.1. The boot harness forbids
        # DNS, so the resolver here does what glibc does for a numeric host -- inet_aton, no
        # lookup -- and the policy must refuse the address that comes out.
        def numeric(host, port, *args, **kwargs):
            try:
                address = socket.inet_ntoa(socket.inet_aton(host))
            except OSError as exc:
                raise socket.gaierror(str(exc)) from None
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

        for url in (
            "http://2130706433/",  # decimal
            "http://0177.0.0.1/",  # octal
            "http://0x7f.0.0.1/",  # hex
            "http://127.1/",  # short form
            "http://2852039166/latest/meta-data/",  # decimal 169.254.169.254
            "http://012.0.0.1/",  # octal 10.0.0.1
        ):
            with (
                self.subTest(url),
                patch.object(public_http.socket, "getaddrinfo", side_effect=numeric),
                self.assertRaisesRegex(public_http.UnsafeURLError, "non-public"),
            ):
                public_http._checked_addresses(url)

    def test_userinfo_does_not_hide_the_host(self):
        # The host is what follows the last '@'; credentials that look like a public address
        # change nothing.
        for url in (
            "http://user:pass@127.0.0.1/",
            "http://93.184.216.34@127.0.0.1/",
            "http://93.184.216.34:80@[::1]/",
        ):
            with self.subTest(url), self.assertRaises(public_http.UnsafeURLError):
                public_http._checked_addresses(url)
        with resolving("93.184.216.34") as gai:
            public_http._checked_addresses("http://127.0.0.1@public.example/")
        self.assertEqual(gai.call_args.args[0], "public.example", "resolved the real host")


def redirecting(location):
    """A client whose every response is a 302 to `location`, and the hosts it contacted."""
    seen = []

    def respond(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={"Location": location})

    client = httpx.AsyncClient(transport=httpx.MockTransport(respond))
    return client, seen


class RedirectPolicy(unittest.IsolatedAsyncioTestCase):
    async def test_redirects_are_bounded(self):
        client, seen = redirecting("https://public.example/again")
        with (
            patch.object(fetch.settings, "max_redirects", 3),
            patch.object(fetch.httpx, "AsyncClient", return_value=client),
            resolving("93.184.216.34"),
            self.assertRaisesRegex(fetch.UnsafeURLError, "exceeded 3 redirects"),
        ):
            await fetch.fetch_url("https://public.example/")
        self.assertEqual(len(seen), 4, "the first request plus max_redirects hops, then stop")

    async def test_redirect_to_another_scheme_is_refused(self):
        for location in ("file:///etc/passwd", "gopher://public.example/", "ftp://public.example/"):
            client, seen = redirecting(location)
            with (
                self.subTest(location),
                patch.object(fetch.httpx, "AsyncClient", return_value=client),
                resolving("93.184.216.34"),
                self.assertRaisesRegex(fetch.UnsafeURLError, "scheme"),
            ):
                await fetch.fetch_url("https://public.example/")
            self.assertEqual(len(seen), 1, "nothing was sent to the redirect target")

    async def test_redirect_to_a_private_host_is_refused(self):
        seen = []

        def respond(request):
            seen.append(request.url.host)
            return httpx.Response(302, headers={"Location": "http://internal.example/admin"})

        answers = {"public.example": "93.184.216.34", "internal.example": "100.64.0.7"}

        def fake(host, port, *args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (answers[host], port))]

        client = httpx.AsyncClient(transport=httpx.MockTransport(respond))
        with (
            patch.object(fetch.httpx, "AsyncClient", return_value=client),
            patch.object(public_http.socket, "getaddrinfo", side_effect=fake),
            self.assertRaisesRegex(fetch.UnsafeURLError, "non-public address 100.64.0.7"),
        ):
            await fetch.fetch_url("https://public.example/")
        self.assertEqual(seen, ["93.184.216.34"], "only the public hop was contacted")


if __name__ == "__main__":
    suite = unittest.TestSuite()
    for case in (AddressPolicy, RedirectPolicy):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(case))
    result = unittest.TextTestRunner().run(suite)
    failed = len(result.failures) + len(result.errors)
    print(f"{result.testsRun - failed} passed, {failed} failed")
    raise SystemExit(bool(failed))
