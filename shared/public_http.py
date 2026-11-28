"""Shared public-address validation and TLS-preserving pinned HTTP requests."""

import ipaddress
import socket
from urllib.parse import urlparse

import httpx


class UnsafeURLError(ValueError):
    """Raised when a URL resolves somewhere it has no business reaching."""


# Global unicast IPv6, as in browser-egress; NAT64, 6to4 and Teredo can carry private IPv4.
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")
_TRANSLATED_V6 = (
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)


def _is_forbidden(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Allow only globally routable unicast; everything unlisted is refused."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_forbidden(ip.ipv4_mapped)
        if ip not in _GLOBAL_UNICAST_V6 or any(ip in net for net in _TRANSLATED_V6):
            return True
    # is_global excludes RFC 1918, CGNAT 100.64/10, loopback, link-local and metadata.
    return not ip.is_global or ip.is_multicast


def assert_safe_url(url: str) -> None:
    """Reject anything that is not plain http(s) to a public address."""
    _checked_addresses(url)


def _checked_addresses(url: str) -> list[str]:
    """Validate, and RETURN the addresses that were validated."""
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise UnsafeURLError(f"scheme {parsed.scheme!r} not allowed (use http/https)")
    if not parsed.hostname:
        raise UnsafeURLError("URL has no host")

    try:
        infos = socket.getaddrinfo(
            parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)
        )
    except socket.gaierror as exc:
        raise UnsafeURLError(f"cannot resolve {parsed.hostname!r}: {exc}") from exc

    # Every resolved address must be public. A host with one public and one
    # private A record is rejected -- partial trust is not a thing here.
    addresses = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if _is_forbidden(ip):
            raise UnsafeURLError(f"{parsed.hostname} resolves to non-public address {ip}")
        addresses.append(str(ip))
    if not addresses:
        raise UnsafeURLError(f"{parsed.hostname} resolved to nothing")
    return addresses


def _pinned_request(
    client: httpx.AsyncClient,
    url: str,
    address: str,
    *,
    headers: dict[str, str] | None = None,
) -> httpx.Request:
    """A GET to `address`, carrying `url`'s host in both `Host:` and TLS SNI."""
    target = httpx.URL(url)
    literal = f"[{address}]" if ":" in address else address
    request = client.build_request("GET", target.copy_with(host=literal), headers=headers)
    request.headers["Host"] = target.netloc.decode("ascii")
    request.extensions["sni_hostname"] = target.host
    return request
