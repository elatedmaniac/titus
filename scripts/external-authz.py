#!/usr/bin/env python3
"""Read-only probes of the public Access boundary. No Docker or internal routes."""

import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# Which path to probe on each public host; the host names themselves are this deployment's
# settings (.env, the same names docker-compose.yml reads).
PATHS = {
    "LINK_HOST": "/link",
    "DASHBOARD_HOST": "/",
    "QDRANT_HOST": "/dashboard/",
    "NEO4J_HOST": "/browser/",
}


def deployment() -> dict[str, str]:
    """The names this script needs, from the environment or else the repository's .env."""
    wanted = [*PATHS, "CF_ACCESS_TEAM_DOMAIN"]
    found = {name: os.environ[name].strip() for name in wanted if os.environ.get(name, "").strip()}
    env_file = Path(__file__).resolve().parents[1] / ".env"
    if env_file.is_file():
        for line in env_file.read_text().splitlines():
            name, sep, value = line.partition("=")
            if sep and name.strip() in wanted and name.strip() not in found:
                value = value.split(" #", 1)[0].strip().strip("\"'")
                if value:
                    found[name.strip()] = value
    if missing := [name for name in wanted if name not in found]:
        raise SystemExit(f"Set {', '.join(missing)} in .env or the environment")
    return found


SETTINGS = deployment()
TARGETS = {SETTINGS[name]: path for name, path in PATHS.items()}
# Match the browser-shaped public ingress path; Python's default user agent is
# rejected by Browser Integrity Check (1010) before Access policy evaluation.
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward a session credential to a redirect target.


def get(host, path, headers=None):
    if host not in TARGETS:
        raise ValueError("Only the lab's public hostnames are supported")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(
        "https://" + host + path, headers={"User-Agent": USER_AGENT, **(headers or {})}
    )
    try:
        response = opener.open(request, timeout=20)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        return response.status, response.headers, response.read(128 * 1024)


def denied(status, headers, body):
    if b"error code:" in body[:1024].lower() or headers.get("cf-mitigated") == "challenge":
        return False  # An earlier WAF/bot-filter block is not Access evidence.
    if status in {401, 403}:
        return True
    location = urllib.parse.urlsplit(headers.get("Location", ""))
    return (
        status in {301, 302, 303, 307, 308}
        and location.scheme == "https"
        and location.hostname == SETTINGS["CF_ACCESS_TEAM_DOMAIN"]
        and location.path.startswith("/cdn-cgi/access/login")
    )


def main():
    owner_email = os.environ.get("EXTERNAL_AUTHZ_OWNER_EMAIL", "").strip()
    if not owner_email:
        raise SystemExit("Set EXTERNAL_AUTHZ_OWNER_EMAIL to the configured owner identity")
    failures = 0
    for host, path in TARGETS.items():
        for label, headers in (
            ("anonymous", {}),
            (
                "forged identity",
                {
                    "CF-Access-Authenticated-User-Email": owner_email,
                    "X-Auth-Email": owner_email,
                    "CF-Access-Jwt-Assertion": "invalid",
                },
            ),
        ):
            try:
                status, response_headers, body = get(host, path, headers)
                passed = denied(status, response_headers, body)
                print(f"{'PASS' if passed else 'FAIL'} {host}: {label} HTTP {status}")
                failures += not passed
            except (OSError, urllib.error.URLError):
                print(f"FAIL {host}: network/TLS error (not counted as an authorization denial)")
                failures += 1
    print("Authenticated Google/MFA and role checks remain pending.")
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
