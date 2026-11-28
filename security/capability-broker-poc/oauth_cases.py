"""Real issuer interoperability plus controlled signed-claim negative tests."""

import copy
import json
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


def evaluate_oauth(evaluation):
    def case(name, access_token, status=401, **kwargs):
        return evaluation.case(
            name, [status], headers={"Authorization": "Bearer " + access_token}, **kwargs
        )

    tokens = evaluation.oauth["tokens"]
    case("OAuth missing access token", "")
    case("OAuth malformed access token", "not-a-token")
    case("OAuth forged access token", tokens["poc-agent"] + "x")
    case("OAuth wrong audience from issuer", tokens["other-audience"])
    case("OAuth missing scope from issuer", tokens["no-scope"])
    case("OAuth expired token from issuer", tokens["expired-agent"])
    case("OAuth actor and grant mismatch", tokens["other-agent"])
    case(
        "OAuth matching other actor",
        tokens["other-agent"],
        200,
        token=evaluation.token("graph.search", "graph:alice", actor="other-agent"),
    )
    case("OAuth renewed access token", tokens["renewed"], 200)
    case(
        "OAuth grant cannot substitute for access token",
        evaluation.token("graph.search", "graph:alice"),
    )
    case(
        "OAuth access token cannot substitute for grant",
        tokens["poc-agent"],
        token=tokens["poc-agent"],
    )
    # A separate local signing key isolates claim-validation coverage from issuer behavior.
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    public.update(kid="negative-fixture", alg="RS256", use="sig")
    config = copy.deepcopy(evaluation.oauth["config"])
    config["jwks"]["keys"].append(public)
    now = int(time.time())
    claims = {
        "iss": config["issuer"],
        "aud": config["audience"],
        "sub": config["clients"]["poc-agent"]["subject"],
        "azp": "poc-agent",
        "typ": "Bearer",
        "scope": "broker.invoke",
        "iat": now,
        "exp": now + 120,
    }

    def signed(changes=None, headers=None):
        return jwt.encode(
            {**claims, **(changes or {})},
            private,
            algorithm="RS256",
            headers={"kid": "negative-fixture", "typ": "JWT", **(headers or {})},
        )

    def write(value):
        evaluation.oauth_config.write_text(json.dumps(value))

    try:
        write(config)
        case("OAuth controlled signing key positive control", signed(), 200)
        for name, changes in (
            ("issuer", {"iss": "https://untrusted.invalid"}),
            ("audience", {"aud": "other-api"}),
            ("subject", {"sub": "another-account"}),
            ("client", {"azp": "unregistered-client"}),
            ("token kind", {"typ": "ID"}),
            ("scope substring", {"scope": "not-broker.invoke"}),
            ("future issued-at", {"iat": now + 60}),
            ("future not-before", {"nbf": now + 60}),
            ("expired", {"exp": now - 1}),
            ("lifetime", {"exp": now + 301}),
        ):
            case("OAuth rejects signed " + name, signed(changes))
        for name, headers in (
            ("unknown key", {"kid": "unknown"}),
            ("ID-token header", {"typ": "id+jwt"}),
            ("key URL", {"jku": "http://127.0.0.1:1/untrusted-jwks"}),
            ("unsupported critical header", {"crit": ["custom"], "custom": True}),
        ):
            case("OAuth rejects " + name, signed(headers=headers))
        case(
            "OAuth rejects HMAC confusion",
            jwt.encode(
                claims,
                "example-invalid-hmac-key",
                algorithm="HS256",
                headers={"kid": "negative-fixture"},
            ),
        )
        write(evaluation.oauth["config"])
        case("OAuth removed signing key rejected", signed())
        stale = copy.deepcopy(config)
        stale["valid_until"] = 0
        write(stale)
        case("OAuth stale trust configuration", tokens["poc-agent"], 503)
        evaluation.oauth_config.write_text("{")
        case("OAuth corrupt trust configuration", tokens["poc-agent"], 503)
    finally:
        write(evaluation.oauth["config"])
    case("OAuth healthy after trust recovery", tokens["poc-agent"], 200)
