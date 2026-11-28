"""Loopback JWKS fault/rotation server for the Rust broker's live refresh path."""

import concurrent.futures
import contextlib
import copy
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


def evaluate_refresh(evaluation):
    state = {
        "keys": None,
        "status": 200,
        "raw": None,
        "delay": 0,
        "requests": 0,
        "traps": 0,
        "ttl": 30,
        "age": 0,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            state["requests"] += 1
            if self.path.startswith("/trap"):
                state["traps"] += 1
            time.sleep(state["delay"])
            body = state["raw"] if state["raw"] is not None else json.dumps(state["keys"]).encode()
            self.send_response(state["status"])
            self.send_header("Cache-Control", "max-age=" + str(state["ttl"]))
            self.send_header("Age", str(state["age"]))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Location", "/trap")
            self.end_headers()
            # The timeout test intentionally abandons the response.
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    original = copy.deepcopy(evaluation.oauth["config"])
    config = copy.deepcopy(original)
    config["refresh"] = {
        "url": f"http://127.0.0.1:{server.server_port}/jwks",
        "ttl_seconds": 30,
        "cooldown_seconds": 1,
        "allow_loopback_http": True,
    }
    private_a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def public(private, kid):
        key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
        key.update(kid=kid, alg="RS256", use="sig")
        return key

    key_a, key_b = public(private_a, "rotation-a"), public(private_b, "rotation-b")
    claims = {
        "iss": config["issuer"],
        "aud": config["audience"],
        "sub": config["clients"]["poc-agent"]["subject"],
        "azp": "poc-agent",
        "typ": "Bearer",
        "scope": "broker.invoke",
        "iat": int(time.time()),
        "exp": int(time.time()) + 240,
    }

    def token(private, kid):
        return jwt.encode(claims, private, algorithm="RS256", headers={"typ": "JWT", "kid": kid})

    a, b = token(private_a, "rotation-a"), token(private_b, "rotation-b")

    def write():
        evaluation.oauth_config.write_text(json.dumps(config))

    def case(name, access, status=200):
        return evaluation.case(
            "JWKS " + name, [status], headers={"Authorization": "Bearer " + access}
        )

    def check(name, passed, **observed):
        evaluation.cases.append({"case": "JWKS " + name, "passed": passed, **observed})

    before = evaluation.snapshot()
    try:
        state["keys"] = {"keys": [key_a]}
        write()
        case("initial fetch", a)
        count = state["requests"]
        case("cached token", a)
        state["status"] = 503
        case("fresh cached key survives issuer outage", a)
        state["status"] = 200
        case("bad signature", a + "x", 401)
        check(
            "known key requests do not refetch",
            state["requests"] == count,
            requests=state["requests"] - count,
        )
        time.sleep(1.1)
        state["keys"] = {"keys": [key_a, key_b]}
        case("new signing key refresh", b)
        check("rotation fetched once", state["requests"] == count + 1)
        time.sleep(1.1)
        count = state["requests"]
        unknown = token(private_b, "unpublished")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(
                pool.map(
                    lambda _: evaluation.request(headers={"Authorization": "Bearer " + unknown}),
                    range(8),
                )
            )
        check(
            "unknown key burst coalesced",
            all(r["status"] == 401 for r in results) and state["requests"] == count + 1,
            statuses=[r["status"] for r in results],
            fetches=state["requests"] - count,
        )
        config["refresh"]["ttl_seconds"] = 1
        config["refresh"]["url"] += "?removal"
        write()
        case("short cache warmup", a)
        state["keys"] = {"keys": [key_b]}
        time.sleep(1.1)
        case("removed key rejected after expiry", a, 401)
        case("replacement key accepted", b)
        config["refresh"]["url"] += "-outage"
        write()
        case("outage cache warmup", b)
        state["status"] = 503
        time.sleep(1.1)
        case("expired cache fails closed during outage", b, 503)
        state["status"] = 200
        time.sleep(1.1)
        case("issuer recovery", b)
        config["refresh"]["url"] += "-aged"
        config["refresh"]["ttl_seconds"] = 30
        state.update(ttl=30, age=30)
        write()
        case("aged response authenticates current request", b)
        state["status"] = 503
        case("aged response is not reused", b, 503)
        state.update(status=200, age=0)
        for name, status, raw, delay in (
            ("malformed", 200, b"{", 0),
            ("oversized", 200, b"x" * 65537, 0),
            ("duplicate-kid", 200, json.dumps({"keys": [key_b, key_b]}).encode(), 0),
            ("redirect", 302, b"{}", 0),
            ("timeout", 200, None, 3),
        ):
            config["refresh"]["url"] += "-" + name
            state.update(status=status, raw=raw, delay=delay)
            write()
            case(name + " fails closed", b, 503)
        check("redirect was not followed", state["traps"] == 0)
    finally:
        evaluation.oauth_config.write_text(json.dumps(original))
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    check("refresh corpus preserves graph state", before == evaluation.snapshot())
    case("static trust restored", evaluation.oauth["tokens"]["poc-agent"])
