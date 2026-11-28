import logging

log = logging.getLogger("x")


def f(token, name, request, exc, claims, ctx):
    # ruleid: log-secret-value
    log.info("minted %s", token)
    # ruleid: log-secret-value
    log.warning("bad key %s for %s", ctx.api_key, name)
    # ruleid: log-secret-value
    log.debug(f"got {token}")
    # ruleid: log-secret-value
    log.info("headers %s", request.headers)
    # ruleid: log-secret-value
    log.info("auth %s", request.headers["Authorization"])
    # ok: log-secret-value
    log.info("credential set email=%s name=%s", ctx.email, name)
    # ok: log-secret-value
    log.warning("token rejected: %s", exc.__class__.__name__)
    # ok: log-secret-value
    log.info("accepted sub=%s jti=%s", claims["sub"], claims.get("jti"))
    # ok: log-secret-value
    cache.info("x", token)
