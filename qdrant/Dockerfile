# Pin Qdrant by image digest.
FROM qdrant/qdrant@sha256:2cbc4543e574deb7df55e41eea0acfe577765ed5c3eebd850e9b6000466aeb23
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*

# Install the healthcheck client.
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

# Expose REST and optional gRPC ports.
EXPOSE 6333 6334

# The server certificate and key come from tls-issuer, in a volume mounted read-only at /tls
# (docker-compose.yml); this image creates no TLS material.

# Probe local server availability.
# Loopback liveness probe of a server whose certificate names the service, not localhost;
# the probe carries no data. Clients verify against the internal CA.
# nosemgrep: trailofbits.generic.curl-insecure.curl-insecure
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 CMD curl -k -f https://localhost:6333/ || exit 1

# Runtime requires no root privileges. The entrypoint is the base image's.
USER 10013:1000
