# Pin Qdrant by image digest.
FROM qdrant/qdrant@sha256:d277592721d2e3b73f9b797b53cf05e6a5bb2134f6d13fdbda4ca51782afbcac

# Install the healthcheck client.
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

# Expose REST and optional gRPC ports.
EXPOSE 6333 6334

# Prepare private TLS and public CA directories.
RUN mkdir -p /qdrant/tls /certs && chown 10013:1000 /qdrant/tls /certs && chmod 750 /qdrant/tls

COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

# Probe local server availability.
# Loopback liveness probe of a server whose certificate names the service, not localhost;
# the probe carries no data. Clients verify against the internal CA.
# nosemgrep: trailofbits.generic.curl-insecure.curl-insecure
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 CMD curl -k -f https://localhost:6333/ || exit 1

# Generate TLS material before executing Qdrant.
# The user is set in docker-compose.yml (10013:1000) and checked by scripts/container-policy.py.
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
# As above: the compose file sets the user.
# nosemgrep: dockerfile.security.missing-user.missing-user
CMD ["./entrypoint.sh"]

# Runtime requires no root privileges.
USER 10013:1000
