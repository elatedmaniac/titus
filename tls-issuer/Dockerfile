# The project's certificate issuer: a one-shot that holds the CA key and writes one server
# certificate per line of leaves.conf (docs/encryption.md). It needs OpenSSL and a shell.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*

RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*

COPY leaves.conf /etc/tls-issuer/leaves.conf
COPY issue.sh /usr/local/bin/issue.sh

# A named volume takes the owner and mode of the directory it is first mounted over, so each
# mount point exists here, owned by the issuer: /ca (the CA key), /pub (the public
# certificate) and one /leaf/<name> per line of leaves.conf.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN chmod 0755 /usr/local/bin/issue.sh \
    && mkdir -p /ca /pub /leaf \
    && chown 10013:1000 /ca /pub && chmod 750 /ca \
    && awk '!/^[[:space:]]*(#|$)/ {print $1}' /etc/tls-issuer/leaves.conf | while read -r name; do \
         mkdir "/leaf/$name" && chown 10013:1000 "/leaf/$name" && chmod 750 "/leaf/$name" || exit 1; \
       done

USER 10013:1000
ENTRYPOINT ["/usr/local/bin/issue.sh"]
