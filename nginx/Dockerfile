FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS runtime-build
RUN rustup component add clippy rustfmt
WORKDIR /build
COPY runtime/Cargo.toml runtime/Cargo.lock runtime/clippy.toml ./
COPY runtime/src ./src
RUN cargo fmt --check && cargo clippy --all-targets --all-features --locked -- -D warnings \
    && cargo test --locked && cargo build --release --locked

# WebSocket guard for Grafana Live (nginx.conf routes Upgrade requests through it).
FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS ws-guard-build
RUN rustup component add clippy rustfmt
WORKDIR /build
COPY ws-guard/Cargo.toml ws-guard/Cargo.lock ws-guard/clippy.toml ./
COPY ws-guard/src ./src
RUN cargo fmt --check && cargo clippy --all-targets --all-features --locked -- -D warnings \
    && cargo test --locked && cargo build --release --locked

# The site's hostnames are not in the tracked configuration: nginx.conf and dashboards.conf
# carry @NAME_HOST@ tokens, filled here from build arguments (docker-compose.yml passes the
# values in .env). nginx has no variables in server_name, and the runtime image has no shell,
# so the substitution is a build step. A missing or malformed value, or a token left
# unfilled, fails the build.
FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS config
ARG AGENT_HOST
ARG DASHBOARD_HOST
ARG LINK_HOST
ARG ONBOARDING_HOST
ARG QDRANT_HOST
ARG NEO4J_HOST
WORKDIR /conf
COPY nginx.conf dashboards.conf dashboard-access.conf dashboard-proxy.conf ./
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN for name in AGENT_HOST DASHBOARD_HOST LINK_HOST ONBOARDING_HOST QDRANT_HOST NEO4J_HOST; do \
        value="${!name}"; \
        if ! printf '%s' "$value" | grep -Eq '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$'; then \
            echo "nginx: build argument $name must be a hostname (set it in .env)" >&2; exit 1; \
        fi; \
        sed -i "s/@${name}@/${value}/g" ./*.conf; \
    done \
    && if grep -n '@[A-Z_]*@' ./*.conf; then echo "nginx: unfilled token" >&2; exit 1; fi

FROM dhi.io/nginx:1-debian13@sha256:3c8eab3648ffaeeccdf11301763f6c7fb7a07df5a2f76b33ae7b08000dca8f82
ARG DASHBOARD_HOST
# The health probe and the WebSocket guard address the dashboard server by its name.
ENV NGINX_HEALTH_HOST=${DASHBOARD_HOST} WS_GUARD_HOST=${DASHBOARD_HOST}

COPY --from=runtime-build /build/target/release/nginx-runtime /usr/local/bin/nginx-runtime
COPY --from=ws-guard-build /build/target/release/ws-guard /usr/local/bin/ws-guard
COPY --from=config /conf/nginx.conf /etc/nginx/nginx.conf
# The settings page's built assets (settings-ui/, `npm run build` writes nginx/settings/).
COPY settings /srv/settings
# The tickets page, built by the same package (nginx/tickets/).
COPY tickets /srv/tickets
# The onboarding page (onboarding-ui/, `npm run build` writes nginx/onboarding/).
COPY onboarding /srv/onboarding
COPY --from=config /conf/dashboards.conf /conf/dashboard-access.conf /conf/dashboard-proxy.conf /etc/nginx/

EXPOSE 8080

# Numeric so the uid resolves under userns remapping (hadolint DL3066).
USER 65532:65532

ENTRYPOINT ["/usr/local/bin/nginx-runtime"]
CMD []
