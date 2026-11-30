FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS check
RUN rustup component add clippy rustfmt
WORKDIR /build
COPY sandbox-broker/Cargo.toml sandbox-broker/Cargo.lock ./sandbox-broker/
COPY sandbox-broker/src ./sandbox-broker/src
COPY broker-authn/Cargo.toml broker-authn/Cargo.lock ./broker-authn/
COPY broker-authn/src ./broker-authn/src
COPY control-plane/Cargo.toml control-plane/Cargo.lock control-plane/clippy.toml ./control-plane/
COPY control-plane/policies ./control-plane/policies
COPY control-plane/tools ./control-plane/tools
COPY ds-kernel/policies ./ds-kernel/policies
COPY control-plane/src ./control-plane/src
COPY control-plane/tests ./control-plane/tests
WORKDIR /build/control-plane
RUN cargo fmt --check && cargo clippy --all-targets --all-features --locked -- -D warnings \
    && cargo test --all-features --no-run --locked && cargo build --release --locked \
    && cargo test --manifest-path ../sandbox-broker/Cargo.toml --no-run --locked \
    && cargo test --manifest-path ../broker-authn/Cargo.toml --no-run --locked
# broker-authn is the broker this binary serves; its tests include the inference gateway's
# TLS client against `openssl s_server` (in this stage's base image), on loopback.
RUN --network=none cargo test --all-features --offline --locked \
    && cargo test --manifest-path ../sandbox-broker/Cargo.toml --offline --locked \
    && cargo test --manifest-path ../broker-authn/Cargo.toml --offline --locked
USER 10001:968

# Runtime: no interpreter, only the system SQLite the binary links against.
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS runtime
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*
RUN apt-get update && apt-get install -y --no-install-recommends libsqlite3-0 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --no-create-home control
ENV HOME=/tmp
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY --from=check /build/control-plane/target/release/titus-control-plane /usr/local/bin/control-plane
COPY --from=check /build/control-plane/target/release/catalog-migrate /usr/local/bin/catalog-migrate
RUN ldd /usr/local/bin/control-plane | grep -q libsqlite3.so.0
WORKDIR /app
USER 10001:968
ENTRYPOINT ["/usr/local/bin/control-plane"]
