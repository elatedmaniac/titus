FROM rust:1.100-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS check
RUN rustup component add clippy rustfmt
WORKDIR /build
COPY sandbox-broker/Cargo.toml sandbox-broker/Cargo.lock ./sandbox-broker/
COPY sandbox-broker/src ./sandbox-broker/src
COPY security/capability-broker-poc/authn-rust/Cargo.toml security/capability-broker-poc/authn-rust/Cargo.lock ./security/capability-broker-poc/authn-rust/
COPY security/capability-broker-poc/authn-rust/src ./security/capability-broker-poc/authn-rust/src
COPY control-plane/Cargo.toml control-plane/Cargo.lock control-plane/clippy.toml ./control-plane/
COPY control-plane/policies ./control-plane/policies
COPY control-plane/tools ./control-plane/tools
COPY ds-kernel/policies ./ds-kernel/policies
COPY control-plane/src ./control-plane/src
COPY control-plane/tests ./control-plane/tests
WORKDIR /build/control-plane
RUN cargo fmt --check && cargo clippy --all-targets --all-features --locked -- -D warnings \
    && cargo test --all-features --no-run --locked && cargo build --release --locked \
    && cargo test --manifest-path ../sandbox-broker/Cargo.toml --no-run --locked
RUN --network=none cargo test --all-features --offline --locked \
    && cargo test --manifest-path ../sandbox-broker/Cargo.toml --offline --locked
USER 10001:968

# Runtime: no interpreter, only the system SQLite the binary links against.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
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
