# The sandbox broker as a standalone HTTP server. No compose service runs this image: the
# control plane uses the crate in its own process. It exists for `bash scripts/test.sh
# boundaries` (tests/cross/rust_boundaries_test.py), which starts it against a synthetic Docker
# socket and checks the worker isolation contract end to end.
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
RUN rustup component add clippy rustfmt
WORKDIR /build
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY src ./src
RUN cargo fmt --check && cargo clippy --all-targets --all-features --locked -- -D warnings \
    && cargo test --locked && cargo build --release --locked

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/sandbox-broker /usr/local/bin/sandbox-broker
USER 10008:968
ENTRYPOINT ["/usr/local/bin/sandbox-broker"]
