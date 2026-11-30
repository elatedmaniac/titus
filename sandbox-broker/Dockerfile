# The sandbox broker as a standalone HTTP server. No compose service runs this image: the
# control plane uses the crate in its own process. It exists for `bash scripts/test.sh
# boundaries` (tests/cross/rust_boundaries_test.py), which starts it against a synthetic Docker
# socket and checks the worker isolation contract end to end.
FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS build
RUN rustup component add clippy rustfmt
WORKDIR /build
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY src ./src
RUN cargo fmt --check && cargo clippy --all-targets --all-features --locked -- -D warnings \
    && cargo test --locked && cargo build --release --locked

FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS runtime
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/sandbox-broker /usr/local/bin/sandbox-broker
USER 10008:968
ENTRYPOINT ["/usr/local/bin/sandbox-broker"]
