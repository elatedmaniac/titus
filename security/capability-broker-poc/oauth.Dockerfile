ARG RUNTIME_IMAGE
FROM rust:1.90-bookworm@sha256:3914072ca0c3b8aad871db9169a651ccfce30cf58303e5d6f2db16d1d8a7e58f AS build
RUN rustup component add clippy rustfmt
WORKDIR /build
# hadolint ignore=DL3022
COPY --from=broker-authn Cargo.toml Cargo.lock ./
# hadolint ignore=DL3022
COPY --from=broker-authn src ./src
RUN rustc -V && cargo -V && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings \
    && cargo test --locked && cargo build --release --locked

FROM ${RUNTIME_IMAGE} AS runtime
USER 0
# hadolint ignore=DL3022
COPY --from=identity-service requirements.txt /tmp/identity-requirements.txt
RUN pip install --no-cache-dir -r /tmp/identity-requirements.txt
COPY --from=build /build/target/release/broker-authn /usr/local/bin/broker-authn
COPY --from=build /build/target/release/capability-broker /usr/local/bin/capability-broker
COPY --from=build /build/target/release/data-broker /usr/local/bin/data-broker
USER 10003:10003
