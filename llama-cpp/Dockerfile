# Three stages: the upstream llama.cpp CUDA image supplies the server, its libraries and
# the weights; a Rust stage builds the static launcher; the final image is `scratch`
# plus exactly those files. No shell, no package manager, no curl, no interpreter: a
# model that writes a URL has nothing in this container that could open a socket, and
# the root filesystem is mounted read-only by compose.

# ── stage 1: server, libraries and weights ───────────────────────────────────
# Pin the inference runtime image by digest.
FROM ghcr.io/ggml-org/llama.cpp@sha256:e61f29b37c471f956a772f91f4e9952d29f237e5d1a1a748e14421aae090305f AS upstream

# Configure the model download source.
ARG LLAMA_REPO=unsloth/Qwen3.8-27B-GGUF
ARG LLAMA_FILE=Qwen3.8-27B-UD-Q3_K_XL.gguf
ARG LLAMA_REVISION=4ca720788d1e01f1bff70c033e0d0028fd02e502
ARG LLAMA_SHA256=8c2a45ff85e7674ca185ec8eb6cdeab0e617ed9d8018caed0b64380eb2a67a5e

# Download model weights into the image at build time.
RUN curl -fSL --retry 3 -o /model.gguf \
      "https://huggingface.co/${LLAMA_REPO}/resolve/${LLAMA_REVISION}/${LLAMA_FILE}" \
    && printf '%s  /model.gguf\n' "${LLAMA_SHA256}" > /model.sha256 \
    && sha256sum --check /model.sha256 \
    && rm /model.sha256

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Assemble the runtime tree: the server and the ggml/llama libraries, the CUDA runtime
# libraries it links (cudart, cuBLAS, cuBLASLt, NCCL), and the C/C++ runtime. Symlinks
# are resolved so the final COPY carries real files. The NVIDIA driver libraries
# (libcuda.so.1 and friends) are injected by the container runtime at start.
RUN set -eu; R=/rootfs; \
    mkdir -p $R/app $R/lib64 $R/lib/x86_64-linux-gnu $R/usr/local/cuda/lib64 $R/tmp; \
    cp /app/llama-server $R/app/; \
    for f in /app/lib*.so*; do cp -L "$f" "$R/app/$(basename "$f")"; done; \
    for n in libcudart.so.12 libcublas.so.12 libcublasLt.so.12; do \
      cp -L /usr/local/cuda/lib64/$n $R/usr/local/cuda/lib64/$n; done; \
    for n in libnccl.so.2 libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 \
             libstdc++.so.6 libgcc_s.so.1 libgomp.so.1 libssl.so.3 libcrypto.so.3; do \
      cp -L /lib/x86_64-linux-gnu/$n $R/lib/x86_64-linux-gnu/$n; done; \
    cp -L /lib64/ld-linux-x86-64.so.2 $R/lib64/ld-linux-x86-64.so.2; \
    chmod 1777 $R/tmp; \
    # Every library the server and the CUDA backend need must now resolve inside the tree.
    for b in $R/app/llama-server $R/app/libggml-cuda.so; do \
      LD_LIBRARY_PATH=$R/app:$R/usr/local/cuda/lib64:$R/lib/x86_64-linux-gnu \
      ldd "$b" | grep -v 'libcuda.so.1' | grep -q 'not found' && { ldd "$b"; exit 1; } || true; done

# ── stage 2: the static launcher and health probe ────────────────────────────
FROM rust:1.100-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS launch
# musl-tools: the health probe's TLS library (ring) compiles C for the static target.
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-unknown-linux-musl && rustup component add clippy rustfmt
WORKDIR /build
COPY launch/Cargo.toml launch/Cargo.lock launch/clippy.toml ./
COPY launch/src ./src
# The tests start `openssl s_server` (in this stage's base image) and hold what the health
# probe accepts and refuses.
RUN cargo fmt --check \
    && cargo clippy --release --locked --all-targets --target x86_64-unknown-linux-musl -- -D warnings \
    && cargo test --release --locked --target x86_64-unknown-linux-musl \
    && cargo build --release --locked --target x86_64-unknown-linux-musl \
    && cp target/x86_64-unknown-linux-musl/release/llama-launch /llama-launch

# ── stage 3: the image ───────────────────────────────────────────────────────
FROM scratch
COPY --from=upstream /rootfs/ /
COPY --from=upstream /model.gguf /model.gguf
COPY --from=launch /llama-launch /launch
# OpenSSL's defaults for the server: TLS 1.3 only. /launch names it and refuses to start without it.
COPY openssl.cnf /etc/llama/openssl.cnf

EXPOSE 8000
ENV LLAMA_MODEL_NAME=Qwen/Qwen3.8-27B \
    LD_LIBRARY_PATH=/app:/usr/local/cuda/lib64 \
    NVIDIA_VISIBLE_DEVICES=all \
    NVIDIA_DRIVER_CAPABILITIES=compute,utility \
    NVIDIA_REQUIRE_CUDA="cuda>=12.8"

# Allocate the full context to one inference slot.
ENV LLAMA_CTX=40960 \
    LLAMA_NGL=99 \
    LLAMA_PARALLEL=1 \
    LLAMA_CACHE_K=q8_0 \
    LLAMA_CACHE_V=q8_0

# Configure workload-tuned sampling and context defaults.
# Extra llama-server flags for experiments (e.g. "--cpu-moe" keeps MoE experts in RAM).
ENV LLAMA_EXTRA_ARGS=""
ENV LLAMA_TEMP=0.6 \
    LLAMA_TOP_P=0.95 \
    LLAMA_TOP_K=20

# Runtime requires no root privileges.
USER 10010:1000
# The launcher refuses to start without LLAMA_API_KEY or without the certificate and key in
# /tls, then execs llama-server, which answers over TLS only.
ENTRYPOINT ["/launch", "run"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=300s --retries=3 CMD ["/launch", "health"]
