# syntax=docker/dockerfile:1
# Static reverse engineering for the discord bot: REA (Reverse Engineer Anything,
# github.com/morluto/rea, MIT) driving Ghidra headless, behind a small HTTP front that
# exposes only an allowlist of static views (app/views.py). Nothing here runs a submitted
# file: the image carries no debugger, no Frida, no browser and no adb, the front never
# offers REA's dynamic tools, and the container runs under gVisor on an internal-only
# network with no route out.
# The downloads are verified and unpacked in their own stage, so the archives never reach
# the image that runs.
FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/*
# Ghidra 12.2 with JDK 25: REA 7.2 accepts Ghidra 12.x >= 12.2 (verified with 12.2), and
# Ghidra 12.2 requires Java 25. Pinned by the release's published SHA-256.
ADD --checksum=sha256:2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 \
    https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip /tmp/ghidra.zip
RUN unzip -q /tmp/ghidra.zip -d /opt && mv /opt/ghidra_12.2_PUBLIC /opt/ghidra && rm /tmp/ghidra.zip

# REA from npm at an exact version, verified against the registry's integrity hash; the
# package's repository field names github.com/morluto/rea. No optional dependencies (Frida)
# and no install scripts.
ADD --checksum=sha256:1c49ea2df2187a1dcb80add4a271cc981293d9cb99184128dce89607957d93f8 \
    https://registry.npmjs.org/rea-agents/-/rea-agents-7.2.0.tgz /tmp/rea-agents-7.2.0.tgz
RUN npm install -g --omit=optional --ignore-scripts /tmp/rea-agents-7.2.0.tgz \
    && npm cache clean --force && rm /tmp/rea-agents-7.2.0.tgz


FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DEBIAN_FRONTEND=noninteractive

# binutils: objdump, REA's second engine. procps: REA requires `ps` for Ghidra. file: magic.
# 7zip: lists the members of archives and disk, firmware and filesystem images for triage
# (app/triage.py); it lists only, nothing is extracted.
# The rule is a source-only signal on the package name; the affected code path is turned off
# below with JAVA_TOOL_OPTIONS, whichever build apt resolves.
# nosemgrep: java.vulnerable-components.docker-java-jdk-install-openjdk-avx512-base64.docker-java-jdk-install-openjdk-avx512-base64
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils procps file 7zip openjdk-25-jdk-headless python3 python3-uvicorn \
    && rm -rf /var/lib/apt/lists/*

COPY --from=fetch /opt/ghidra /opt/ghidra
COPY --from=fetch /usr/local/lib/node_modules/rea-agents /usr/local/lib/node_modules/rea-agents
RUN ln -s ../lib/node_modules/rea-agents/scripts/rea.mjs /usr/local/bin/rea

# JAVA_TOOL_OPTIONS: every JVM in this image starts with the Base64 intrinsics off. Semgrep
# flags OpenJDK 17.0.6 and later on x86-64 with AVX-512 VBMI for a fault in the vectorised
# Base64 code, and names no fixed build; the JVM here opens files nobody vouches for. The
# plain Java path is slower and Ghidra hardly uses Base64. tests/boot/engine_test.py holds it.
ENV GHIDRA_INSTALL_DIR=/opt/ghidra \
    JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 \
    JAVA_TOOL_OPTIONS=-XX:-UseBASE64Intrinsics \
    HOME=/state/home \
    TMPDIR=/work/tmp \
    NO_UPDATE_NOTIFIER=1 \
    NPM_CONFIG_UPDATE_NOTIFIER=false

WORKDIR /app
COPY app /app/app
# hadolint ignore=DL3022
COPY --from=shared-http selftest.py /app/app/selftest.py
# hadolint ignore=DL3022
COPY --from=shared-http _check.py /usr/lib/python3/dist-packages/_check.py
# The suites ship in the image and run at every start; /healthz is 503 until they pass.
COPY tests /app/tests

# The boot runner (scripts/test.sh) starts every image with `python`.
RUN ln -s /usr/bin/python3 /usr/local/bin/python

# 10015: next in the per-service uid series. /results is the volume triage results are kept
# on, /work the volume for extracted members and the engine's scratch (a copy of the file
# under analysis and its Ghidra project, which do not fit in memory for a large file);
# both created here so a fresh volume starts owned by this user.
RUN useradd --uid 10015 --no-create-home --shell /usr/sbin/nologin rea \
    && mkdir -p /results /work && chown 10015:10015 /results /work
# npm and corepack are build tools: REA is copied in already installed, and the copies of
# undici and brace-expansion npm carries are what a scan of the image reports.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
USER 10015
EXPOSE 8130

HEALTHCHECK --interval=30s --timeout=10s --start-period=240s --retries=3 \
    CMD python3 -m app.healthcheck || exit 1

CMD ["python3", "-m", "app.server"]
