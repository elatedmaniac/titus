# The claims checker's Datalog engine: Google's Mangle, embedded in a small Go program
# (reasoner/). Static binary; the runtime image has no Go.
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS reasoner
WORKDIR /src
COPY reasoner/go.mod reasoner/go.sum ./
RUN go mod download
COPY reasoner/ ./
# gofmt prints the files it would rewrite; any name fails the build.
RUN test -z "$(gofmt -l .)" && go vet ./... \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/reasoner . && go test ./...

FROM python:3.15.2-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*
# Where this interpreter keeps site-packages. It is spelled out because COPY needs a
# literal path; the check fails the build when a base-image bump changes the Python
# minor version, instead of copying the shared modules somewhere nothing imports from.
ARG PYTHON_SITE=/usr/local/lib/python3.15/site-packages
RUN test "$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')" = "$PYTHON_SITE"
# shared-security is a Compose additional_contexts input, not a build stage.
# hadolint ignore=DL3022
COPY --from=shared-security beepboop_security ${PYTHON_SITE}/beepboop_security
# shared-security is a Compose additional_contexts input, not a build stage.
# hadolint ignore=DL3022
COPY --from=shared-security tests /app/security_contract_tests

# curl: container healthcheck. The bot has no HTTP surface of its own, so the
# check is a liveness probe on the process, not on a port -- see HEALTHCHECK.
RUN apt-get update && apt-get install -y --no-install-recommends curl fonts-dejavu-core \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# uid 10003 -- docling-ingest holds 10001, discord-link 10002.
RUN useradd --create-home --uid 10003 botsvc \
    && mkdir -p /data/feeds /data/inference-identity \
    && chown -R botsvc:botsvc /data/feeds /data/inference-identity

COPY --chown=botsvc:botsvc app /app/app
COPY --from=reasoner /out/reasoner /usr/local/bin/reasoner
# The boot-suite runner and its check helper live once, in shared/ (shared-http context).
# hadolint ignore=DL3022
COPY --from=shared-http selftest.py /app/app/selftest.py
# hadolint ignore=DL3022
COPY --from=shared-http _check.py ${PYTHON_SITE}/_check.py
# shared-http is a Compose additional_contexts input, not a build stage.
# hadolint ignore=DL3022
COPY --from=shared-http public_http.py ${PYTHON_SITE}/public_http.py
# The congress graph's ontology, which congress_graph's templates are checked against.
# hadolint ignore=DL3022
COPY --from=congress-sync ontology.yaml /app/congress_ontology.yaml
COPY --chown=botsvc:botsvc policies /app/policies
COPY --chown=botsvc:botsvc sources /app/sources
COPY --chown=botsvc:botsvc config.yaml /app/config.yaml
COPY --chown=botsvc:botsvc tests /app/tests
COPY --chown=botsvc:botsvc evals /app/evals
WORKDIR /app
# Numeric, not the name: a named USER may not resolve if the image is
# ever run under userns remapping (hadolint DL3066).
# pip is a build tool here: nothing installs at run time, and the msgpack, urllib3 and
# setuptools copies it vendors are what a scan of the image reports.
RUN python -m pip uninstall --yes --root-user-action=ignore pip
USER 10003


HEALTHCHECK --interval=60s --timeout=15s --start-period=120s --retries=3 \
    CMD python -m app.healthcheck || exit 1

CMD ["python", "-m", "app"]
