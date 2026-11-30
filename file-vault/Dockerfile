# syntax=docker/dockerfile:1
# The file vault: resumable uploads into a content-addressed store (docs/file-vault.md).
# It stores bytes and never reads them, so it needs Python and nothing else.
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

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN pip install --no-cache-dir uvicorn==0.54.0

WORKDIR /app
COPY app /app/app
# hadolint ignore=DL3022
COPY --from=shared-http selftest.py /app/app/selftest.py
# hadolint ignore=DL3022
COPY --from=shared-http _check.py ${PYTHON_SITE}/_check.py
# The suites ship in the image and run at every start; /healthz is 503 until they pass.
COPY tests /app/tests

# 10016: next in the per-service uid series. /vault is the volume the store lives on; it is
# created here so a fresh volume starts owned by this user.
RUN useradd --uid 10016 --no-create-home --shell /usr/sbin/nologin vault \
    && mkdir -p /vault && chown 10016:10016 /vault && chmod 0755 /vault
# pip is a build tool here: nothing installs at run time, and the msgpack, urllib3 and
# setuptools copies it vendors are what a scan of the image reports.
RUN python -m pip uninstall --yes --root-user-action=ignore pip
USER 10016
EXPOSE 8140

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD python -m app.healthcheck || exit 1

CMD ["python", "-m", "app.server"]
