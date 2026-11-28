# syntax=docker/dockerfile:1
# The file vault: resumable uploads into a content-addressed store (docs/file-vault.md).
# It stores bytes and never reads them, so it needs Python and nothing else.
FROM python:3.14.10-slim-bookworm@sha256:e60ad028afdcdd14772a3d46decf0eaf616720f9102aeb4397a2045ff6718c3d
# Where this interpreter keeps site-packages. It is spelled out because COPY needs a
# literal path; the check fails the build when a base-image bump changes the Python
# minor version, instead of copying the shared modules somewhere nothing imports from.
ARG PYTHON_SITE=/usr/local/lib/python3.14/site-packages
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
USER 10016
EXPOSE 8140

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD python -m app.healthcheck || exit 1

CMD ["python", "-m", "app.server"]
