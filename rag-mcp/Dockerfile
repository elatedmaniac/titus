# syntax=docker/dockerfile:1
FROM python:3.14.10-slim-bookworm@sha256:e60ad028afdcdd14772a3d46decf0eaf616720f9102aeb4397a2045ff6718c3d
# Where this interpreter keeps site-packages. It is spelled out because COPY needs a
# literal path; the check fails the build when a base-image bump changes the Python
# minor version, instead of copying the shared modules somewhere nothing imports from.
ARG PYTHON_SITE=/usr/local/lib/python3.14/site-packages
RUN test "$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')" = "$PYTHON_SITE"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# Numeric uid: the value is what the kernel enforces, and a name only resolves
# if /etc/passwd agrees. 10005 continues the per-service series.
RUN useradd --uid 10005 --create-home --shell /usr/sbin/nologin ragmcp \
    && install -d -m 0700 -o ragmcp -g ragmcp /data/rag-mcp
# shared-security is a Compose additional_contexts input, not a build stage.
# hadolint ignore=DL3022
COPY --from=shared-security beepboop_security ${PYTHON_SITE}/beepboop_security
COPY --chown=ragmcp:ragmcp app /app/app
# The boot-suite runner and its check helper live once, in shared/ (shared-http context).
# hadolint ignore=DL3022
COPY --from=shared-http selftest.py /app/app/selftest.py
# hadolint ignore=DL3022
COPY --from=shared-http _check.py ${PYTHON_SITE}/_check.py
# The suites SHIP IN THE IMAGE: tests/boot runs before the port binds
# (app/selftest.py) and app/healthcheck.py reports on it.
COPY --chown=ragmcp:ragmcp tests /app/tests

USER 10005
EXPOSE 8091

# Healthy = the boot suites recorded a pass AND the port accepts connections.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD python -m app.healthcheck || exit 1

# No shell form: exec form keeps PID 1 as python so signals land on it.
CMD ["python", "-m", "app.server"]
