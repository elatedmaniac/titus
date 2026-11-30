# syntax=docker/dockerfile:1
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

# pip is a build tool here: nothing installs at run time, and the msgpack, urllib3 and
# setuptools copies it vendors are what a scan of the image reports.
RUN python -m pip uninstall --yes --root-user-action=ignore pip
USER 10005
EXPOSE 8091

# Healthy = the boot suites recorded a pass AND the port accepts connections.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD python -m app.healthcheck || exit 1

# No shell form: exec form keeps PID 1 as python so signals land on it.
CMD ["python", "-m", "app.server"]
