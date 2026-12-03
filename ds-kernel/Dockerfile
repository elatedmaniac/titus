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

# curl: healthcheck.
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# Register the kernelspec explicitly rather than relying on jupyter_client's native-kernel
# fallback, which resolves differently depending on how the interpreter was launched.
RUN python -m ipykernel install --prefix=/usr/local --name python3

# MPLBACKEND: non-interactive by default; worker/kernels.py switches each kernel to the inline
# backend so figures come back as PNGs instead of vanishing. The /tmp paths: the root
# filesystem is read-only at runtime. (Comments sit above the instruction, not inside its
# continuation, so Semgrep's Dockerfile parser reads the whole file.)
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MPLBACKEND=Agg \
    PROJ_NETWORK=OFF \
    MPLCONFIGDIR=/tmp/mpl \
    XDG_CACHE_HOME=/tmp/cache \
    HOME=/tmp

# uid 10004 — docling-ingest 10001, discord-link 10002, discord-bot 10003.
ARG DS_UID=10004
ARG DS_GID=1000   # shared with vscode's `coder` for the workspace volume
RUN groupadd -g ${DS_GID} dsuser 2>/dev/null || true \
    && useradd --create-home --uid ${DS_UID} --gid ${DS_GID} dsuser 2>/dev/null || true

COPY requirements-test.txt /tmp/requirements-test.txt
RUN pip install --no-cache-dir -r /tmp/requirements-test.txt

# The kernel audit hook, on the interpreter's own path so scrubbed-environment children load it.
# Root-owned: the sandboxed user must not be able to replace it.
COPY audit/sitecustomize.py ${PYTHON_SITE}/sitecustomize.py
COPY --chown=${DS_UID}:${DS_GID} app /app/app
COPY --chown=${DS_UID}:${DS_GID} worker /app/worker
# The boot-suite runner and its check helper live once, in shared/ (shared-http context).
# hadolint ignore=DL3022
COPY --from=shared-http selftest.py /app/app/selftest.py
# hadolint ignore=DL3022
COPY --from=shared-http _check.py ${PYTHON_SITE}/_check.py
# Kernels run with the session directory as cwd, so install the helper on the
# pinned Python image's import path rather than relying on /app being on it.
COPY --chown=${DS_UID}:${DS_GID} session_maps.py ${PYTHON_SITE}/session_maps.py
COPY --chown=${DS_UID}:${DS_GID} session_data.py ${PYTHON_SITE}/session_data.py
COPY --chown=${DS_UID}:${DS_GID} session_parquet.py ${PYTHON_SITE}/session_parquet.py
COPY --chown=${DS_UID}:${DS_GID} session_analysis.py ${PYTHON_SITE}/session_analysis.py
COPY --chown=${DS_UID}:${DS_GID} session_query.py ${PYTHON_SITE}/session_query.py
COPY --chown=${DS_UID}:${DS_GID} map_assets.py ${PYTHON_SITE}/map_assets.py
# The authorization policy, read at boot by app/authz.py.
COPY --chown=${DS_UID}:${DS_GID} policies /app/policies
# The suites SHIP IN THE IMAGE: tests/boot at every start (app/selftest.py),
# tests/live on ds-kernel-test only, where /workspace is a tmpfs.
COPY --chown=${DS_UID}:${DS_GID} tests /app/tests
WORKDIR /app
RUN mkdir -p /workspace /state && chown ${DS_UID}:${DS_GID} /workspace /state
# pip is a build tool here: nothing installs at run time, and the msgpack, urllib3 and
# setuptools copies it vendors are what a scan of the image reports.
RUN python -m pip uninstall --yes --root-user-action=ignore pip
USER ${DS_UID}:${DS_GID}

# What the sandbox broker starts in every worker container (sandbox-broker/src/lib.rs names
# the same command explicitly). There is no HEALTHCHECK: a worker has no network, and the
# broker itself waits for it to answer before a session uses it.
CMD ["uvicorn", "worker.server:app", "--host", "127.0.0.1", "--port", "8101"]
