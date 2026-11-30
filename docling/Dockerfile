FROM python:3.14.10-slim-bookworm@sha256:3fe1a0b6c2d6b2ebb572906cdabeca75aeb558c0c17db5ffefbcf8094871c32b
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*
# Where this interpreter keeps site-packages. It is spelled out because COPY needs a
# literal path; the check fails the build when a base-image bump changes the Python
# minor version, instead of copying the shared modules somewhere nothing imports from.
ARG PYTHON_SITE=/usr/local/lib/python3.14/site-packages
RUN test "$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')" = "$PYTHON_SITE"
# shared-security is a Compose additional_contexts input, not a build stage.
# hadolint ignore=DL3022
COPY --from=shared-security beepboop_security ${PYTHON_SITE}/beepboop_security
# shared-security is a Compose additional_contexts input, not a build stage.
# hadolint ignore=DL3022
COPY --from=shared-security tests /app/security_contract_tests

# ── System deps ──────────────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
        libgl1 libglib2.0-0 libspatialindex-dev curl \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# ── Torch: CPU or CUDA, chosen at build time ───────────────────────────────── INGEST_DEVICE=cpu
# (default): the CPU wheel index, so the resolver never reaches for the default PyPI wheel.
ARG INGEST_DEVICE=cpu
RUN if [ "$INGEST_DEVICE" = "cuda" ]; then \
        pip install --no-cache-dir torch==2.13.0 torchvision==0.28.0 ; \
    else \
        pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu \
            torch==2.13.0 torchvision==0.28.0 ; \
    fi

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# FastEmbed's encoder is ONNX, not torch, so it needs its own GPU runtime.
RUN if [ "$INGEST_DEVICE" = "cuda" ]; then \
        pip uninstall -y onnxruntime && \
        pip install --no-cache-dir onnxruntime-gpu==1.29.0 ; \
    fi

# ── Bake models into the image ─────────────────────────────────────────────── A cold container
# must not stall its first request on ~1 GB of HuggingFace downloads — the same reasoning behind
# the FASTEMBED_CACHE_PATH mount on the vscode service.
ENV DOCLING_ARTIFACTS_PATH=/opt/models/docling \
    FASTEMBED_CACHE_PATH=/opt/models/fastembed \
    HF_HOME=/opt/models/hf \
    INGEST_EMBEDDING_MODEL=BAAI/bge-base-en-v1.5

# The runtime user is created here, before the prefetch, so the caches can be chown'd inside the
# *same* layer.
RUN useradd --create-home --uid 10001 ingest \
    && mkdir -p /data/docling /data/tickets \
    && chown -R ingest:ingest /data/docling /data/tickets

COPY prefetch_models.py /tmp/prefetch_models.py
RUN python /tmp/prefetch_models.py \
    && rm /tmp/prefetch_models.py \
    && chown -R ingest:ingest /opt/models

# ── Thread discipline ──────────────────────────────────────────────────────── torch and ONNX
# Runtime each default to one thread per core and will happily oversubscribe the box, thrashing
# against vLLM and code-server.
ENV OMP_NUM_THREADS=4 \
    MKL_NUM_THREADS=4 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY requirements-test.txt /tmp/requirements-test.txt
RUN pip install --no-cache-dir -r /tmp/requirements-test.txt

# ── Non-root ─────────────────────────────────────────────────────────────────
# shared-http is a Compose additional_contexts input, not a build stage.
# hadolint ignore=DL3022
COPY --from=shared-http public_http.py ${PYTHON_SITE}/public_http.py
COPY --chown=ingest:ingest app /app/app
# The boot-suite runner and its check helper live once, in shared/ (shared-http context).
# hadolint ignore=DL3022
COPY --from=shared-http selftest.py /app/app/selftest.py
# hadolint ignore=DL3022
COPY --from=shared-http _check.py ${PYTHON_SITE}/_check.py
COPY --chown=ingest:ingest policies /app/policies
# The suites and the evals SHIP IN THE IMAGE. tests/boot runs at every start
COPY --chown=ingest:ingest tests /app/tests
COPY --chown=ingest:ingest evals /app/evals
WORKDIR /app
# Numeric so the uid resolves under userns remapping (hadolint DL3066).
# pip is a build tool here: nothing installs at run time, and the msgpack, urllib3 and
# setuptools copies it vendors are what a scan of the image reports.
RUN python -m pip uninstall --yes --root-user-action=ignore pip setuptools
USER 10001

EXPOSE 8090

# /healthz is 503 until the boot suites have passed (and, on docling-test, the live suite).
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=3 \
    CMD curl -f http://localhost:8090/healthz || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8090", "--limit-concurrency", "64", "--backlog", "128"]
