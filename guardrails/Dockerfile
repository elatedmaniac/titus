# syntax=docker/dockerfile:1
# Local toxicity and prompt-injection classifiers behind a small HTTP API for the discord bot.
# Models are fetched at BUILD time; at run time the container sits on an internal-only
# network with the Hugging Face hub offline, so nothing can be downloaded or sent out.
FROM python:3.14.10-slim-bookworm@sha256:3fe1a0b6c2d6b2ebb572906cdabeca75aeb558c0c17db5ffefbcf8094871c32b
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HF_HOME=/models/hf \
    TORCH_HOME=/models/torch \
    NLTK_DATA=/models/nltk \
    HOME=/models/home

RUN pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch==2.15.0
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# The hub ToxicLanguage validator, vendored at a pinned commit (Apache-2.0). The repo ships a
# top-level package named `validator`; it gets its own name here.
ADD --checksum=sha256:0c403b40128974459386464f6abcb61c6b36a0ea8d7a5ca32af5c431b9894bcf \
    https://github.com/guardrails-ai/toxic_language/archive/9f5ea0c18cc829382cc887b46052bec256c28743.tar.gz /tmp/toxic.tgz
WORKDIR /app
RUN mkdir -p /tmp/v && tar -xzf /tmp/toxic.tgz -C /tmp/v \
    && cp -r /tmp/v/toxic_language-*/validator /app/gr_toxic_language \
    && rm -rf /tmp/v /tmp/*.tgz \
    && mkdir -p "$HOME" \
    && printf 'id=local\ntoken=\nenable_metrics=false\nuse_remote_inferencing=false\n' > "$HOME/.guardrailsrc"

COPY app /app/app
# Download every model once, then prove they load and score. The image is the evidence.
RUN python -m app.warm && chmod -R a+rX /models


ENV HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    HF_HUB_DISABLE_TELEMETRY=1 \
    OTEL_SDK_DISABLED=true

# 10014: next in the per-service uid series.
RUN useradd --uid 10014 --no-create-home --shell /usr/sbin/nologin guards
# pip is a build tool here: nothing installs at run time, and the msgpack, urllib3 and
# setuptools copies it vendors are what a scan of the image reports.
RUN python -m pip uninstall --yes --root-user-action=ignore pip setuptools
USER 10014
EXPOSE 8120

HEALTHCHECK --interval=30s --timeout=10s --start-period=180s --retries=3 \
    CMD python -m app.healthcheck || exit 1

CMD ["python", "-m", "app.server"]
