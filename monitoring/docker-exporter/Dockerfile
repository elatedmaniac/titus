FROM python:3.15.2-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c
# Debian security updates the pinned base image has not picked up. A fixable HIGH or CRITICAL
# finding stops a deploy (`scripts/test.sh scan`); drop a package once the base carries it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# No socket or socket group: discovery/stats use the restricted read API.
RUN groupadd -g 10009 exporter \
    && useradd --create-home --uid 10009 --gid exporter exporter \
    && mkdir -p /state/cloudflare-audit \
    && chown 10009:10009 /state/cloudflare-audit \
    && chmod 0700 /state/cloudflare-audit
COPY --chown=10009:10009 exporter.py cloudflare_audit.py /app/
COPY --chown=10009:10009 tests /app/tests
WORKDIR /app
# The audit test runs at build time: copied in but never run looked like coverage. Run from
# /app (the modules under test are there), with tests/ itself as the discovery root.
RUN python -m unittest discover -s tests -p "*_test.py"
# pip is a build tool here: nothing installs at run time, and the msgpack, urllib3 and
# setuptools copies it vendors are what a scan of the image reports.
RUN python -m pip uninstall --yes --root-user-action=ignore pip
USER 10009:10009

EXPOSE 9101

# Probe the metrics endpoint with Python.
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:9101/metrics',timeout=8).status==200 else 1)" || exit 1

CMD ["python", "exporter.py"]
