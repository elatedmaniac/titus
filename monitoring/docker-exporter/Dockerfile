FROM python:3.14.10-slim-bookworm@sha256:e60ad028afdcdd14772a3d46decf0eaf616720f9102aeb4397a2045ff6718c3d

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
USER 10009:10009

EXPOSE 9101

# Probe the metrics endpoint with Python.
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:9101/metrics',timeout=8).status==200 else 1)" || exit 1

CMD ["python", "exporter.py"]
