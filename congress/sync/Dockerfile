FROM python:3.14.10-slim-bookworm@sha256:3fe1a0b6c2d6b2ebb572906cdabeca75aeb558c0c17db5ffefbcf8094871c32b
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY schema.sql ontology.yaml ./
COPY congress_sync ./congress_sync
COPY tests ./tests
# Unit tests at build time: a parser or loader regression fails the image.
RUN python -m unittest discover -s tests -t . -p "test_*.py"
USER 10012
EXPOSE 8120
HEALTHCHECK --interval=60s --timeout=10s --start-period=60s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8120/healthz', timeout=5)"
ENTRYPOINT ["python", "-m", "congress_sync"]
