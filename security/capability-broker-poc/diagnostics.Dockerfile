ARG RUNTIME_IMAGE
FROM ${RUNTIME_IMAGE}
USER 0
RUN pip install --no-cache-dir 'CyVer==2.0.2' 'pandas==2.2.3' 'regex==2024.11.6' 'numpy==2.5.3' 'tzdata==2026.4'
USER 1000:1000
