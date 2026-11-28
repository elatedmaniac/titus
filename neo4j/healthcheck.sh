#!/bin/bash
# Healthcheck of congress-graph and offshore-graph (docs/encryption.md): bolt completes a
# TLS 1.3 handshake, and the certificate it presents verifies under the project CA for this
# container's own name. A server that stopped, serves no TLS, or serves an expired or foreign
# certificate is unhealthy. No password is sent.
set -euo pipefail
exec openssl s_client -connect localhost:7687 -tls1_3 \
  -CAfile /certs/ca.crt -verify_hostname "$(hostname)" -verify_return_error \
  </dev/null >/dev/null 2>&1
