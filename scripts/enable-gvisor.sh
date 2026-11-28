#!/usr/bin/env bash
# Install gVisor and register its Docker runtime.
set -euo pipefail

ARCH="$(uname -m)"
URL="https://storage.googleapis.com/gvisor/releases/release/latest/${ARCH}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "==> Downloading runsc for ${ARCH}"
cd "$TMP"
for f in runsc containerd-shim-runsc-v1; do
  curl -fsSL -O "${URL}/${f}" -O "${URL}/${f}.sha512"
done

# Verify the downloaded runtime before installing it.
echo "==> Verifying checksums"
sha512sum -c runsc.sha512 containerd-shim-runsc-v1.sha512

echo "==> Installing to /usr/local/bin (needs sudo)"
sudo install -o root -g root -m 0755 -t /usr/local/bin runsc containerd-shim-runsc-v1

# `runsc install` merges a "runtimes" entry into /etc/docker/daemon.json rather
# than overwriting it — the existing log-driver / dns / bip settings survive.
echo "==> Registering the runtime with Docker"
sudo runsc install

echo "==> /etc/docker/daemon.json is now:"
sudo cat /etc/docker/daemon.json

cat <<'NOTE'

==> NEXT STEP (not automatic — it restarts every container):

    sudo systemctl restart docker

    Then verify:
      docker info --format '{{.Runtimes}}'          # expect runsc listed
      docker run --rm --runtime=runsc alpine uname -a   # expect a gVisor kernel string

    Then bring the stack back up:
      docker compose up -d

NOTE
