# Loki's image has no shell and no HTTP client since 3.5, so a compose health check has
# nothing to run. This adds one static binary that can only probe /ready on loopback
# (healthcheck.go). A busybox applet would do the job too, but busybox is one multi-call
# binary: copied in under any name it is also a shell, which this image is built not to have.
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS probe
WORKDIR /src
COPY healthcheck.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /healthcheck healthcheck.go

# Pin the Loki runtime image by digest.
FROM grafana/loki:3.7.11@sha256:4c86f2ad5003304c8da84d29da2279b04eb999d716f8089c88e4fa4a44b0781e

COPY --from=probe /healthcheck /usr/local/bin/healthcheck

# The image's own non-root user, stated so the container policy can read it.
USER 10001
