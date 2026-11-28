# Loki's image has no shell and no HTTP client since 3.5, so a compose health check has
# nothing to run. This adds one static binary that can only probe /ready on loopback
# (healthcheck.go). A busybox applet would do the job too, but busybox is one multi-call
# binary: copied in under any name it is also a shell, which this image is built not to have.
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS probe
WORKDIR /src
COPY healthcheck.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /healthcheck healthcheck.go

# Pin the Loki runtime image by digest.
FROM grafana/loki:3.7.10@sha256:b43c257ccfc925d4a50b8717cac61a3b51df8c48d01847936057e5c4075a24a7

COPY --from=probe /healthcheck /usr/local/bin/healthcheck

# The image's own non-root user, stated so the container policy can read it.
USER 10001
