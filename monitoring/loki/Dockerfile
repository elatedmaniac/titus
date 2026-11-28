# Loki's image has no shell and no HTTP client since 3.5, so a compose health check has
# nothing to run. This adds one static binary that can only probe /ready on loopback
# (healthcheck.go). A busybox applet would do the job too, but busybox is one multi-call
# binary: copied in under any name it is also a shell, which this image is built not to have.
FROM golang:1.27-alpine@sha256:eb61c3873c97416fff0116553fff65d67a3549f72e11d9758849a689cdd8b523 AS probe
WORKDIR /src
COPY healthcheck.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /healthcheck healthcheck.go

# Pin the Loki runtime image by digest.
FROM grafana/loki:3.7.9@sha256:0db216b630ae1f348a1584c67f3cead8b4c1fc839169a39501db664744158e28

COPY --from=probe /healthcheck /usr/local/bin/healthcheck

# The image's own non-root user, stated so the container policy can read it.
USER 10001
