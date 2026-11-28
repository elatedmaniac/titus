# Prepare writable Alloy state for its non-root user.
FROM busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS mkdir
RUN mkdir -p /alloy-data

# Pin the Alloy runtime image by digest.
FROM grafana/alloy@sha256:9acc2529bc1edb7f5b2bd801dd8334ebc80c158e3a9e5526ecd7c9a273d43189

COPY --from=mkdir --chown=10005:10005 /alloy-data /alloy-data

# The collector has no daemon socket and needs no socket group membership.
USER 10005:10005
