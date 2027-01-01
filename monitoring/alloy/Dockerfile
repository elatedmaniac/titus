# Prepare writable Alloy state for its non-root user.
FROM busybox@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5 AS mkdir
RUN mkdir -p /alloy-data

# Pin the Alloy runtime image by digest.
FROM grafana/alloy@sha256:b209f37fad4426ba7ce4bc9911a5b4db3d369502543558845c7d3699fd48fb74

COPY --from=mkdir --chown=10005:10005 /alloy-data /alloy-data

# The collector has no daemon socket and needs no socket group membership.
USER 10005:10005
