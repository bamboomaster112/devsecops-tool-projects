# The delivered app for project 82: tiny, non-root, nothing but a heartbeat.
FROM alpine:3.22
ARG VERSION=1.0
LABEL org.opencontainers.image.version="$VERSION"
RUN adduser -D -u 10001 app
USER 10001
CMD ["sh", "-c", "while true; do date > /tmp/heartbeat; sleep 5; done"]
