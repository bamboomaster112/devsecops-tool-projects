# The runner for docker-bench-security: the same packages as the upstream image on a current Alpine.
# The script itself is cloned at a pinned commit by run.sh and mounted read-only.
FROM alpine:3.22
RUN apk add --no-cache docker-cli iproute2 jq dumb-init >/dev/null
ENTRYPOINT ["/usr/bin/dumb-init", "/bin/sh", "/opt/docker-bench/docker-bench-security.sh"]
