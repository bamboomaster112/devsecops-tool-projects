# The web app's image, as an attacker who found a remote code execution bug sees it: a shell, and a kubectl that
# someone added for a debugging session and never removed.
FROM registry.k8s.io/kubectl:v1.37.4 AS kubectl
FROM alpine:3.22
COPY --from=kubectl /bin/kubectl /usr/local/bin/kubectl
USER 10001
CMD ["sleep", "infinity"]
