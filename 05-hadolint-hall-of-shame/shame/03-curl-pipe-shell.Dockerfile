# expect: DL4006
# why: piping a download into a shell runs whatever the server returns, and without pipefail a
#      failed download still "succeeds". This is the Codecov pattern.
FROM debian:12-slim
RUN curl -fsSL https://example.com/install.sh | bash
