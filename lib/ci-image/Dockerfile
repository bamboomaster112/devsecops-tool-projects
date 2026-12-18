# Job image for the CI runners used by the Series 2 labs (Gitea Actions and act).
# Node runs JavaScript actions such as actions/checkout; Git, Python and jq run the job scripts;
# Gitleaks and Hadolint are copied in from their official images.
FROM zricethezav/gitleaks:v8.30.1 AS gitleaks
FROM hadolint/hadolint:v2.16.1 AS hadolint

FROM node:24-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl jq python3 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=hadolint /bin/hadolint /usr/local/bin/hadolint
