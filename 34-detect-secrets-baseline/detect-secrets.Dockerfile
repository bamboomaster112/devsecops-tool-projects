# detect-secrets (Yelp) in a small Python image, with git for the pre-commit hook steps.
FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends git >/dev/null && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir --disable-pip-version-check detect-secrets==1.5.0
WORKDIR /src
