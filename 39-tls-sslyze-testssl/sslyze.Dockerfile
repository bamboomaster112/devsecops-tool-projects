# SSLyze in a small Python image.
FROM python:3.12-slim
RUN pip install --no-cache-dir --disable-pip-version-check sslyze==7.0.1
ENTRYPOINT ["sslyze"]
