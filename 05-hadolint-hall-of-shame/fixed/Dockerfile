# Every lesson from the hall of shame, applied to one small Python service.
FROM docker.io/library/python:3.13-slim

LABEL owner="platform-team@example.com" \
      org.opencontainers.image.source="https://github.com/example/notes"

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Pinned Python packages, no pip cache.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

# A real user, and COPY instead of ADD. USER uses the numeric UID so Kubernetes
# runAsNonRoot can verify it without reading /etc/passwd (DL3066).
RUN useradd --create-home --uid 10001 app
WORKDIR /home/app
COPY --chown=app:app app.py ./

USER 10001
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"]
EXPOSE 8000
CMD ["python", "app.py"]
