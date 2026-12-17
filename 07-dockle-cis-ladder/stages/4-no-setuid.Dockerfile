# Rung 4: strip setuid/setgid bits, so no program in the image can raise privileges.
FROM python:3.13-slim-bookworm
RUN useradd --create-home --uid 10001 app \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} +
WORKDIR /app
COPY --chown=app:app app.py /app/app.py
USER app
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"]
CMD ["python", "app.py"]
