# Rung 2: COPY not ADD, no sudo, no package installs we do not need, no empty passwords.
FROM python:3.13-slim-bookworm
RUN useradd --create-home --uid 10001 app
WORKDIR /app
COPY app.py /app/app.py
CMD ["python", "app.py"]
