# njsscan (and the Semgrep version it pins) in a small Python image.
FROM python:3.12-slim
RUN pip install --no-cache-dir --disable-pip-version-check njsscan==1.0.2
ENTRYPOINT ["njsscan"]
