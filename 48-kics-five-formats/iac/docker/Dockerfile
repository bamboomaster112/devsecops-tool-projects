FROM python:latest
ADD https://example.com/tools/healthcheck.sh /usr/local/bin/healthcheck.sh
RUN apt-get update && apt-get install -y curl
COPY . /app
CMD ["python", "/app/main.py"]
