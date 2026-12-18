FROM python:3.13-slim
RUN apt-get update && apt-get install -y curl
ADD server.py /app/server.py
CMD python /app/server.py
