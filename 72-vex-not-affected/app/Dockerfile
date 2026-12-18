FROM python:3.13-alpine
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --no-compile -r requirements.txt
COPY app.py ./
COPY templates/ templates/
USER 10001
ENTRYPOINT ["python", "/app/app.py"]
