# expect: DL3020
# why: ADD silently unpacks archives and can fetch URLs; COPY does exactly one obvious thing.
FROM python:3.13-slim
ADD app.py /app/app.py
CMD ["python", "/app/app.py"]
