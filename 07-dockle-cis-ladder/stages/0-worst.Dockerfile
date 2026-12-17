# Rung 0: everything wrong at once.
FROM python:3.13-slim-bookworm
ENV DB_PASSWORD=changeme-not-a-real-password
ADD app.py /app/app.py
RUN apt-get update
RUN apt-get install -y --no-install-recommends sudo
RUN sudo true
RUN useradd --create-home app && passwd -d app
COPY id_rsa /root/.ssh/id_rsa
WORKDIR /app
CMD ["python", "app.py"]
