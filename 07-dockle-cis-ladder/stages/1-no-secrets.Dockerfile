# Rung 1: no credentials in ENV, no key files in the image.
FROM python:3.13-slim-bookworm
ADD app.py /app/app.py
RUN apt-get update
RUN apt-get install -y --no-install-recommends sudo
RUN sudo true
RUN useradd --create-home app && passwd -d app
WORKDIR /app
CMD ["python", "app.py"]
