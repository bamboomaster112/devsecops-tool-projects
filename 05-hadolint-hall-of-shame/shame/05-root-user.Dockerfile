# expect: DL3002
# why: if the app is compromised, the attacker is root inside the container, one kernel bug
#      away from the host.
FROM python:3.13-slim
RUN useradd --create-home app
USER app
COPY app.py /home/app/
USER root
CMD ["python", "/home/app/app.py"]
