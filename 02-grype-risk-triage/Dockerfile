# "Legacy billing" service: an old base image plus a lib/ folder of Java libraries.
# The jars are decoys built by lib/decoy_jar.py: Maven metadata only, no code.
ARG BASE=python:3.8-slim
FROM ${BASE}
COPY lib/ /opt/billing/lib/
CMD ["python3", "-c", "print('billing service placeholder')"]
