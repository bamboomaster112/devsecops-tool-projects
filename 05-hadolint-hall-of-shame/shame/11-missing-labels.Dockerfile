# needs-config: run with ../hadolint.yaml
# expect: DL3049
# why: without an owner and a source URL, nobody knows who must patch this image when the next
#      CVE lands. hadolint.yaml makes both labels mandatory.
FROM python:3.13-slim
LABEL org.opencontainers.image.source="https://github.com/example/notes"
CMD ["python", "--version"]
