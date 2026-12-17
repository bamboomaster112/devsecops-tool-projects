# expect: DL3007
# why: ":latest" is a moving target. The image you tested is not the image you ship next week.
FROM python:latest
CMD ["python", "--version"]
