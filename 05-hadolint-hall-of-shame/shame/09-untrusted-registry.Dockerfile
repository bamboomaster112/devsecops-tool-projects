# needs-config: run with ../hadolint.yaml
# expect: DL3026
# why: a base image from a registry nobody reviewed is code from a stranger. hadolint.yaml lists
#      the registries this team trusts.
FROM quay.io/random-user/python:3.13
CMD ["python", "--version"]
