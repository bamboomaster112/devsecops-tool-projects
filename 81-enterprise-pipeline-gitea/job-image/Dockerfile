# Job image for project 81's pipeline: the Series 2 CI image (Node, Git, Python, jq, Gitleaks, Hadolint)
# plus the Docker CLI (the job builds and runs the image through the host's Docker), Semgrep and Bandit,
# and the checksum-verified Trivy, OSV-Scanner and Nuclei binaries that setup/ installed on this box.
FROM docker:29.10.2-cli AS dockercli

FROM kbx-ci:1
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/sec \
 && /opt/sec/bin/pip install --no-cache-dir --disable-pip-version-check \
      semgrep==1.186.0 bandit==1.9.4 bandit-sarif-formatter==1.1.1
ENV PATH=/opt/sec/bin:$PATH
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY bin/ /usr/local/bin/
