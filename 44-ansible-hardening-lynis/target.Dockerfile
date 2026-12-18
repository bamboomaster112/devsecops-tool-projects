# The server to harden: Ubuntu 24.04 with SSH and Python (for Ansible), and Lynis 3.1.7 to measure it.
# The apt lists stay in the image: the hardening role installs packages without updating the cache first.
FROM ubuntu:24.04
ARG LYNIS_TAG=3.1.7
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      openssh-server python3 python3-apt git ca-certificates procps >/dev/null \
 && git clone -q --depth 1 -b "$LYNIS_TAG" https://github.com/CISOfy/lynis /opt/lynis \
 && rm -rf /opt/lynis/.git \
 && mkdir -p /run/sshd /root/.ssh && chmod 700 /root/.ssh
CMD ["/usr/sbin/sshd", "-D", "-e"]
