# The server to audit: Ubuntu 24.04 with OpenSSH, as a busy admin left it.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      openssh-server telnet >/dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && sed -i 's/^#\?PermitRootLogin .*/PermitRootLogin yes/; s/^#\?PasswordAuthentication .*/PasswordAuthentication yes/; s/^#\?X11Forwarding .*/X11Forwarding yes/' /etc/ssh/sshd_config \
 && useradd -o -u 0 -g 0 -M -s /bin/bash svc-backup \
 && chmod 0644 /etc/shadow
CMD ["sleep", "infinity"]
