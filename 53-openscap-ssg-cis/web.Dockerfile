# The web image as it was handed over: Apache, plus tools left in "for debugging" from an old VM build
# script. Nothing here is unusual, and CIS Level 1 asks for most of it to go.
FROM ubuntu:24.04
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      apache2 openssh-server sudo cron rsync telnet ftp talk nis >/dev/null \
 && rm -rf /var/lib/apt/lists/*
