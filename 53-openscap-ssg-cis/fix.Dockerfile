# The fix script oscap generated, applied at build time: the hardened image is rebuilt, not patched by hand.
ARG IMAGE
FROM ${IMAGE}
COPY fix.sh /tmp/fix.sh
RUN apt-get update -qq && bash /tmp/fix.sh >/tmp/fix.log 2>&1 && rm -rf /tmp/fix.sh /var/lib/apt/lists/*
