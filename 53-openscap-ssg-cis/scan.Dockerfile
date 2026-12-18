# A throwaway layer with the OpenSCAP scanner on top of the image under test. The scan runs inside it,
# the way oscap runs on a server, and the image that ships never contains the scanner.
ARG IMAGE
FROM ${IMAGE}
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openscap-scanner >/dev/null \
 && rm -rf /var/lib/apt/lists/*
