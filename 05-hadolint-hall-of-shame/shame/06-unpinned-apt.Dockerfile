# expect: DL3008,DL3015,DL3009
# why: unpinned packages make builds unreproducible; extra "recommended" packages and a kept
#      apt cache add attack surface and size for nothing.
FROM debian:12-slim
RUN apt-get update && apt-get install -y curl
