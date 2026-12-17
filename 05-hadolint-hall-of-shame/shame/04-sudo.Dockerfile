# expect: DL3004
# why: sudo in a build means the image ships with sudo and a way to become root later.
FROM debian:12-slim
RUN sudo apt-get install -y --no-install-recommends curl=7.88.1-10+deb12u12
