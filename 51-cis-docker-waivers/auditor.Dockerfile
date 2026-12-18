# CinC Auditor 7 with the docker resources (InSpec 7 moved them into a separate gem) and the Docker CLI,
# which the CIS Docker profile and the docker resource call.
FROM docker:29.10.2-cli AS cli
FROM cincproject/auditor:7.3.4
COPY --from=cli /usr/local/bin/docker /usr/local/bin/docker
RUN /opt/cinc-auditor/embedded/bin/gem install --no-document inspec-docker-resources -v 7.1.8 >/dev/null
