# The Ansible controller: Ansible 15.1.0 (ansible-core and the community collections the DevSec roles need)
# and the DevSec hardening collection 11.0.0 from its Git tag, checked against the tag's commit.
FROM python:3.13-slim
ARG DEVSEC_TAG=11.0.0
ARG DEVSEC_COMMIT=c60ead8a091cc41ce6d0cf1cd40fcc95027defce
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends openssh-client git >/dev/null \
 && pip install --no-cache-dir --disable-pip-version-check ansible==15.1.0 \
 && git clone -q --depth 1 -b "$DEVSEC_TAG" https://github.com/dev-sec/ansible-collection-hardening \
      /usr/share/ansible/collections/ansible_collections/devsec/hardening \
 && test "$(git -C /usr/share/ansible/collections/ansible_collections/devsec/hardening rev-parse HEAD)" = "$DEVSEC_COMMIT" \
 && rm -rf /usr/share/ansible/collections/ansible_collections/devsec/hardening/.git /var/lib/apt/lists/*
WORKDIR /work
