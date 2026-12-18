# Renovate's image installs npm on demand through the GitHub API, which needs a token on most networks.
# This adds npm from the official Node image instead, and tells Renovate to use the tools it finds.
FROM node:24-bookworm-slim AS node
FROM renovate/renovate:45.41.3
USER root
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm
USER 12021
ENV RENOVATE_BINARY_SOURCE=global
