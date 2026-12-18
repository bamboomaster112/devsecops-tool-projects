# ZAP 2.17.1 "bare" image (pinned by digest) plus the beta passive scan rules, which the stable image
# also ships. The bare image is about 950 MB; the stable image is about 3.5 GB.
FROM ghcr.io/zaproxy/zaproxy@sha256:e9421ba95e28b0a901738be36ef3bc5697844185b839e1ae12ff1089a85821bc
ADD --chown=1000:1000 --checksum=sha256:a979f7cd5d8be10e0338b417e006ec1e2f6ec79101010d570ddb5199892e921b \
    https://github.com/zaproxy/zap-extensions/releases/download/pscanrulesBeta-v50/pscanrulesBeta-beta-50.zap /zap/plugin/
