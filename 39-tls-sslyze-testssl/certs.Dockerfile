# OpenSSL 3.5 from Alpine: it can set a certificate's dates (-not_before, -not_after) directly.
FROM alpine:3.22
RUN apk add --no-cache openssl
WORKDIR /certs
