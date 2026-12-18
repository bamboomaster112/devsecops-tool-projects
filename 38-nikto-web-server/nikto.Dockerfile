# Nikto 2.6.1 from its Git tag, checked against the tag's commit, on Alpine's Perl.
FROM alpine:3.22
ARG NIKTO_TAG=2.6.1
ARG NIKTO_COMMIT=d201dac320fc5187eac75e723dd07a716196ec5a
RUN apk add --no-cache perl perl-net-ssleay perl-io-socket-ssl perl-xml-writer perl-json git \
 && git clone -q --depth 1 -b "$NIKTO_TAG" https://github.com/sullo/nikto /opt/nikto \
 && test "$(git -C /opt/nikto rev-parse HEAD)" = "$NIKTO_COMMIT" \
 && rm -rf /opt/nikto/.git && apk del git
WORKDIR /opt/nikto/program
ENTRYPOINT ["perl", "nikto.pl"]
