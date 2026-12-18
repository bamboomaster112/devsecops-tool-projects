#!/bin/sh
# Runs inside the OpenSSL 3.5 container (certs.Dockerfile), in /certs.
# A lab CA, an expired RSA certificate (2024) and a valid ECDSA certificate (90 days) for kbx39-web.
set -e
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem \
  -subj "/CN=KBX Lab 39 CA" -days 3650 -set_serial 0x39 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
cat > leaf.ext <<EXT
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:kbx39-web
authorityKeyIdentifier=keyid
subjectKeyIdentifier=hash
EXT
openssl req -newkey rsa:2048 -nodes -keyout old.key -subj "/CN=kbx39-web" -out old.csr 2>/dev/null
openssl x509 -req -in old.csr -CA ca.pem -CAkey ca.key -set_serial 0x3901 \
  -not_before 20240101000000Z -not_after 20250101000000Z -extfile leaf.ext -out old.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout new.key -subj "/CN=kbx39-web" -out new.csr 2>/dev/null
openssl x509 -req -in new.csr -CA ca.pem -CAkey ca.key -set_serial 0x3902 -days 90 -extfile leaf.ext -out new.pem 2>/dev/null
rm -f ./*.csr leaf.ext
for c in old new; do printf '%s.pem  ' "$c"; openssl x509 -in "$c.pem" -noout -enddate -ext keyUsage 2>/dev/null | head -1; done
