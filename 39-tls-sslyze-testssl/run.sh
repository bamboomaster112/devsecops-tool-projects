#!/usr/bin/env bash
# Project 39 - Grade a bad TLS setup with SSLyze and testssl.sh: TLS 1.0, CBC ciphers without forward
# secrecy and an expired certificate; then the TLSRef (formerly Mozilla) intermediate profile.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq
OUT="$(out_dir "$HERE")"
NET="kbx-lab39"; WEB="kbx39-web"
SSLYZE_IMAGE="kbx-sslyze:7.0.1"; OPENSSL_IMAGE="kbx-lab39-openssl:1"; NGINX_IMAGE="nginx:1.28-alpine"
TESTSSL_IMAGE="ghcr.io/testssl/testssl.sh@sha256:58f2a1aeca252dbc41b2cac0b04ddda1819ffcadbc60bc873f27b29eb61692dd"  # 3.2.5
T0=$(date +%s)

cleanup() { docker rm -f "$WEB" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
serve() {  # serve <nginx config>
  docker rm -f "$WEB" >/dev/null 2>&1
  docker run -d --name "$WEB" --network "$NET" -v "$OUT/certs:/certs:ro" \
    -v "$1:/etc/nginx/conf.d/default.conf:ro" "$NGINX_IMAGE" >/dev/null && sleep 1
}
sslyze() {  # sslyze <name>: compliance with the TLSRef intermediate profile, trusting the lab CA
  docker run --rm --network "$NET" -v "$OUT/certs:/certs:ro" "$SSLYZE_IMAGE" \
    --tls_config intermediate --certinfo_ca_file /certs/ca.pem "$WEB:443" > "$OUT/sslyze-$1.txt" 2>&1
}
testssl() {  # testssl <name>: the full default run, about two minutes
  docker run --rm --network "$NET" -u "$(id -u):$(id -g)" -v "$OUT/certs:/certs:ro" -v "$OUT:/out" "$TESTSSL_IMAGE" \
    --quiet --color 0 --add-ca /certs/ca.pem --jsonfile "/out/testssl-$1.json" "$WEB:443" > "$OUT/testssl-$1.txt" 2>&1
}
compliance() { sed -n '/COMPLIANCE AGAINST/,$p' "$OUT/sslyze-$1.txt" | grep -iE 'compliant|^ +\* ' | sed -E 's/^ +/    /' | cut -c1-118; }
tfind() { jq -r --arg id "$2" '.[] | select(.id == $id) | .finding' "$OUT/testssl-$1.json" | head -1; }
summary_lines() {
  for id in TLS1 TLS1_1 TLS1_2 TLS1_3 cert_expirationStatus cert_chain_of_trust HSTS BEAST LUCKY13 overall_grade; do
    v="$(tfind "$1" "$id")"; [[ -z "$v" && $id == HSTS ]] && v="$(tfind "$1" HSTS_time)"
    printf '    %-22s %s\n' "$id" "${v:0:90}"
  done
  jq -r '.[] | select(.id | startswith("grade_cap_reason")) | "    \(.id)     \(.finding)"' "$OUT/testssl-$1.json"
}

banner "Project 39 - Grade a bad TLS setup" \
       "SSLyze checks a server against a TLS profile; testssl.sh grades it. Then the fix brings both to green."
fact "Mozilla's Server Side TLS guidelines now live at TLSRef, a community project; SSLyze 7 checks servers against its profiles."
fact "testssl.sh is a single Bash script that ships its own OpenSSL build, so it can still test ciphers that modern OpenSSL dropped."

step "0. A lab CA, two certificates and the server as found"
for i in "$SSLYZE_IMAGE:sslyze" "$OPENSSL_IMAGE:certs"; do
  img="${i%:*}"; df="${i##*:}"
  docker image inspect "$img" >/dev/null 2>&1 || quiet docker build -t "$img" -f "$HERE/$df.Dockerfile" "$HERE"
done
for img in "$NGINX_IMAGE" "$TESTSSL_IMAGE"; do docker image inspect "$img" >/dev/null 2>&1 || quiet docker pull "$img"; done
mkdir -p "$OUT/certs"
docker run --rm -u "$(id -u):$(id -g)" -v "$OUT/certs:/certs" -v "$HERE/make-certs.sh:/make-certs.sh:ro" "$OPENSSL_IMAGE" sh /make-certs.sh | sed 's/^/    /'
note "old.pem: RSA 2048, expired on 1 January 2025.  new.pem: ECDSA P-256, valid for 90 days. Both signed by the lab CA."
docker network create "$NET" >/dev/null 2>&1
serve "$HERE/nginx-before.conf"
grep -E 'ssl_(protocols|ciphers|certificate )' "$HERE/nginx-before.conf" | sed 's/^ */      /'
check "the server answers on 443" bash -c "docker run --rm --network $NET $OPENSSL_IMAGE openssl s_client -connect $WEB:443 </dev/null 2>/dev/null | grep -q CONNECTED"

step "1. SSLyze: compliance with the intermediate profile"
sslyze before; rc=$?
compliance before
note "SSLyze exit code $rc. The lab CA is passed with --certinfo_ca_file, so the only certificate problem is the expiry."
check "SSLyze reports the server as not compliant" bash -c "test $rc -ne 0 && grep -q 'Not compliant' '$OUT/sslyze-before.txt'"
check "the profile failures include the certificate, TLS versions and ciphers" \
  bash -c "grep -q 'certificate_path_validation' '$OUT/sslyze-before.txt' && grep -q 'tls_versions' '$OUT/sslyze-before.txt' && grep -q ' ciphers:' '$OUT/sslyze-before.txt'"

step "2. testssl.sh: the full test and a grade"
testssl before
summary_lines before
note "The grade follows SSL Labs' rating guide: an expired certificate caps it at T, TLS 1.0 and 1.1 would cap it at B."
expect_eq "testssl.sh grade" "$(tfind before overall_grade)" "T"
expect_eq "TLS 1.0" "$(tfind before TLS1)" "offered (deprecated)"
expect_eq "certificate" "$(tfind before cert_expirationStatus)" "expired"

step "3. The fix: TLS 1.2 and 1.3, forward secrecy, a valid certificate, HSTS"
serve "$HERE/nginx-after.conf"
note "nginx-after.conf follows the TLSRef intermediate profile and puts the hybrid post-quantum group X25519MLKEM768 first."
sslyze after; rc=$?
compliance after
grep -E 'Post-Quantum Key Exchange|Supported Post-Quantum groups' "$OUT/sslyze-after.txt" | sed -E 's/^ +/    /; s/(group)\. It is .*/\1./'
testssl after
summary_lines after
expect_eq "SSLyze exit code" "$rc" 0
expect_eq "testssl.sh grade" "$(tfind after overall_grade)" "A+"
check "TLS 1.0 and 1.1 are gone" bash -c "test \"\$(jq -r '.[] | select(.id == \"TLS1\" or .id == \"TLS1_1\") | .finding' '$OUT/testssl-after.json' | sort -u)\" = 'not offered'"

note "finished in $(( $(date +%s) - T0 ))s; SSLyze text and testssl.sh text and JSON reports are in out/"
summary "Project 39 - SSLyze and testssl.sh"
