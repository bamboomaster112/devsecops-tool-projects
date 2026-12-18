#!/usr/bin/env bash
# Project 52 - ASVS controls as code: ten OWASP ASVS 5.0 requirements for cookies and browser security
# headers, written as a CinC Auditor profile and run against a live HTTPS app in three versions.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker python3
OUT="$(out_dir "$HERE")"
AUDITOR_IMAGE="cincproject/auditor:7.3.4"; APP_IMAGE="python:3.13-slim"; NET="kbx52-net"
T0=$(date +%s)

cleanup() { docker rm -f kbx52-shop >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
deploy() {  # deploy <legacy|partial|fixed>: the shop on the lab network, reachable as https://shop:8443
  docker rm -f kbx52-shop >/dev/null 2>&1
  docker run -d --name kbx52-shop --network "$NET" --network-alias shop -e APP_MODE="$1" \
    -v "$HERE/app:/app:ro" -v "$OUT/tls:/tls:ro" "$APP_IMAGE" python /app/app.py >/dev/null
  for _ in $(seq 20); do docker logs kbx52-shop 2>&1 | grep -q 'on https' && return 0; sleep 0.5; done; return 1
}
audit() {  # audit <report> [options]: exit code in $RC, JSON report in out/
  # The auditor trusts the lab's certificate through SSL_CERT_FILE, so TLS is verified, not skipped.
  docker run --rm --network "$NET" -e SSL_CERT_FILE=/tls/cert.pem -v "$OUT/tls:/tls:ro" -v "$OUT/profile:/profile" \
    -v "$OUT:/out" "$AUDITOR_IMAGE" exec /profile --reporter "json:/out/$1.json" --no-color "${@:2}" >/dev/null 2>"$OUT/$1.err"
  RC=$?
}
r() { python3 "$HERE/asvs_report.py" "$OUT/$1.json" "${@:2}"; }
peek() { docker exec kbx52-shop python /app/peek.py "$@" | sed 's/^/      /'; }

banner "Project 52 - ASVS controls as code" \
       "Ten ASVS 5.0 requirements for cookies and security headers, tested against a running app, in every response."
fact "OWASP ASVS 5.0.0 (May 2025) renumbered everything: cookie and header requirements moved to V3, Web Frontend Security."
fact "ASVS 5.0 calls X-Frame-Options obsolete: clickjacking protection means CSP frame-ancestors (requirement 3.4.6)."

step "0. The profile, a certificate and the shop"
docker image inspect "$AUDITOR_IMAGE" >/dev/null 2>&1 || quiet docker pull "$AUDITOR_IMAGE"
docker image inspect "$APP_IMAGE" >/dev/null 2>&1 || quiet docker pull "$APP_IMAGE"
mkdir -p "$OUT/tls"; cp -r "$HERE/kbx-asvs-v3" "$OUT/profile"   # the auditor writes inspec.lock into the profile
docker run --rm --user "$(id -u):$(id -g)" --entrypoint openssl -v "$OUT/tls:/tls" "$AUDITOR_IMAGE" req -x509 \
  -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj /CN=shop -addext subjectAltName=DNS:shop \
  -keyout /tls/key.pem -out /tls/cert.pem >/dev/null 2>&1
docker network rm "$NET" >/dev/null 2>&1; docker network create "$NET" >/dev/null
deploy legacy
note "kbx-asvs-v3: 10 controls from ASVS 5.0.0 V3.3 (Cookie Setup) and V3.4 (Browser Security Mechanism Headers)."
note "Each control carries its ASVS ID, level and CWE as tags; the asvs_level input decides which ones run."
note "Header controls test four paths, one of them a 404: the standard says every response, so errors count."
note "The shop runs on a private Docker network over HTTPS with a certificate made for this run (P-256, 7 days)."
docker run --rm -v "$OUT/profile:/profile" "$AUDITOR_IMAGE" check /profile --no-color > "$OUT/check.txt" 2>&1
check "cinc-auditor check: the profile is valid" grep -q "No errors, warnings, or offenses" "$OUT/check.txt"

step "1. The legacy shop at ASVS level 1, then level 2"
audit legacy-L1 --input asvs_level=1
r legacy-L1
note "Level 1: $(r legacy-L1 --count FAIL) requirements fail, $(r legacy-L1 --count skipped) are skipped as level 2 (exit code $RC)."
expect_eq "level 1 requirements the legacy shop fails" "$(r legacy-L1 --count FAIL)" 3
audit legacy-L2
r legacy-L2
note "Level 2: $(r legacy-L2 --count FAIL) of 10 fail (exit code $RC)."
expect_eq "level 2 requirements the legacy shop fails" "$(r legacy-L2 --count FAIL)" 10

step "2. What the failures look like on the wire"
peek POST https://shop:8443/login
peek GET https://shop:8443/api/me https://evil.example
peek GET https://shop:8443/
note "The session token is in the login response body too, so a script can read it even if the cookie becomes HttpOnly."
note "Any website the user visits can call /api/me with the user's cookie and read the answer: the Origin is echoed back."
note "X-Frame-Options: DENY was this shop's only protection, and ASVS 5.0 no longer accepts it."
check "the token also travels in the login response body" bash -c "python3 '$HERE/asvs_report.py' '$OUT/legacy-L2.json' --where asvs-3.3.4 | grep -q body"
check "CORS trusts https://evil.example" test "$(r legacy-L2 --status asvs-3.4.2)" = FAIL

step "3. The partial fix: headers added by the page helper"
deploy partial
audit partial
r partial
peek GET https://shop:8443/
peek GET https://shop:8443/no-such-page
note "Cookies and CORS are fixed. The headers are there on pages, but the 404 page is built by a different code path."
note "HSTS lasts one day (max-age=86400): a browser that has not visited for a day can be downgraded again."
check "all four cookie requirements pass" test "$(r partial --where asvs-3.3.1)$(r partial --where asvs-3.3.2)$(r partial --where asvs-3.3.3)$(r partial --where asvs-3.3.4)" = ""
expect_eq "where nosniff is missing" "$(r partial --where asvs-3.4.4)" "/no-such-page"
check "HSTS fails on the home page too (one day is not a year)" bash -c "python3 '$HERE/asvs_report.py' '$OUT/partial.json' --where asvs-3.4.1 | grep -qE '^/ |^/$'"

step "4. The fix: one place for the headers"
deploy fixed
audit fixed
r fixed
peek GET https://shop:8443/no-such-page
note "The headers are added in end_headers(), which every response goes through, errors included."
expect_eq "requirements the fixed shop fails" "$(r fixed --count FAIL)" 0
expect_eq "cinc-auditor exit code" "$RC" 0

note "finished in $(( $(date +%s) - T0 ))s; JSON reports are in out/"
summary "Project 52 - ASVS controls as code"
