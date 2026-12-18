#!/usr/bin/env bash
# Project 30 - Bearer: where does personal data flow?
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need jq bearer
OUT="$(out_dir "$HERE")"
# Bearer scans the files Git tracks when it runs inside a Git repository, so the copies it scans live outside it
SCAN="$(mktemp -d /tmp/kbx-lab30.XXXXXX)"
trap 'rm -rf "$SCAN"' EXIT
T0=$(date +%s)

# scan <dir> <report> <out.json> [args]: exit code in RC
scan() { local d="$1" r="$2" o="$3"; shift 3
  (cd "$d" && bearer scan . --quiet --hide-progress-bar --disable-version-check --report "$r" --format json --output "$o" "$@" >/dev/null 2>&1); RC=$?
}
privacy_table() {
  printf '    %-18s %-8s %9s %6s %7s\n' "data type" subject "found in" high medium
  jq -r '.subjects[] | [.name, .subject_name, .detection_count, .high_risk_failure_count, .medium_risk_failure_count] | @tsv' "$1" |
    while IFS=$'\t' read -r n s d h m; do printf '    %-18s %-8s %9s %6s %7s\n' "$n" "$s" "$d" "$h" "$m"; done
}
security_table() {
  jq -r 'to_entries[] | .key as $s | .value[] | [$s, .id, "\(.filename):\(.line_number)", .title] | @tsv' "$1" |
    while IFS=$'\t' read -r s i l t; do printf '    %-7s %-37s %-17s %s\n' "$s" "$i" "$l" "$(cut -c1-48 <<<"$t")"; done
}

banner "Project 30 - Bearer: where does personal data flow?" \
       "Find the personal data in your code, see where it goes, and stop it reaching logs, tokens and third parties."
fact "Bearer classifies data by the names in your code: fields like email, dateOfBirth or allergies become data types."
fact "Its privacy report lists data types and the services they reach: a starting point for a GDPR record of processing."

step "0. A clinic's booking API"
cp -r "$HERE/app" "$HERE/app-fixed" "$OUT/"
cp -r "$HERE/app" "$HERE/app-fixed" "$SCAN/"
note "patients.js: a Patient has $(grep -oE 'constructor\(\{[^}]*\}' "$OUT/app/src/patients.js" | sed 's/constructor({ *//; s/ *}$//')."
note "server.js, POST /appointments, sends that data to:"
grep -nE 'logger\.info|analytics\.track|Sentry\.setUser|jwt\.sign|res\.cookie|manageUrl' "$OUT/app/src/server.js" |
  sed -E 's/^([0-9]+): */      server.js:\1  /' | cut -c1-112
check "the app has the six destinations shown above" test "$(grep -cE 'logger\.info|analytics\.track|Sentry\.setUser|jwt\.sign|res\.cookie|manageUrl' "$OUT/app/src/server.js")" -eq 6

step "1. The privacy report: what personal data, and where it goes"
scan "$SCAN/app" privacy "$OUT/privacy-before.json"
privacy_table "$OUT/privacy-before.json"
note "third parties seen: $(jq -r '[.third_party[].third_party] | unique | join(", ")' "$OUT/privacy-before.json") (from package.json); Segment shows up through its rule in step 2."
note "\"high\" and \"medium\" count the rules each data type fails, for example ending up in a log or a token."
check "health data is classified" jqt '[.subjects[] | select(.name == "Health Records")] | length == 1' "$OUT/privacy-before.json"

step "2. The security report: personal data where it should not be"
scan "$SCAN/app" security "$OUT/security-before.json"; rc=$RC
security_table "$OUT/security-before.json"
note "Bearer exit code $rc. The JWT is only signed, not encrypted: anyone holding it can read the e-mail and allergies."
expect_eq "Bearer exit code" "$rc" 1
check "the JWT, the logger and Segment are flagged" jqt '[.[][].id] | (index("javascript_lang_jwt") and index("javascript_lang_logger") and index("javascript_third_parties_segment"))' "$OUT/security-before.json"

step "3. What Bearer did not flag"
for pat in 'Sentry\.setUser' 'res\.cookie' 'manageUrl'; do
  l=$(grep -nE "$pat" "$OUT/app/src/server.js" | cut -d: -f1)
  hit=$(jq --argjson l "$l" '[.[][] | select(.line_number == $l)] | length' "$OUT/security-before.json")
  printf '    server.js:%-3s %-52s findings: %s\n' "$l" "$(sed -n "${l}p" "$OUT/app/src/server.js" | sed 's/^ *//' | cut -c1-52)" "$hit"
done
note "The e-mail goes to Sentry with the patient's name, into a cookie, and into a URL that ends up in access logs."
note "Bearer's rules know many libraries and patterns, not all of them: the report is a strong start, not the whole review."
expect_eq "findings on these three lines" "$(for pat in 'Sentry\.setUser' 'res\.cookie' 'manageUrl'; do l=$(grep -nE "$pat" "$OUT/app/src/server.js" | cut -d: -f1); jq --argjson l "$l" '[.[][] | select(.line_number == $l)] | length' "$OUT/security-before.json"; done | awk "{s+=\$1} END {print s}")" 0

step "4. The fix, a severity policy, and one accepted flow"
printf '    %-11s %s\n' logs "only a random booking id" \
  Segment "userId is an HMAC of the e-mail; no allergies, no date of birth" \
  Sentry "setUser({ id }) with the booking id; sendDefaultPii: false" \
  JWT "{ sub: bookingId } only" \
  "cookie, URL" "no e-mail cookie; the manage link uses the booking id" \
  headers "helmet() and no X-Powered-By"
note "Policy: fail on critical, high and medium; low findings are reviewed by hand."
note "bearer.ignore records the Segment flow, which is still personal data but accepted:"
jq -r '.[] | "      \(.author): \(.comment)"' "$OUT/app-fixed/bearer.ignore" | fold -s -w 104 | sed '2,$s/^/      /'
scan "$SCAN/app-fixed" security "$OUT/security-fixed.json" --severity critical,high,medium; rc=$RC
scan "$SCAN/app-fixed" security "$OUT/security-fixed-all.json"
note "medium and above: $(jq '[.[][]] | length' "$OUT/security-fixed.json") findings, exit code $rc. Low, reviewed:"
security_table "$OUT/security-fixed-all.json" | sed 's/^/  /'
note "  It flags any variable in a log line; this one is a random UUID, so it stays."
expect_eq "Bearer exit code with the policy" "$rc" 0
expect_eq "findings at medium or above" "$(jq '[.[][]] | length' "$OUT/security-fixed.json")" 0

step "5. The privacy report, after"
scan "$SCAN/app-fixed" privacy "$OUT/privacy-after.json"
privacy_table "$OUT/privacy-after.json"
note "Before: $(jq '.subjects | length' "$OUT/privacy-before.json") data types in flows, after: $(jq '.subjects | length' "$OUT/privacy-after.json"). The one left is the accepted, pseudonymised Segment id,"
note "and it should stay in the privacy report: accepted processing is still processing."
expect_eq "data types left in flows" "$(jq '.subjects | length' "$OUT/privacy-after.json")" 1

note "finished in $(( $(date +%s) - T0 ))s; privacy and security reports are in out/"
summary "Project 30 - Bearer"
