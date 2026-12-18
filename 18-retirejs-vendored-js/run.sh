#!/usr/bin/env bash
# Project 18 - RetireJS: the vulnerable jQuery that npm audit never sees.
# npm audit reads package-lock.json. Libraries copied into a static folder are not in it.
# RetireJS fingerprints the files themselves, even renamed and without their banner.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq curl sha256sum
OUT="$(out_dir "$HERE")"
SITE="$OUT/site"
RETIRE="retire@5.2.5"
T0=$(date +%s)
ensure_ci_image

banner "Project 18 - RetireJS: the vulnerable jQuery that npm audit never sees" \
       "npm knows what package.json lists. RetireJS looks at the JavaScript files you actually ship."
fact "npm audit arrived with npm 6 in April 2018, built on the Node Security Platform that npm had just acquired."
fact "RetireJS, by Erlend Oftedal, dates from 2013: written for libraries \"downloaded and put in source control\"."

# fetch <name> <dest>: download a file listed in app/vendor.txt and check its SHA-256
fetch() {
  local url sha
  read -r _ url sha < <(awk -v n="$1" '$1==n' "$HERE/app/vendor.txt")
  curl -fsSL -o "$2" "$url" && echo "$sha  $2" | sha256sum -c --quiet
}
# retire_scan <dir under $SITE> <json out>: exit code in $RC
retire_scan() {
  (cd "$SITE" && in_node npx -y -q "$RETIRE" --path "$1" --outputformat json --outputpath "retire.json" >/dev/null 2>&1); RC=$?
  mv "$SITE/retire.json" "$2" 2>/dev/null || echo '{"data":[]}' > "$2"
}
retire_table() {
  jq -r '.data[] | (.file | sub("^.*/site/"; "")) as $f | .results[] |
         [$f, .component, .version, (.vulnerabilities | length),
          ([.vulnerabilities[].identifiers.CVE[]?] | unique | .[0:3] | join(" "))] | @tsv' "$1" \
    | while IFS=$'\t' read -r f c v n ids; do printf '    %-22s %-10s %-7s %2s  %s\n' "$f" "$c" "$v" "$n" "$ids"; done
}

step "0. The shop: npm manages the server, the browser code was copied in"
mkdir -p "$SITE/static/js"
cp "$HERE/app/package.json" "$HERE/app/server.js" "$SITE/" && cp "$HERE/app/static/index.html" "$SITE/static/"
fetch jquery.min.js "$SITE/static/js/jquery.min.js" && fetch bootstrap.min.js "$SITE/static/js/bootstrap.min.js"; fetched=$?
note "package.json lists: $(jq -r '.dependencies | to_entries | map("\(.key) \(.value)") | join(", ")' "$SITE/package.json")"
note "static/js holds:    jquery.min.js ($(head -c 60 "$SITE/static/js/jquery.min.js" | grep -oE 'v@?[0-9.]+' | tr -d '@')), bootstrap.min.js ($(grep -oE 'Bootstrap v[0-9.]+' "$SITE/static/js/bootstrap.min.js" | head -1))"
note "downloaded at run time and checked against the SHA-256 in app/vendor.txt"
expect_eq "both downloads match their recorded SHA-256" "$fetched" 0

step "1. npm audit: what package-lock.json knows about"
(cd "$SITE" && in_node npm install --package-lock-only --silent >/dev/null 2>&1)
(cd "$SITE" && in_node npm audit --json > "$OUT/npm-audit.json" 2>/dev/null); rc=$?
jq -r '.vulnerabilities | to_entries[] | [.key, .value.severity, (.value.range | .[0:24]), (if .value.isDirect then "direct" else "via " + ([.value.via[] | if type == "string" then . else .name end] | unique | join(",")) end)] | @tsv' "$OUT/npm-audit.json" \
  | while IFS=$'\t' read -r n s r how; do printf '    %-16s %-9s %-26s %s\n' "$n" "$s" "$r" "$how"; done
note "totals: $(jq -c '.metadata.vulnerabilities | {high, low, total}' "$OUT/npm-audit.json")"
check "npm audit exits non-zero" test "$rc" -ne 0
expect_eq "times jquery or bootstrap appear in the npm report" "$(jq '[.vulnerabilities | keys[] | select(test("jquery|bootstrap"))] | length' "$OUT/npm-audit.json")" 0

step "2. RetireJS: what is actually in static/js"
retire_scan static "$OUT/retire-static.json"
printf '    %-22s %-10s %-7s %2s  %s\n' file library version n "CVEs (first three)"
retire_table "$OUT/retire-static.json"
expect_eq "RetireJS exit code (13 = vulnerable library found)" "$RC" 13
check "it finds jQuery 1.8.1" jqt '[.data[].results[] | select(.component=="jquery" and .version=="1.8.1")] | length == 1' "$OUT/retire-static.json"
check "it finds Bootstrap 3.3.7" jqt '[.data[].results[] | select(.component=="bootstrap" and .version=="3.3.7")] | length == 1' "$OUT/retire-static.json"

step "3. Rename it, strip its banner: RetireJS still knows it"
mkdir -p "$SITE/hidden"
cp "$SITE/static/js/jquery.min.js" "$SITE/hidden/vendor-bundle.js"
sed '1s#^/\*!.*\*/##' "$SITE/static/js/jquery.min.js" > "$SITE/hidden/app.js"
note "hidden/vendor-bundle.js  same file, new name"
note "hidden/app.js            first line removed: $(tr -d '\n' < "$SITE/hidden/app.js" | head -c 48)..."
retire_scan hidden "$OUT/retire-hidden.json"
jq -r '.data[] | "    \(.file | sub("^.*/site/"; ""))  ->  \(.results[0].component) \(.results[0].version), detected by \(.results[0].detection)"' "$OUT/retire-hidden.json"
expect_eq "copies still identified as jQuery 1.8.1" "$(jq '[.data[].results[] | select(.version=="1.8.1")] | length' "$OUT/retire-hidden.json")" 2
rm -rf "$SITE/hidden"

step "4. Fix both sides, and meet an end-of-life library"
(cd "$SITE" && in_node npm install --package-lock-only --silent express@4 lodash@4 >/dev/null 2>&1)
(cd "$SITE" && in_node npm audit --json > "$OUT/npm-audit-fixed.json" 2>/dev/null); rc=$?
note "npm: express $(jq -r '.dependencies.express' "$SITE/package.json"), lodash $(jq -r '.dependencies.lodash' "$SITE/package.json") -> npm audit total $(jq '.metadata.vulnerabilities.total' "$OUT/npm-audit-fixed.json")"
fetch jquery-fixed.min.js "$SITE/static/js/jquery.min.js" && fetch bootstrap-fixed.min.js "$SITE/static/js/bootstrap.min.js"
retire_scan static "$OUT/retire-fixed.json"
note "static/js: jQuery 3.7.1 and Bootstrap 3.4.1, the last Bootstrap 3 release:"
retire_table "$OUT/retire-fixed.json"
expect_eq "npm audit after the upgrade" "$rc" 0
check "jQuery 3.7.1 is clean" jqt '[.data[].results[] | select(.component=="jquery")] | length == 0' "$OUT/retire-fixed.json"
check "Bootstrap 3.4.1 still has open advisories" jqt '[.data[].results[] | select(.component=="bootstrap")] | length == 1' "$OUT/retire-fixed.json"

step "5. Bootstrap 3 is end of life: migrate, or record the risk"
cat > "$SITE/.retireignore.json" <<'EOF'
[
  { "component": "bootstrap", "version": "3.4.1",
    "justification": "Bootstrap 3 is end of life since 24 July 2019. Migration to 5.x is ticket UI-88, due 2027-03-31. No user input reaches data-* attributes on our pages." }
]
EOF
jq -r '.[0].justification' "$SITE/.retireignore.json" | fold -s -w 100 | sed 's/^/    .retireignore.json: /'
retire_scan static "$OUT/retire-accepted.json"; accepted=$RC
fetch bootstrap5.min.js "$SITE/static/js/bootstrap.min.js" && rm -f "$SITE/.retireignore.json"
retire_scan static "$OUT/retire-migrated.json"; migrated=$RC
note "with the recorded exception: exit $accepted.   after migrating to Bootstrap 5.3.9: exit $migrated, no exception needed."
expect_eq "RetireJS with a justified exception" "$accepted" 0
expect_eq "RetireJS after the migration" "$migrated" 0

note "finished in $(( $(date +%s) - T0 ))s; reports are in out/"
summary "Project 18 - RetireJS"
