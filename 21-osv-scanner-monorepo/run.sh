#!/usr/bin/env bash
# Project 21 - OSV-Scanner: five ecosystems in one scan, call analysis for Go, guided fixes for npm and Maven.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq curl osv-scanner
OUT="$(out_dir "$HERE")"
OSV="$(command -v osv-scanner)"
GO_IMAGE="golang:1.27-bookworm"   # the same Go image as lab 25
mkdir -p "$HOME/.kbx/cache/go"
T0=$(date +%s)
ensure_ci_image

# osv_go <args>: OSV-Scanner next to a Go toolchain (needed for Go call analysis), in out/app
osv_go() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e GOPATH=/tmp/go -e GOCACHE=/tmp/gocache -e GOFLAGS=-mod=mod \
    "${KBX_DOCKER_EXTRA_ARGS[@]}" -v "$OSV:/usr/local/bin/osv-scanner:ro" -v "$HOME/.kbx/cache/go:/tmp/go" \
    -v "$OUT/app:/w" -w /w "$GO_IMAGE" osv-scanner "$@"
}
# osv_node <dir> <args>: OSV-Scanner next to npm (the relax strategy re-locks with npm)
osv_node() { local d="$1"; shift
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e npm_config_update_notifier=false -e npm_config_fund=false \
    "${KBX_DOCKER_EXTRA_ARGS[@]}" -v "$OSV:/usr/local/bin/osv-scanner:ro" -v "$OUT/app/$d:/w" -w /w "$KBX_CI_IMAGE" osv-scanner "$@"
}
# scan <name>: full scan with Go call analysis -> out/<name>.json, package counts in out/<name>.err
scan() { osv_go scan source -r . --call-analysis=go --format json > "$OUT/$1.json" 2> "$OUT/$1.err"; RC=$?; }
scan_table() {  # scan_table <name>
  printf '    %-26s %-9s %7s %11s %11s %6s\n' file ecosystem listed vulnerable advisories "worst"
  for f in api/requirements.txt billing/pom.xml legacy/Gemfile.lock web/package-lock.json worker/go.mod; do
    pk=$(grep -oE "Scanned /w/$f file and found [0-9]+" "$OUT/$1.err" | grep -oE '[0-9]+$' | head -1)
    jq -r --arg f "/w/$f" '[.results[] | select(.source.path == $f) | .packages[]] as $p |
       [($p | length), ([$p[].groups[]] | length), ([$p[].groups[] | (.max_severity // "" | tonumber? // 0)] | max // 0),
        ($p[0].package.ecosystem // "-")] | @tsv' "$OUT/$1.json" |
    while IFS=$'\t' read -r vp adv max eco; do
      [[ "$eco" == "-" ]] && eco=$(case "$f" in *.txt) echo PyPI;; *.xml) echo Maven;; *.lock) echo RubyGems;; *.json) echo npm;; *) echo Go;; esac)
      [[ "$max" == "0" ]] && max="-"
      printf '    %-26s %-9s %7s %11s %11s %6s\n' "$f" "$eco" "${pk:-?}" "$vp" "$adv" "$max"; done
  done
}
groups_in() { jq --arg f "/w/$2" '[.results[] | select(.source.path == $f) | .packages[].groups[]] | length' "$OUT/$1.json"; }

banner "Project 21 - OSV-Scanner: five ecosystems, one scan, guided fixes" \
       "One open vulnerability format for every ecosystem, reachability for Go, and the smallest upgrades that fix the rest."
fact "OSV is an open vulnerability format from Google (2021). GitHub, PyPI, Go and RustSec publish in it, and osv.dev collects them all."
fact "OSV-Scanner arrived in December 2022; version 2 (March 2025) added guided fixes for Maven next to npm."

step "0. One repository, five services, five ecosystems"
cp -r "$HERE/app" "$OUT/app"
for f in api/requirements.txt billing/pom.xml legacy/Gemfile.lock web/package-lock.json worker/go.mod; do
  note "$(printf '%-24s' "$f") $(case "$f" in api/*) echo "Python orders API: Flask 2.0.1, requests 2.25.1, PyYAML 5.3.1";;
    billing/*) echo "Java billing: Log4j 2.14.1, Commons Text 1.9, Jackson 2.9.10.8";;
    legacy/*) echo "Ruby legacy API: Sinatra 2.1.0, Rack 2.2.3, Puma 5.6.2";;
    web/*) echo "Node.js storefront: Express 4.17.1, axios 0.21.1, jsonwebtoken 8.5.1";;
    worker/*) echo "Go worker: gin 1.6.3, golang.org/x/net from 2021, dgrijalva/jwt-go";; esac)"
done
check "all five manifests are present" test -s "$OUT/app/worker/go.mod" -a -s "$OUT/app/billing/pom.xml"

step "1. One scan for all of them"
docker image inspect "$GO_IMAGE" >/dev/null 2>&1 || { note "pulling $GO_IMAGE (once)"; quiet docker pull "$GO_IMAGE"; }
scan before; rc=$RC
scan_table before
note "listed = packages in the file; vulnerable includes transitive ones; advisories merge aliases; worst = CVSS"
note "requirements.txt and pom.xml name direct dependencies only; transitive ones such as"
note "$(jq -r '[.results[] | select(.source.type != "lockfile") | .packages[].package.name | sub(".*:"; "")] | .[0:3] | join(", ")' "$OUT/before.json") were resolved from PyPI and Maven Central."
expect_eq "osv-scanner exit code (1 = vulnerabilities found)" "$rc" 1
expect_ge "advisories across the repository" "$(jq '[.results[].packages[].groups[]] | length' "$OUT/before.json")" 100

step "2. One problem, many names: what an OSV record looks like"
jq -r '[.results[].packages[] | select(.package.name == "flask") | .groups[] | select(.aliases | index("CVE-2023-30861"))][0] |
       "    Flask 2.0.1, one group: ids \(.ids | join(" + ")), aliases \(.aliases | join(", "))"' "$OUT/before.json"
for id in GHSA-m2qf-hxjv-5gpq PYSEC-2023-62; do
  curl -fsS "https://api.osv.dev/v1/vulns/$id" | jq -r '"    \(.id): " + ([.affected[].ranges[] | "\(.type) " + ([.events[] | to_entries[0] | "\(.key)=\(.value[0:12])"] | join(" "))] | join(" | "))'
done
note "The GitHub record and the PyPI record describe the same bug; PyPI's also names the fixing Git commits."
note "raw entries $(jq '[.results[].packages[].vulnerabilities[]] | length' "$OUT/before.json"), distinct problems $(jq '[.results[].packages[].groups[]] | length' "$OUT/before.json") after merging aliases"
check "the two Flask records are merged into one group" jqt '[.results[].packages[] | select(.package.name == "flask") | .groups[] | select((.ids | length) == 2 and (.aliases | index("CVE-2023-30861")))] | length == 1' "$OUT/before.json"

step "3. Go: which advisories can main.go actually reach?"
printf '    %-30s %10s %8s\n' module advisories reached
jq -r '.results[] | select(.source.path == "/w/worker/go.mod") | .packages[] |
       [.package.name, (.groups | length), ([.groups[] | select([.experimental_analysis // {} | .[] | .called] | any)] | length)] | @tsv' "$OUT/before.json" |
  while IFS=$'\t' read -r m a c; do printf '    %-30s %10s %8s\n' "$m" "$a" "$c"; done
called=$(jq '[.results[] | select(.source.path == "/w/worker/go.mod") | .packages[].groups[] | select([.experimental_analysis // {} | .[] | .called] | any)] | length' "$OUT/before.json")
total=$(groups_in before worker/go.mod)
note "Call analysis builds the call graph of main.go: $called of $total advisories are in functions the worker calls"
note "(html.Parse, the gin router). Fix those first; the rest are in code this binary never runs."
check "call analysis marks some advisories as reached and some as not" test "$called" -ge 1 -a "$called" -lt "$total"

step "4. Guided fix for npm: the smallest set of upgrades"
osv_node web fix -M package.json -L package-lock.json --strategy=relax > "$OUT/fix-npm.txt" 2>&1; rc=$?
grep -E '^Can fix|^Found' "$OUT/fix-npm.txt" | sed 's/^/    /'
grep -E '^UPGRADED-PACKAGE' "$OUT/fix-npm.txt" | sed -E 's/^UPGRADED-PACKAGE: ([^,]+),([^,]+),(.*)$/      \1 \2 -> \3/'
note "relax rewrites package.json ranges and re-locks with npm; axios stays on 0.x and Express on 4.x where that is enough"
expect_eq "osv-scanner fix (npm) exit code" "$rc" 0
expect_ge "npm advisories fixed" "$(grep -oE 'Can fix [0-9]+' "$OUT/fix-npm.txt" | grep -oE '[0-9]+$')" 60

step "5. Guided fix for Maven: override versions in pom.xml"
cp "$OUT/app/billing/pom.xml" "$OUT/pom.before.xml"
osv_go fix -M billing/pom.xml --strategy=override > "$OUT/fix-maven.txt" 2>&1; rc=$?
grep -E '^Can fix|^Found' "$OUT/fix-maven.txt" | sed 's/^/    /'
grep -E '^OVERRIDE-PACKAGE' "$OUT/fix-maven.txt" | sed -E 's/^OVERRIDE-PACKAGE: ([^,]+),(.*)$/      \1 -> \2/'
note "direct dependencies get new versions; transitive ones (log4j-api, commons-lang3) get a <dependencyManagement> entry:"
note "  $(diff "$OUT/pom.before.xml" "$OUT/app/billing/pom.xml" | grep -c '^>') lines added or changed in pom.xml, nothing else touched"
expect_eq "osv-scanner fix (Maven) exit code" "$rc" 0
check "every Maven advisory has a fix" grep -q '^REMAINING-VULNS: 0' "$OUT/fix-maven.txt"

step "6. Scan again"
scan after
scan_table after
left=$(jq -r '[.results[] | select(.source.path == "/w/web/package-lock.json") | .packages[].package.name] | unique | join(" ")' "$OUT/after.json")
devonly=1; for p in $left; do jq -e --arg p "node_modules/$p" '.packages[$p].dev == true' "$OUT/app/web/package-lock.json" >/dev/null || devonly=0; done
note "web: left in ${left:-nothing}, $( ((devonly)) && echo "all dev dependencies of the test runner, not shipped" || echo "not all dev-only")"
note "Python, Ruby and Go have no guided fix yet: pip-audit (lab 17), bundler-audit (lab 20) and go get do that part."
expect_eq "Maven advisories after the fix" "$(groups_in after billing/pom.xml)" 0
check "what is left in npm is dev-only" test "$devonly" -eq 1
check "npm went from dozens of advisories to a handful" test "$(groups_in after web/package-lock.json)" -le 5

note "finished in $(( $(date +%s) - T0 ))s; JSON results and fix reports are in out/"
summary "Project 21 - OSV-Scanner"
