#!/usr/bin/env bash
# Project 42 - Nuclei: write a template for your own bug. A pentest found a debug endpoint that returns
# SECRET_KEY; a short YAML template checks every service for it, without tripping on a site that says 200 to all.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq nuclei
OUT="$(out_dir "$HERE")"
NET="kbx-lab42"; PY_IMAGE="python:3.12-slim"
SERVICES=(orders billing storefront)
# Nuclei reads targets from stdin when stdin is not a terminal, so every call gets </dev/null.
# Nuclei keeps its config and cache under $HOME; a private one keeps it from fetching the public templates.
NUCLEI_HOME="$(mktemp -d /tmp/kbx-lab42.XXXXXX)"
T0=$(date +%s)

cleanup() { for s in "${SERVICES[@]}"; do docker rm -f "kbx42-$s" >/dev/null 2>&1; done; docker network rm "$NET" >/dev/null 2>&1; rm -rf "$NUCLEI_HOME"; }
trap cleanup EXIT
service() {  # service <name> <variant>
  docker rm -f "kbx42-$1" >/dev/null 2>&1
  docker run -d --name "kbx42-$1" --network "$NET" -e SERVICE="$1" -e VARIANT="$2" \
    -e SECRET_KEY="$(rand_alnum 32)" -e DB_PASSWORD="$(rand_alnum 16)" -v "$HERE/app.py:/app.py:ro" "$PY_IMAGE" python /app.py >/dev/null
}
targets() { for s in "${SERVICES[@]}"; do echo "http://$(ip_of "$s"):8000"; done > "$OUT/targets.txt"; }
ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "kbx42-$1"; }
name_of() { for s in "${SERVICES[@]}"; do [[ "$(ip_of "$s")" == "$1" ]] && echo "$s"; done; }
scan() {  # scan <template> <report name>: one JSON line per finding
  HOME="$NUCLEI_HOME" timeout 120 nuclei -duc -nc -silent -timeout 5 -retries 0 -t "$HERE/templates/$1" \
    -l "$OUT/targets.txt" -jsonl -o "$OUT/$2.jsonl" </dev/null >/dev/null 2>"$OUT/$2.err"
  if [[ -s "$OUT/$2.jsonl" ]]; then
    jq -r '[.host, ."template-id", .info.severity, ((."extracted-results" // []) | join(", "))] | @tsv' "$OUT/$2.jsonl" |
      while IFS=$'\t' read -r h t sev x; do printf '    %-11s %-27s %-5s %s\n' "$(name_of "$h")" "$t" "$sev" "$x"; done
  else
    note "no findings"
  fi
}
count() { [[ -s "$OUT/$1.jsonl" ]] && wc -l < "$OUT/$1.jsonl" || echo 0; }
found_on() { [[ -s "$OUT/$1.jsonl" ]] && jq -r .host "$OUT/$1.jsonl" | while read -r h; do name_of "$h"; done | sort | paste -sd' ' || true; }

banner "Project 42 - Nuclei: write a template for your own bug" \
       "Turn one pentest finding into a YAML check that runs against every service, and stays quiet after the fix."
fact "Nuclei is by ProjectDiscovery. Its public library has thousands of community templates; this lab writes its own and loads only those."
fact "A template is a request plus matchers. The matchers decide whether a response is a finding, so they decide the false positives."

step "0. Three services, one of them with the bug"
docker image inspect "$PY_IMAGE" >/dev/null 2>&1 || quiet docker pull "$PY_IMAGE"
docker network create "$NET" >/dev/null 2>&1
service orders vulnerable; service billing fixed; service storefront spa; sleep 2
targets
note "orders      the bug from the pentest (SEC-402): /internal/debug/config returns the config with SECRET_KEY"
note "billing     already fixed: the debug route returns 404"
note "storefront  a single-page app: every path, including /internal/debug/config, returns index.html with 200"
check "the three services answer" bash -c "for s in ${SERVICES[*]}; do docker run --rm --network $NET $PY_IMAGE python -c \"import urllib.request; urllib.request.urlopen('http://kbx42-\$s:8000/health')\" || exit 1; done"

step "1. Validate the templates"
HOME="$NUCLEI_HOME" nuclei -duc -nc -validate -t "$HERE/templates" </dev/null 2>&1 | grep -o 'All templates validated successfully' | sed 's/^/    /'
note "templates/naive-debug-endpoint.yaml   matches on status 200 only"
note "templates/debug-config-exposed.yaml   status 200 AND a JSON response AND both \"SECRET_KEY\" and \"debug\": true;"
note "                                      a json extractor reports the service and version"
check "both templates are valid" bash -c "HOME='$NUCLEI_HOME' nuclei -duc -nc -validate -t '$HERE/templates' </dev/null 2>&1 | grep -q 'validated successfully'"

step "2. The naive template"
scan naive-debug-endpoint.yaml naive
note "Two findings, and one of them is wrong: the storefront answers 200 to every path."
expect_eq "services flagged by the naive template" "$(found_on naive)" "orders storefront"

step "3. The template for the real bug"
scan debug-config-exposed.yaml precise
note "One finding: orders, with the service and version that the extractor read from the response."
expect_eq "services flagged" "$(found_on precise)" "orders"
check "the extractor reports orders 2.4.1" jqt -s '.[0]."extracted-results" == ["orders 2.4.1"]' "$OUT/precise.jsonl"

step "4. Fix orders and check again"
service orders fixed; sleep 2; targets
note "orders is redeployed without the debug route; the target list is rebuilt, since its address may change."
check "orders answers again, now with 404 on the debug route" bash -c "docker run --rm --network $NET $PY_IMAGE python -c \"import urllib.request, urllib.error
try: urllib.request.urlopen('http://kbx42-orders:8000/internal/debug/config')
except urllib.error.HTTPError as e: raise SystemExit(0 if e.code == 404 else 1)
raise SystemExit(1)\""
scan debug-config-exposed.yaml after-fix
note "CI can fail the build when the JSONL file has any line, and keep the template as a regression test."
expect_eq "findings after the fix" "$(count after-fix)" 0

note "finished in $(( $(date +%s) - T0 ))s; JSONL results are in out/"
summary "Project 42 - Nuclei custom template"
