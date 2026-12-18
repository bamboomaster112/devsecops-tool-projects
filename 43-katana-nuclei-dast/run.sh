#!/usr/bin/env bash
# Project 43 - Katana and Nuclei: crawl first, then fuzz. A crawl that reads the JavaScript finds an API
# endpoint no page links to; Nuclei's DAST mode fuzzes its parameters with two small templates.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq curl katana nuclei
OUT="$(out_dir "$HERE")"
NET="kbx-lab43"; PY_IMAGE="python:3.12-slim"
# Katana and Nuclei keep config and cache under $HOME; a private one keeps the run self-contained.
# Both read targets from stdin when it is not a terminal, so every call gets </dev/null.
PD_HOME="$(mktemp -d /tmp/kbx-lab43.XXXXXX)"
T0=$(date +%s)

cleanup() { docker rm -f kbx43-shop >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; rm -rf "$PD_HOME"; }
trap cleanup EXIT
shop() {  # shop vulnerable|fixed
  docker rm -f kbx43-shop >/dev/null 2>&1
  docker run -d --name kbx43-shop --network "$NET" -e VARIANT="$1" -v "$HERE/app.py:/app.py:ro" "$PY_IMAGE" python /app.py >/dev/null
  BASE="http://$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' kbx43-shop):8000"
  for _ in $(seq 30); do curl -sf --noproxy '*' "$BASE/" >/dev/null && return; sleep 1; done
}
crawl() {  # crawl <name> [katana options...]
  HOME="$PD_HOME" timeout 120 katana -u "$BASE" -silent -nc -d 3 "${@:2}" </dev/null 2>/dev/null | sort > "$OUT/$1.txt"
  sed "s#$BASE#    #; s#^    \$#    /#" "$OUT/$1.txt"
}
fuzz() {  # fuzz <url list> <report name>
  HOME="$PD_HOME" timeout 180 nuclei -duc -nc -silent -dast -t "$HERE/templates" -l "$1" -jsonl -o "$OUT/$2.jsonl" </dev/null >/dev/null 2>"$OUT/$2.err"
  if [[ -s "$OUT/$2.jsonl" ]]; then
    jq -r '"    \(."template-id")  \(.info.severity)  \(."matched-at")"' "$OUT/$2.jsonl" | sed "s#$BASE##" | cut -c1-118
  else
    note "no findings"
  fi
}
count() { [[ -s "$OUT/$1.jsonl" ]] && wc -l < "$OUT/$1.jsonl" || echo 0; }
get() { curl -s --noproxy '*' "$BASE$1"; }

banner "Project 43 - Katana and Nuclei: crawl first, then fuzz" \
       "You can only test what you have found: a JavaScript-aware crawl feeds Nuclei's DAST templates."
fact "Katana and Nuclei are both by ProjectDiscovery, and Katana's output is a list of URLs that Nuclei reads as input."
fact "Nuclei's -dast flag runs fuzzing templates: they take each request found and change one parameter at a time."

step "0. The shop"
docker image inspect "$PY_IMAGE" >/dev/null 2>&1 || quiet docker pull "$PY_IMAGE"
docker network create "$NET" >/dev/null 2>&1
shop vulnerable
note "Pages link to /about and /products?page=N. /static/app.js calls two API endpoints that no page links to:"
grep -E "fetch\(" "$HERE/app.py" | sed -E 's/^ +/      /'
check "the shop answers" bash -c "curl -s --noproxy '*' $BASE/ | grep -q '<title>Shop'"

step "1. Crawl the links"
crawl links
note "$(wc -l < "$OUT/links.txt") URLs, none of them under /api."
expect_eq "API URLs found by a link crawl" "$(grep -c '/api/' "$OUT/links.txt")" 0

step "2. Crawl the links and the JavaScript (-jc)"
crawl links-and-js -jc
note "-jc parses each JavaScript file for paths: it finds /api/v2/orders?id=."
note "It does not find /api/v2/search: that URL is built from a variable (api + '/search?q='). A headless crawl"
note "(katana -headless) would see the request when the search box is used; this box has no browser for it."
check "the JavaScript crawl finds /api/v2/orders" grep -q '/api/v2/orders?id=' "$OUT/links-and-js.txt"
check "it misses /api/v2/search" bash -c "! grep -q '/api/v2/search' '$OUT/links-and-js.txt'"

step "3. Fuzz what the crawl found"
note "templates/sqli-error.yaml    adds ' to each query parameter and looks for a database error"
note "templates/reflected-xss.yaml replaces each parameter with \"><kbx-xss-43> and looks for it, unescaped, in HTML"
fuzz "$OUT/links-and-js.txt" fuzz-crawl
note "Proof, with a UNION query: /api/v2/orders?id=0 UNION SELECT 0, group_concat(customer), sum(total) FROM orders"
note "  -> $(get '/api/v2/orders?id=0%20UNION%20SELECT%200,group_concat(customer),sum(total)%20FROM%20orders')"
check "SQL injection found in /api/v2/orders" jqt -s 'any(."template-id" == "kbx-sqli-error-based")' "$OUT/fuzz-crawl.jsonl"
check "no XSS reported: the search endpoint was never found" jqt -s 'all(."template-id" != "kbx-reflected-xss")' "$OUT/fuzz-crawl.jsonl"

step "4. Add what the crawl missed"
cp "$OUT/links-and-js.txt" "$OUT/all-urls.txt"; echo "$BASE/api/v2/search?q=shoes" >> "$OUT/all-urls.txt"
note "The API's own route list (or its OpenAPI file) has /api/v2/search?q=; it is added to the crawl's list."
fuzz "$OUT/all-urls.txt" fuzz-all
check "reflected XSS found in /api/v2/search" jqt -s 'any(."template-id" == "kbx-reflected-xss")' "$OUT/fuzz-all.jsonl"

step "5. The fixed shop"
shop fixed
sed -E "s#http://[0-9.]+:8000#$BASE#" "$OUT/all-urls.txt" > "$OUT/all-urls-fixed.txt"
note "The search escapes its output (html.escape), and the order lookup binds id as a query parameter."
fuzz "$OUT/all-urls-fixed.txt" fuzz-fixed
expect_eq "findings on the fixed shop" "$(count fuzz-fixed)" 0

note "finished in $(( $(date +%s) - T0 ))s; URL lists and JSONL results are in out/"
summary "Project 43 - Katana and Nuclei DAST"
