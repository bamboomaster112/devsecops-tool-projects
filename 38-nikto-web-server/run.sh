#!/usr/bin/env bash
# Project 38 - Nikto: the web server's loose ends. A shop's nginx shows its version, lists a folder,
# serves a .env file, a database dump and a .git folder. Nikto finds them; the fixed deploy is clean.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq
OUT="$(out_dir "$HERE")"
NET="kbx-lab38"; WEB="kbx38-web"
NIKTO_IMAGE="kbx-nikto:2.6.1"; NGINX_IMAGE="nginx:1.28-alpine"
T0=$(date +%s)

cleanup() { docker rm -f "$WEB" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
serve() {  # serve <web root> <nginx config>
  docker rm -f "$WEB" >/dev/null 2>&1
  docker run -d --name "$WEB" --network "$NET" -v "$1:/usr/share/nginx/html:ro" \
    -v "$2:/etc/nginx/conf.d/default.conf:ro" "$NGINX_IMAGE" >/dev/null && sleep 1
}
nikto() {  # nikto <report name>: scan the web server, JSON report in out/
  docker run --rm --network "$NET" -u "$(id -u):$(id -g)" -v "$OUT:/out" "$NIKTO_IMAGE" \
    -h "http://$WEB/" -ask no -nointeractive -Format json -o "/out/$1.json" > "$OUT/$1.txt" 2>&1
}
items() { jq -r '.[0].vulnerabilities[] | "    \(.id)  \(.url | .[0:12])  \(.msg | split(". ")[0] | .[0:86])"' "$OUT/$1.json"; }
count() { jq '.[0].vulnerabilities | length' "$OUT/$1.json"; }
has() { jqt --arg u "$2" --arg m "$3" '.[0].vulnerabilities | any(.url == $u and (.msg | test($m; "i")))' "$OUT/$1.json"; }
fetch() { docker run --rm --network "$NET" "$NGINX_IMAGE" wget -qO- "http://$WEB$1" 2>/dev/null; }

banner "Project 38 - Nikto: the web server's loose ends" \
       "A banner, a folder listing and files that were never meant to be served; then a deploy that comes back clean."
fact "Nikto has been scanning web servers since 2001. Version 2.6.1 ships $(docker run --rm --entrypoint sh "$NIKTO_IMAGE" -c 'grep -c "^\"[0-9]" databases/db_tests' 2>/dev/null || echo 7000+) tests in its database and 32 plugins."
fact "Nikto is loud on purpose: it sends thousands of requests and makes no attempt to hide in the logs."

step "0. The shop's web server, as deployed"
docker image inspect "$NIKTO_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$NIKTO_IMAGE" -f "$HERE/nikto.Dockerfile" "$HERE"
docker image inspect "$NGINX_IMAGE" >/dev/null 2>&1 || quiet docker pull "$NGINX_IMAGE"
B="$OUT/www-before"; mkdir -p "$B/files" "$B/.git"
echo '<h1>Shop</h1>' > "$B/index.html"
echo 'invoice' > "$B/files/invoice-2026-11.pdf"
printf 'APP_ENV=production\nAPP_KEY=base64:%s\nDB_PASSWORD=%s\n' "$(rand_alnum 32)" "$(rand_alnum 20)" > "$B/.env"
printf -- '-- shop database dump\nINSERT INTO customers (email) VALUES (%s);\n' "'demo@example.com'" > "$B/db.sql"
echo 'ref: refs/heads/main' > "$B/.git/HEAD"
printf '[remote "origin"]\n\turl = https://git.internal/shop/web.git\n' > "$B/.git/config"
cp "$HERE/nginx-before.conf" "$OUT/nginx-before.conf"
docker network rm "$NET" >/dev/null 2>&1; docker network create "$NET" >/dev/null
serve "$B" "$OUT/nginx-before.conf"
note "The deploy copied the whole working folder, so .env, db.sql and .git are in the web root."
sed 's/^/      /' "$HERE/nginx-before.conf"
check "the web server answers" bash -c "docker run --rm --network $NET $NGINX_IMAGE wget -qO- http://$WEB/ | grep -q Shop"

step "1. Nikto, as found"
nikto before
items before
note "$(grep -o '[0-9]* requests' "$OUT/before.txt") in $(grep -o '([0-9]* seconds)' "$OUT/before.txt" | tr -d '()'); the access log now has $(docker logs "$WEB" 2>/dev/null | wc -l) lines."
expect_ge "items reported" "$(count before)" 12
check "the folder listing is found" has before "/files/" "Directory indexing"
check "the .env file is found" has before "/.env" "\\.env"
check "the database dump is found" has before "/db.sql" "SQL"
check "the .git folder is found" has before "/.git/HEAD" "Git HEAD"
check "the version banner is reported as outdated" has before "/" "nginx/1.28"

step "2. What an attacker gets from two of them"
note "GET /.env:"
fetch /.env | sed -E 's/(=.{6}).*/\1... (cut here)/; s/^/      /'
note "GET /.git/config:"
fetch /.git/config | sed 's/^/      /'
note "With /.git/ readable, tools such as git-dumper download the objects and rebuild the source code."
check "/.env is served" bash -c "docker run --rm --network $NET $NGINX_IMAGE wget -qO- http://$WEB/.env | grep -q DB_PASSWORD"

step "3. The fix: deploy the build, not the folder"
A="$OUT/www-after"; mkdir -p "$A/files"
cp "$B/index.html" "$A/"; cp "$B/files/invoice-2026-11.pdf" "$A/files/"
cp "$HERE/nginx-after.conf" "$OUT/nginx-after.conf"
note "The web root now holds only the built site. nginx: server_tokens off, no autoindex, security headers,"
note "and 404 for dotfiles and dump or backup files in case one slips into a future deploy."
serve "$A" "$OUT/nginx-after.conf"
nikto after
if [[ "$(count after)" == 0 ]]; then note "Nikto: 0 items reported"; else items after; fi
note "Nikto test 007342 fires when X-Frame-Options is missing, even though its message calls the header deprecated."
note "The fixed config sends both X-Frame-Options and CSP frame-ancestors: old browsers read the first, new ones the second."
expect_eq "items reported after the fix" "$(count after)" 0
check "/.env now returns nothing" bash -c "! docker run --rm --network $NET $NGINX_IMAGE wget -qO- http://$WEB/.env >/dev/null 2>&1"

note "finished in $(( $(date +%s) - T0 ))s; Nikto's JSON and text reports are in out/"
summary "Project 38 - Nikto"
