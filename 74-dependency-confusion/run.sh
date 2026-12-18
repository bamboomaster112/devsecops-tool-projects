#!/usr/bin/env bash
# Project 74 - Dependency confusion with a private registry. Two Verdaccio registries on an isolated Docker
# network: one stands in for the public npm registry, one is the company's, proxying the public one. A public
# package with the internal name wins the install; a per-name rule, a purge and an npm scope stop it.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker python3 jq
OUT="$(out_dir "$HERE")"
VERDACCIO="verdaccio/verdaccio:6.11.5"; NODE="node:22.22-alpine3.22"; NET="kbx74"
PUB="http://kbx74-public:4873/"; INT="http://kbx74-internal:4873/"
T0=$(date +%s)

cleanup() { docker rm -f kbx74-public kbx74-internal >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
registry() {  # registry <name> <config file>: (re)start a Verdaccio with that config, storage kept in out/
  local name="$1"
  mkdir -p "$OUT/$name/conf" "$OUT/$name/storage"; chmod 777 "$OUT/$name/storage"
  cp "$2" "$OUT/$name/conf/config.yaml"; cp "$OUT/htpasswd" "$OUT/$name/conf/htpasswd"
  docker rm -f "kbx74-$name" >/dev/null 2>&1
  docker run -d --name "kbx74-$name" --network "$NET" -v "$OUT/$name/conf:/verdaccio/conf:ro" \
    -v "$OUT/$name/storage:/verdaccio/storage" "$VERDACCIO" >/dev/null
  for _ in $(seq 30); do npmc "$OUT" ping --registry "http://kbx74-$name:4873/" >/dev/null 2>&1 && return 0; sleep 1; done
  echo "registry $name did not start" >&2; return 1
}
npmc() {  # npmc <dir> <npm args...>: npm in a throwaway Node container on the isolated network
  local dir="$1"; shift
  docker run --rm --network "$NET" -v "$dir:/w" -w /w -u "$(id -u):$(id -g)" -e HOME=/tmp \
    -e npm_config_cache=/tmp/.npm -e npm_config_update_notifier=false -e npm_config_audit=false \
    -e npm_config_fund=false -e npm_config_loglevel=error "$NODE" npm "$@"
}
auth() {  # auth <dir> <registry url> <user> <password>: an .npmrc that can publish
  local host="${2#http:}"
  printf '%s:_auth=%s\n' "$host" "$(printf '%s:%s' "$3" "$4" | base64 -w0)" > "$1/.npmrc"
}
publish() {  # publish <package dir> <registry url> <user> <password>
  local d="$OUT/pub-$(basename "$1")-$(date +%s%N)"; cp -r "$1" "$d"; auth "$d" "$2" "$3" "$4"
  npmc "$d" publish --registry "$2" >/dev/null 2>"$d.err" || { cat "$d.err" >&2; return 1; }
}
fresh_install() {  # fresh_install <name> <package.json dir> [.npmrc lines]: a clean checkout, npm install
  local d="$OUT/$1"; rm -rf "$d"; mkdir -p "$d"; cp "$2/package.json" "$d/"
  if [ $# -ge 3 ]; then printf '%s\n' "$3" > "$d/.npmrc"; else printf 'registry=%s\n' "$INT" > "$d/.npmrc"; fi
  npmc "$d" install >/dev/null 2>"$d.err"
}
installed() { jq -r '.version' "$OUT/$1/node_modules/$2/package.json" 2>/dev/null || echo none; }
resolved() { jq -r --arg p "node_modules/$2" '.packages[$p].resolved // "none"' "$OUT/$1/package-lock.json" 2>/dev/null; }

banner "Project 74 - Dependency confusion with a private registry" \
       "A public package named like an internal one wins the install. A per-name rule, a purge and a scope stop it."
fact "In 2021 Alex Birsan reached Apple, Microsoft, PayPal and 30+ others by publishing their internal package names publicly."
fact "npm picks the highest version that matches the range. A registry that merges internal and public versions lets the public one win."

step "0. Two registries on an isolated network"
for image in "$VERDACCIO" "$NODE"; do docker image inspect "$image" >/dev/null 2>&1 || quiet docker pull "$image"; done
docker network rm "$NET" >/dev/null 2>&1; docker network create --internal "$NET" >/dev/null
CI_PW="$(rand_alnum 20)"; MAL_PW="$(rand_alnum 20)"
python3 - "$OUT/htpasswd" "$CI_PW" "$MAL_PW" <<'PY'
import base64, hashlib, sys
sha = lambda p: "{SHA}" + base64.b64encode(hashlib.sha1(p.encode()).digest()).decode()
open(sys.argv[1], "w").write(f"acme-ci:{sha(sys.argv[2])}\nmallory:{sha(sys.argv[3])}\n")
PY
registry public "$HERE/verdaccio/public.yaml"
registry internal "$HERE/verdaccio/internal-before.yaml"
note "Verdaccio ${VERDACCIO##*:} twice, on a Docker network with no route out (--internal), so nothing reaches the real npm:"
note "  kbx74-public    stands in for registry.npmjs.org: any account can publish any free name"
note "  kbx74-internal  the company's registry; for every name it also asks kbx74-public (verdaccio/internal-before.yaml)"
publish "$HERE/packages/internal" "$INT" acme-ci "$CI_PW"
note "The platform team publishes acme-billing-utils 1.2.0 to the internal registry."
check "the internal package is published" bash -c "docker run --rm --network $NET $NODE npm view acme-billing-utils version --registry $INT 2>/dev/null | grep -qx 1.2.0"

step "1. A normal build"
fresh_install day1 "$HERE/app"
cp "$OUT/day1/package-lock.json" "$OUT/package-lock.day1.json"
note "invoice-service depends on \"acme-billing-utils\": \"^1.2.0\" and installs from the internal registry:"
note "  installed $(installed day1 acme-billing-utils), resolved $(resolved day1 acme-billing-utils)"
expect_eq "version installed on day 1" "$(installed day1 acme-billing-utils)" 1.2.0

step "2. The attack"
publish "$HERE/packages/attacker" "$PUB" mallory "$MAL_PW"
note "mallory finds the name in a leaked package.json and publishes acme-billing-utils 1.99.0 to the public registry."
note "1.99.0 matches ^1.2.0. It has a preinstall script (this one only writes CONFUSED.txt next to package.json)."
note "Versions the internal registry now offers: $(npmc "$OUT" view acme-billing-utils versions --json --registry "$INT" 2>/dev/null | jq -c .)"
fresh_install day2 "$HERE/app"
note "A clean CI checkout without a lockfile, npm install: installed $(installed day2 acme-billing-utils)"
note "  resolved $(resolved day2 acme-billing-utils)"
note "  the lockfile names the internal registry, because it proxied the tarball: the URL does not say where it came from."
[ -f "$OUT/day2/CONFUSED.txt" ] && note "  CONFUSED.txt: $(cat "$OUT/day2/CONFUSED.txt")"
expect_eq "version installed after the attack" "$(installed day2 acme-billing-utils)" 1.99.0
check "the attacker's install script ran" test -f "$OUT/day2/CONFUSED.txt"

step "3. What a lockfile does and does not do"
rm -rf "$OUT/ci"; mkdir -p "$OUT/ci"; cp "$HERE/app/package.json" "$OUT/package-lock.day1.json" "$OUT/ci/" 2>/dev/null
mv "$OUT/ci/package-lock.day1.json" "$OUT/ci/package-lock.json"; printf 'registry=%s\n' "$INT" > "$OUT/ci/.npmrc"
npmc "$OUT/ci" ci >/dev/null 2>"$OUT/ci.err"
note "npm ci with day 1's lockfile installs $(installed ci acme-billing-utils): the lock pins version and integrity hash."
note "It protects builds that already had the lockfile; a new dependency, npm update or a deleted lockfile does not."
expect_eq "npm ci with the day 1 lockfile" "$(installed ci acme-billing-utils)" 1.2.0

step "4. Fix 1: internal names never go upstream, and purge what was cached"
registry internal "$HERE/verdaccio/internal-after.yaml"
note "verdaccio/internal-after.yaml: '@acme/*' and 'acme-*' have no proxy; '**' still proxies the public registry."
note "Versions offered now: $(npmc "$OUT" view acme-billing-utils versions --json --registry "$INT" 2>/dev/null | jq -c .)  (1.99.0 was cached on day 2)"
d="$OUT/purge"; mkdir -p "$d"; auth "$d" "$INT" acme-ci "$CI_PW"
npmc "$d" unpublish acme-billing-utils@1.99.0 --registry "$INT" --force >/dev/null 2>"$OUT/purge.err"
note "npm unpublish acme-billing-utils@1.99.0 on the internal registry. Versions now: $(npmc "$OUT" view acme-billing-utils versions --json --registry "$INT" 2>/dev/null | jq -c .)"
fresh_install day3 "$HERE/app"
note "A clean install: $(installed day3 acme-billing-utils), CONFUSED.txt $( [ -f "$OUT/day3/CONFUSED.txt" ] && echo present || echo absent )"
expect_eq "version installed after the fix" "$(installed day3 acme-billing-utils)" 1.2.0
check "no install script from the public registry" test ! -f "$OUT/day3/CONFUSED.txt"

step "5. Fix 2: a scope, pinned to the internal registry"
publish "$HERE/packages/scoped" "$INT" acme-ci "$CI_PW"
publish "$HERE/packages/attacker-scoped" "$PUB" mallory "$MAL_PW"
note "@acme/billing-utils 1.2.0 is published internally. On the real npm, only Acme can publish under @acme;"
note "here the stand-in lets mallory publish @acme/billing-utils 1.99.0 too, to show the client-side pin holds anyway."
mkdir -p "$OUT/app-scoped"; jq '.dependencies = {"@acme/billing-utils": "^1.2.0"}' "$HERE/app/package.json" > "$OUT/app-scoped/package.json"
fresh_install laptop "$OUT/app-scoped" "$(printf 'registry=%s\n@acme:registry=%s' "$PUB" "$INT")"
note "A laptop whose default registry is the public one, with one line: @acme:registry=$INT"
note "  installed $(installed laptop @acme/billing-utils), resolved $(resolved laptop @acme/billing-utils)"
fresh_install laptop-unscoped "$HERE/app" "registry=$PUB"
note "The same laptop and the unscoped name: $(installed laptop-unscoped acme-billing-utils), straight from the attacker."
expect_eq "@acme/billing-utils on the laptop" "$(installed laptop @acme/billing-utils)" 1.2.0
check "the scoped install ran no public install script" test ! -f "$OUT/laptop/CONFUSED.txt"
expect_eq "the unscoped name on the same laptop" "$(installed laptop-unscoped acme-billing-utils)" 1.99.0

note "finished in $(( $(date +%s) - T0 ))s; registry storage, installs and lockfiles are in out/"
summary "Project 74 - Dependency confusion"
