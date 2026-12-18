#!/usr/bin/env bash
# Project 20 - bundler-audit and Composer audit: Ruby and PHP lockfiles, and where their advisories come from.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq git
OUT="$(out_dir "$HERE")"
BA_IMAGE="kbx-bundler-audit:0.9.3"
COMPOSER_IMAGE="composer:2.11.4"
DB="$HOME/.kbx/cache/ruby-advisory-db"
mkdir -p "$HOME/.kbx/cache/composer"
T0=$(date +%s)

# ruby <dir> <cmd...>, composer <dir> <args...>: the tools in containers, as you, in that folder
ruby_in() { local d="$1"; shift
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp "${KBX_DOCKER_EXTRA_ARGS[@]}" -v "$DB:/db:ro" -v "$d:/w" -w /w "$BA_IMAGE" "$@"; }
composer() { local d="$1"; shift
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e COMPOSER_HOME=/tmp/composer -e COMPOSER_CACHE_DIR=/cache \
    "${KBX_DOCKER_EXTRA_ARGS[@]}" -v "$HOME/.kbx/cache/composer:/cache" -v "$d:/app" -w /app "$COMPOSER_IMAGE" --no-interaction "$@"; }
rank='{"critical":4,"high":3,"medium":2,"low":1}'
ruby_table() {  # one line per vulnerable gem
  jq -r --argjson r "$rank" '[.results[] | select(.type == "unpatched_gem")] | group_by(.gem.name)[] |
     [.[0].gem.name, .[0].gem.version, length,
      ([.[].advisory.criticality // "none"] | max_by($r[.] // 0)),
      ([.[].advisory.date] | max)] | @tsv' "$1" |
  while IFS=$'\t' read -r g v n w d; do printf '    %-16s %-8s %3s   %-9s %s\n' "$g" "$v" "$n" "$w" "$d"; done
}
php_table() {
  jq -r --argjson r "$rank" '.advisories | to_entries[] |
     [.key, (.value | length), ([.value[].severity // "none"] | max_by($r[.] // 0)), ([.value[].cve // empty] | length)] | @tsv' "$1" |
  while IFS=$'\t' read -r p n w c; do printf '    %-20s %3s   %-9s %s with a CVE\n' "$p" "$n" "$w" "$c"; done
}

banner "Project 20 - bundler-audit and Composer audit: Ruby and PHP lockfiles" \
       "Two more ecosystems, two more advisory databases, and a package manager that now says no."
fact "bundler-audit reads Gemfile.lock and the Ruby Advisory Database, a Git repository of YAML files maintained by the rubysec project."
fact "Since Composer 2.9 (November 2025), composer update refuses to resolve package versions that have known security advisories."

step "0. Two apps, two lockfiles"
cp -r "$HERE/app/ruby" "$HERE/app/php" "$OUT/"
note "Ruby, invoice API (Gemfile.lock):  $(awk '/^DEPENDENCIES/{f=1;next} f&&/^$/{exit} f{gsub(/[()=]/,"");printf "%s %s, ",$1,$2}' "$OUT/ruby/Gemfile.lock" | sed 's/, $//')"
note "                                    gem source: $(awk '/remote:/{print $2; exit}' "$OUT/ruby/Gemfile.lock")"
note "PHP, invoice mailer (composer.lock): $(jq -r '[.packages[] | select(.name == ("guzzlehttp/guzzle","twig/twig","swiftmailer/swiftmailer")) | "\(.name) \(.version)"] | join(", ")' "$OUT/php/composer.lock")"
note "                                    $(jq '.packages | length' "$OUT/php/composer.lock") packages in the lock, dependencies included"
check "both lockfiles are present" test -s "$OUT/ruby/Gemfile.lock" -a -s "$OUT/php/composer.lock"

step "1. bundler-audit: check Gemfile.lock"
docker image inspect "$BA_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$BA_IMAGE" -f "$HERE/bundler-audit.Dockerfile" "$HERE"
if [[ -d "$DB/.git" ]]; then quiet git -C "$DB" pull -q --ff-only; else quiet git clone -q --depth 1 https://github.com/rubysec/ruby-advisory-db.git "$DB"; fi
note "Ruby Advisory Database: $(find "$DB/gems" -name '*.yml' | wc -l) advisories for $(ls "$DB/gems" | wc -l) gems, last commit $(git -C "$DB" log -1 --format=%cs)"
ruby_in "$OUT/ruby" bundle-audit check --database /db --format json > "$OUT/bundler-audit.json" 2>/dev/null; rc=$?
printf '    %-16s %-8s %3s   %-9s %s\n' gem version n worst "newest advisory"
ruby_table "$OUT/bundler-audit.json"
jq -r '.results[] | select(.type == "insecure_source") | "    insecure gem source: \(.source)  (gems are fetched without TLS)"' "$OUT/bundler-audit.json"
note "$(jq '[.results[] | select(.type == "unpatched_gem")] | length' "$OUT/bundler-audit.json") advisories in total; bundle-audit exit code $rc"
expect_eq "bundle-audit exit code" "$rc" 1
check "it flags the http:// gem source" jqt '[.results[] | select(.type == "insecure_source")] | length == 1' "$OUT/bundler-audit.json"

step "2. Where Ruby advisories come from: one YAML file per advisory"
f="$DB/gems/rack/CVE-2022-30123.yml"
note "gems/rack/CVE-2022-30123.yml, without its long description:"
awk '/^description:/{skip=1; next} /^[a-z_0-9]+:/{skip=0} !skip && NF && !/^---/' "$f" | sed 's/^/      /'
note "bundler-audit matches the locked version against patched_versions. Each line is one release line,"
note "so rack 2.2.3 is fixed by 2.2.3.1, a patch release, not by a jump to Rack 3."
check "rack 2.2.3 is reported for CVE-2022-30123" jqt '[.results[] | select(.gem.name == "rack" and .advisory.cve == "2022-30123")] | length == 1' "$OUT/bundler-audit.json"

step "3. Composer audit: check composer.lock"
composer "$OUT/php" audit --locked --format=json > "$OUT/composer-audit.json" 2>/dev/null; rc=$?
printf '    %-20s %3s   %-9s %s\n' package n worst "CVE IDs"
php_table "$OUT/composer-audit.json"
jq -r '.abandoned | to_entries[] | "    abandoned: \(.key), use \(.value) instead"' "$OUT/composer-audit.json"
note "$(jq '[.advisories[][]] | length' "$OUT/composer-audit.json") advisories in total; composer audit exit code $rc"
expect_eq "composer audit exit code (1 = advisories found)" "$rc" 1
check "it reports swiftmailer as abandoned" jqt '.abandoned["swiftmailer/swiftmailer"] == "symfony/mailer"' "$OUT/composer-audit.json"

step "4. Where PHP advisories come from: Packagist merges three sources"
jq -r '[.advisories[][] | .sources[].name] | group_by(.)[] | "\(.[0])\t\(length)"' "$OUT/composer-audit.json" |
  while IFS=$'\t' read -r s n; do
    case "$s" in
      GitHub) d="GitHub Advisory Database";;
      GitHubRepository) d="advisories published in the package's own GitHub repository";;
      FriendsOfPHP/security-advisories) d="the community YAML database the PHP world started with";;
      *) d="";;
    esac
    printf '    %-34s %3s advisories   %s\n' "$s" "$n" "$d"; done
note "Each advisory gets a Packagist ID such as $(jq -r '[.advisories[][]][0].advisoryId' "$OUT/composer-audit.json"); $(jq '[.advisories[][] | select(.cve == null)] | length' "$OUT/composer-audit.json") of them have no CVE at all."
expect_ge "advisories with more than one source" "$(jq '[.advisories[][] | select((.sources | length) > 1)] | length' "$OUT/composer-audit.json")" 1

step "5. Composer 2.9 and later says no to a vulnerable version"
mkdir -p "$OUT/try" && echo '{"name": "kbx/try", "require": {"php": ">=8.1"}}' > "$OUT/try/composer.json"
composer "$OUT/try" require --no-install guzzlehttp/guzzle:7.4.0 > "$OUT/try.log" 2>&1; rc=$?
note "composer require guzzlehttp/guzzle:7.4.0 -> exit code $rc"
grep -oE 'found guzzlehttp/guzzle\[7.4.0\] but these were not loaded, because they are affected by security advisories' "$OUT/try.log" | sed 's/^/      /'
note "      ($(grep -oE '"PKSA-[a-z0-9-]+"' "$OUT/try.log" | sort -u | wc -l) advisory IDs listed)"
composer "$OUT/php" install --dry-run --ignore-platform-reqs > "$OUT/install-from-lock.log" 2>&1; irc=$?
note "composer install from the old composer.lock -> exit code $irc: an existing lock still installs, so audit it in CI"
check "the vulnerable version is refused" test "$rc" -ne 0
expect_eq "installing from the existing lock is not blocked" "$irc" 0

step "6. Fix both, then audit again"
cat > "$OUT/ruby/Gemfile" <<'EOF'
source "https://rubygems.org"

gem "sinatra", "~> 4.2"
gem "puma", "~> 8.0"
gem "rexml", "~> 3.4"
EOF
rm -f "$OUT/ruby/Gemfile.lock"
ruby_in "$OUT/ruby" bundle lock > "$OUT/bundle-lock.log" 2>&1
note "Ruby: https source; $(awk '/^    (sinatra|rack|puma|rexml) /{gsub(/[()]/,""); printf "%s %s, ", $1, $2}' "$OUT/ruby/Gemfile.lock" | sed 's/, $//')"
jq '.require["guzzlehttp/guzzle"] = "^7.4" | .require["twig/twig"] = "^3.4" | del(.require["swiftmailer/swiftmailer"]) | .require["symfony/mailer"] = "^7.4"' \
  "$OUT/php/composer.json" > "$OUT/php/composer.new" && mv "$OUT/php/composer.new" "$OUT/php/composer.json"
composer "$OUT/php" update --no-install > "$OUT/composer-update.log" 2>&1
note "PHP: $(jq -r '[.packages[] | select(.name == ("guzzlehttp/guzzle","twig/twig","symfony/mailer")) | "\(.name) \(.version)"] | join(", ")' "$OUT/php/composer.lock")"
note "     swiftmailer/swiftmailer replaced by symfony/mailer; with ^ constraints Composer picked versions without advisories"
ruby_in "$OUT/ruby" bundle-audit check --database /db > "$OUT/bundler-audit-fixed.txt" 2>&1; brc=$?
composer "$OUT/php" audit --locked > "$OUT/composer-audit-fixed.txt" 2>&1; crc=$?
note "bundle-audit: $(tail -1 "$OUT/bundler-audit-fixed.txt") (exit $brc)    composer audit: $(grep -m1 -E 'advisories|abandoned' "$OUT/composer-audit-fixed.txt") (exit $crc)"
expect_eq "bundle-audit after the fix" "$brc" 0
expect_eq "composer audit after the fix" "$crc" 0

note "finished in $(( $(date +%s) - T0 ))s; reports are in out/"
summary "Project 20 - bundler-audit and Composer audit"
