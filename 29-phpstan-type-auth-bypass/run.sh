#!/usr/bin/env bash
# Project 29 - PHPStan: when a type bug becomes an auth bypass.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq git curl sha256sum
OUT="$(out_dir "$HERE")"
PHP_IMAGE="composer:2.11.4"   # PHP 8.5 CLI; the same image as lab 20
CACHE="$HOME/.kbx/cache/phpstan"
PHAR="$CACHE/phpstan-2.4.0.phar"
STRICT="$CACHE/strict-rules-2.1.3"
T0=$(date +%s)

php_run() {  # php_run <args...>: PHP in the Composer image, in out/, with PHPStan and the strict rules at /tools
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$OUT:/w" -v "$PHAR:/tools/phpstan.phar:ro" \
    -v "$STRICT:/tools/strict-rules:ro" -w /w/config --entrypoint php "$PHP_IMAGE" "$@"
}
phpstan() {  # phpstan <config> -> out/phpstan-<config>.json
  php_run /tools/phpstan.phar analyse -c "$1.neon" --no-progress --error-format=json -a /w/config/strict-autoload.php \
    > "$OUT/phpstan-$1.json" 2>/dev/null
}
errors() { jq -r '.files | to_entries[] | (.key | sub(".*/"; "")) as $f | .value.messages[] | ["\($f):\(.line)", .message] | @tsv' "$1" |
  sort -t: -k2 -n | while IFS=$'\t' read -r l m; do printf '    %-14s %s\n' "$l" "$(tr -s '\\' <<<"$m" | cut -c1-96)"; done; }
total() { jq '.totals.file_errors' "$1"; }
proofs() {  # proofs <Auth.php path relative to out/> <label>
  docker run --rm --user "$(id -u):$(id -g)" -v "$OUT:/w" -w /w --entrypoint php "$PHP_IMAGE" proof.php "$1" > "$OUT/proofs-$2.txt"
  while read -r _ name verdict rest; do printf '    %-12s %-10s %s\n' "$name" "${verdict%:}" "$rest"; done < "$OUT/proofs-$2.txt"
}

banner "Project 29 - PHPStan: when a type bug becomes an auth bypass" \
       "PHP's loose comparison turns a wrong type into a yes. A strict type checker turns it back into an error."
fact "In PHP, \"0e462097431906509019562988736854\" == \"0e830400451993494058024219903391\" is true: both read as 0 times 10 to some power."
fact "PHPStan has levels 0 to 10 (max). Level 5 checks argument types; the top levels add strict checks on mixed, values of unknown type."

step "0. A partner portal's Auth class"
mkdir -p "$CACHE"
[[ -s "$PHAR" ]] || curl -fsSL -o "$PHAR" https://github.com/phpstan/phpstan/releases/download/2.4.0/phpstan.phar
echo "1c11abdb3f030d51decea6c533be6d1f7145c672a06bb1213e466857c2a57b76  $PHAR" | sha256sum -c --quiet; t1=$?
[[ -d "$STRICT/.git" ]] || git -c advice.detachedHead=false clone -q --depth 1 --branch 2.1.3 https://github.com/phpstan/phpstan-strict-rules.git "$STRICT"
[[ "$(git -C "$STRICT" rev-parse HEAD)" == 73e235a605ced921f27beae011501efc4130f04f ]]; t2=$?
cp -r "$HERE/app" "$HERE/app-fixed" "$HERE/config" "$HERE/proof.php" "$OUT/"
grep -nE '== \$|in_array|md5\(' "$OUT/app/src/Auth.php" | sed -E 's/^([0-9]+): */    Auth.php:\1  /'
note "login() checks an MD5, checkToken() compares an API token, canAdmin() checks a role. All three take JSON input."
expect_eq "PHPStan 2.4.0 phar and strict-rules 2.1.3 match their pinned checksum and commit" "$t1$t2" 00

step "1. PHPStan at level 5: no errors"
phpstan level5
note "phpstan analyse --level 5: $(total "$OUT/phpstan-level5.json") errors. By the usual standard, this class is clean."
expect_eq "errors at level 5" "$(total "$OUT/phpstan-level5.json")" 0

step "2. Proof: three ways in"
proofs app/src/Auth.php vulnerable
note "None of the three needs the real password or token. Each is a value of the wrong type winning a loose comparison."
expect_eq "attacks that worked" "$(grep -c EXPLOITED "$OUT/proofs-vulnerable.txt")" 3

step "3. PHPStan at level max: where unknown types flow"
phpstan max
errors "$OUT/phpstan-max.json"
note "$(total "$OUT/phpstan-max.json") errors. The JSON input is mixed, and mixed reaches md5() and the comparisons unchecked."
expect_eq "errors at level max" "$(total "$OUT/phpstan-max.json")" 5

step "4. Add phpstan-strict-rules: the comparisons themselves"
phpstan strict
jq -r --slurpfile m "$OUT/phpstan-max.json" '[$m[0].files[]?.messages[].message] as $seen | .files[]?.messages[] |
   select(.message as $x | $seen | index($x) | not) | [.line, .message] | @tsv' "$OUT/phpstan-strict.json" |
  while IFS=$'\t' read -r l m; do printf '    new: Auth.php:%-4s %s\n' "$l" "$m"; done
note "These three lines are exactly the three bypasses from step 2."
expect_eq "errors with the strict rules" "$(total "$OUT/phpstan-strict.json")" 8

step "5. The fix"
printf '    %-12s %s\n' login "password_hash() and password_verify(); both inputs must be strings" \
  checkToken "is_string(\$token) and hash_equals(), a constant-time strict comparison" \
  canAdmin "is_string(\$role) and in_array(..., true)" \
  "file" "declare(strict_types=1), typed parameters (mixed where input really is unknown)"
phpstan strict-fixed
note "PHPStan level max with strict rules on the fixed class: $(total "$OUT/phpstan-strict-fixed.json") errors"
proofs app-fixed/src/Auth.php fixed
expect_eq "errors in the fixed class" "$(total "$OUT/phpstan-strict-fixed.json")" 0
expect_eq "attacks that were blocked" "$(grep -c BLOCKED "$OUT/proofs-fixed.txt")" 3

step "6. Legacy code: a baseline, so only new problems fail the build"
php_run /tools/phpstan.phar analyse -c strict.neon --no-progress -a /w/config/strict-autoload.php \
  --generate-baseline=/w/config/baseline.neon >/dev/null 2>&1
note "phpstan --generate-baseline recorded the $(total "$OUT/phpstan-strict.json") known errors in baseline.neon (the old code, to be fixed later)."
cat > "$OUT/app/src/Coupons.php" <<'EOF'
<?php

declare(strict_types=1);

namespace Kbx\Portal;

/** Added in a new pull request: a coupon check. */
final class Coupons
{
    public function valid(mixed $code): bool
    {
        return $code == 'WELCOME10';
    }
}
EOF
printf 'includes:\n    - /tools/strict-rules/rules.neon\n    - baseline.neon\nparameters:\n    level: max\n    paths:\n        - ../app/src\n' > "$OUT/config/with-baseline.neon"
phpstan with-baseline
note "A pull request adds src/Coupons.php with a loose comparison. With the baseline included, PHPStan reports:"
errors "$OUT/phpstan-with-baseline.json"
expect_eq "errors reported for the pull request" "$(total "$OUT/phpstan-with-baseline.json")" 1

note "finished in $(( $(date +%s) - T0 ))s; PHPStan JSON reports and the baseline are in out/"
summary "Project 29 - PHPStan"
