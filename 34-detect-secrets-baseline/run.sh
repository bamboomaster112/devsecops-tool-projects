#!/usr/bin/env bash
# Project 34 - detect-secrets: a baseline for the secrets you already have, a hook for the new ones,
# and an audit that labels each finding. All secrets are generated at run time and are fake.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need git docker jq python3
OUT="$(out_dir "$HERE")"
REPO="$OUT/export-service"
IMAGE="kbx-detect-secrets:1.5.0"
export DS_IMAGE="$IMAGE"
T0=$(date +%s)

ds() {  # detect-secrets in its container, run in the repository
  docker run --rm -i -v "$REPO:/src" -u "$(id -u):$(id -g)" -e HOME=/tmp -e TERM=dumb \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src "$IMAGE" "$@"
}
commit() { git -C "$REPO" add -A && git -C "$REPO" -c user.name=Dev -c user.email=dev@kbx.local commit -qm "$1"; }
findings() {  # one line per finding in the baseline
  jq -r '.results | to_entries[] | .key as $f | .value[] |
    "    \($f):\(.line_number)  \(.type)\(if has("is_secret") then (if .is_secret then "  [real]" else "  [false positive]" end) else "" end)"' \
    "$REPO/.secrets.baseline"
}
gate() {  # the CI gate: every finding in the baseline must be audited as a false positive
  ds detect-secrets audit --report --json .secrets.baseline > "$OUT/report.json" 2>/dev/null
  jq -r '.results[] | "    \(.category)  \(.filename):\(.lines | keys | join(","))  \(.types | join(", "))"' "$OUT/report.json"
  local bad; bad=$(jq '[.results[] | select(.category != "VERIFIED_FALSE")] | length' "$OUT/report.json")
  note "gate: $bad finding(s) not audited as false positives"
  [[ "$bad" == 0 ]]
}

banner "Project 34 - detect-secrets: a baseline, a hook and an audit" \
       "Accept the secrets you already have into a baseline, block every new one, and label each finding."
fact "detect-secrets is by Yelp. It was built for the day you add secret scanning to a repository that already has years of history."
fact "The baseline stores a SHA-1 hash of each secret, its file, line and type, never the secret itself."
fact "By default detect-secrets tests AWS keys and Slack tokens with a network call and drops those that fail; --no-verify turns that off."

step "0. The export service and its past"
docker image inspect "$IMAGE" >/dev/null 2>&1 || quiet docker build -t "$IMAGE" -f "$HERE/detect-secrets.Dockerfile" "$HERE"
mkdir -p "$REPO/app" "$REPO/tests/fixtures" "$REPO/docs"
AK="AKIA$(python3 -c 'import secrets; print("".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)))')"
SK="$(rand_alnum 40)"
HASH="$(rand_hex 20)"
cat > "$REPO/app/settings.py" <<EOF
import os

DEBUG = False
DATABASE_URL = os.environ["DATABASE_URL"]
# legacy upload bucket, still used by the nightly export
AWS_ACCESS_KEY_ID = "$AK"
AWS_SECRET_ACCESS_KEY = "$SK"
STATIC_HASH = "$HASH"
EOF
echo "SLACK_WEBHOOK = \"https://hooks.slack.com/services/T$(rand_hex 5 | tr a-z A-Z)/B$(rand_hex 5 | tr a-z A-Z)/$(rand_alnum 24)\"" > "$REPO/app/notify.py"
echo "TEST_USER = {\"name\": \"alice\", \"password\": \"$(rand_alnum 16)\"}" > "$REPO/tests/fixtures/users.py"
echo 'Run the app with `DATABASE_URL=postgres://app:changeme@localhost/app`.' > "$REPO/docs/setup.md"
git init -q -b main "$REPO" && commit "Export service, three years in"
note "app/settings.py       an AWS key pair, and a hash of the static files"
note "app/notify.py         a Slack webhook URL"
note "tests/fixtures/       a test user's password"
note "docs/setup.md         an example database URL with the password changeme"
check "the image and the repository are ready" quiet docker image inspect "$IMAGE"

step "1. Scan once, keep a baseline"
ds detect-secrets scan --no-verify > "$REPO/.secrets.baseline" 2>"$OUT/scan.err"
findings
n=$(jq '[.results[][]] | length' "$REPO/.secrets.baseline")
d=$(jq '[.results[][] | .hashed_secret] | unique | length' "$REPO/.secrets.baseline")
note "$n findings, $d distinct secrets: one AWS secret key is reported by three plugins (AWS, Base64 entropy, keyword)."
note "$(ds detect-secrets scan --list-all-plugins | wc -l) plugins ran; $(jq '.filters_used | length' "$REPO/.secrets.baseline") filters dropped likely false positives such as UUIDs, \${VAR} templates and lock files."
note "A baseline entry: $(jq -c '.results["app/notify.py"][0] | {type, hashed_secret: (.hashed_secret[0:16] + "..."), line_number}' "$REPO/.secrets.baseline")"
expect_eq "findings in the baseline" "$n" 8
check "the baseline holds no secret in clear text" bash -c "! grep -qF -e '$AK' -e '$SK' '$REPO/.secrets.baseline'"
commit "Add the detect-secrets baseline"

step "2. The hook: only new secrets fail"
install -m 755 "$HERE/pre-commit-hook.sh" "$REPO/.git/hooks/pre-commit"
echo 'Ask in #export for access to the staging bucket.' >> "$REPO/docs/setup.md"
commit "Docs: staging access" > "$OUT/hook-a.txt" 2>&1; rc_a=$?
note "a) a docs change, next to a known finding: commit exit code $rc_a"
sed -i '1i # Settings for the export service' "$REPO/app/settings.py"
commit "Settings: header" > "$OUT/hook-b.txt" 2>&1; rc_b=$?
note "b) a line added above the known AWS key: commit exit code $rc_b. The hook says:"
sed -n '1,2p' "$OUT/hook-b.txt" | sed 's/^/       /'
commit "Settings: header" > "$OUT/hook-b2.txt" 2>&1; rc_b2=$?
note "   with the updated .secrets.baseline added to the commit: exit code $rc_b2"
echo "STRIPE_KEY = \"sk_live_$(rand_alnum 24)\"" > "$REPO/app/payments.py"
commit "Payments" > "$OUT/hook-c.txt" 2>&1; rc_c=$?
note "c) a new Stripe key in app/payments.py: commit exit code $rc_c. The hook says:"
grep -E 'Secret Type|Location' "$OUT/hook-c.txt" | sed 's/^/       /'
note "   One key, two plugins: the Stripe pattern and the Base64 entropy check. Known findings elsewhere are not listed."
printf 'import os\n\nSTRIPE_KEY = os.environ["STRIPE_KEY"]\n' > "$REPO/app/payments.py"
commit "Payments" > "$OUT/hook-c2.txt" 2>&1; rc_c2=$?
note "   with the key read from the environment instead: exit code $rc_c2"
expect_eq "commit next to known findings" "$rc_a" 0
check "a moved finding stops the commit until the updated baseline is added" test "$rc_b" -ne 0 -a "$rc_b2" -eq 0
check "the new Stripe key stops the commit, and only the new file is reported" \
  bash -c "test $rc_c -ne 0 && grep -q 'Stripe Access Key' '$OUT/hook-c.txt' && ! grep 'Location' '$OUT/hook-c.txt' | grep -qv 'app/payments.py'"
expect_eq "commit after the fix" "$rc_c2" 0

step "3. Audit: label every finding"
note "detect-secrets audit asks for each finding: \"Should this string be committed to the repository?\""
note "y means a false positive; n means a real secret. The answers here: the AWS keys and the webhook are real."
jq -r '.results | to_entries[] | .key as $f | .value[] |
  if ($f == "app/settings.py" and .type != "Hex High Entropy String") or $f == "app/notify.py" then "n" else "y" end' \
  "$REPO/.secrets.baseline" > "$OUT/answers.txt"
ds detect-secrets audit .secrets.baseline < "$OUT/answers.txt" > "$OUT/audit-session.txt" 2>&1
findings
real=$(jq '[.results[][] | select(.is_secret == true)] | length' "$REPO/.secrets.baseline")
falsep=$(jq '[.results[][] | select(.is_secret == false)] | length' "$REPO/.secrets.baseline")
distinct=$(jq '[.results[][] | select(.is_secret == true) | .hashed_secret] | unique | length' "$REPO/.secrets.baseline")
note "$real findings labelled real ($distinct distinct secrets to rotate), $falsep labelled false positives."
note "The CI gate reads the audit report and accepts only findings audited as false positives:"
gate; rc=$?
note "The gate fails. The baseline let the old secrets through the hook, but it does not make them safe."
expect_eq "findings labelled real" "$real" 5
expect_eq "findings labelled false positives" "$falsep" 3
check "the CI gate fails on audited real secrets" test "$rc" -ne 0
commit "Audit the baseline" >/dev/null 2>&1

step "4. Fix: rotate, remove, rescan"
note "First the AWS key pair and the webhook are rotated: they stay in Git history (see project 33)."
cat > "$REPO/app/settings.py" <<EOF
# Settings for the export service
import os

DEBUG = False
DATABASE_URL = os.environ["DATABASE_URL"]
# the upload bucket is reached with the instance role; no keys in code
STATIC_HASH = "$HASH"
EOF
printf 'import os\n\nSLACK_WEBHOOK = os.environ["SLACK_WEBHOOK"]\n' > "$REPO/app/notify.py"
sed -i 's/"}$/"}  # pragma: allowlist secret (test-only user, SEC-218)/' "$REPO/tests/fixtures/users.py"
note "settings.py and notify.py read from the role and the environment; the test fixture gets an inline pragma with its reason."
ds detect-secrets scan --no-verify --baseline .secrets.baseline 2>>"$OUT/scan.err"
findings
note "scan --baseline updated the baseline in place: removed secrets dropped out, the audit labels stayed."
gate; rc=$?
commit "Remove the AWS keys and webhook from code" > "$OUT/hook-d.txt" 2>&1; rc_d=$?
expect_eq "findings left in the baseline" "$(jq '[.results[][]] | length' "$REPO/.secrets.baseline")" 2
expect_eq "CI gate exit code" "$rc" 0
expect_eq "commit exit code" "$rc_d" 0

step "5. The shortcut the gate catches"
echo "REDIS_PASSWORD = \"$(rand_alnum 20)\"" > "$REPO/app/cache.py"
commit "Cache" > /dev/null 2>&1; rc_e=$?
note "A developer adds app/cache.py with a Redis password. The hook stops the commit (exit code $rc_e)."
ds detect-secrets scan --no-verify --baseline .secrets.baseline 2>>"$OUT/scan.err"
commit "Cache" > /dev/null 2>&1; rc_f=$?
note "Instead of fixing it, they run detect-secrets scan --baseline and commit again: exit code $rc_f. The hook is satisfied."
gate; rc=$?
note "The gate is not: the new entry has no audit label. In review, every new baseline entry needs one."
check "the hook stopped the first commit" test "$rc_e" -ne 0
expect_eq "the hook after the baseline was updated" "$rc_f" 0
check "the CI gate fails on the unaudited entry" test "$rc" -ne 0

note "finished in $(( $(date +%s) - T0 ))s; the repository, hook output and audit report are in out/"
summary "Project 34 - detect-secrets"
