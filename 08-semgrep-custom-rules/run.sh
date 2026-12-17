#!/usr/bin/env bash
# Project 08 - Semgrep: write your own rules, test them, let them fix code.
# grep finds text; Semgrep understands code. Five custom rules, each with its own unit test,
# two of them with an autofix, and a taint rule that follows user input to a SQL call.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need semgrep jq
OUT="$(out_dir "$HERE")"
SG=(--metrics=off --disable-version-check --quiet --no-git-ignore)   # out/ is git-ignored, scan it anyway
start=$(date +%s)

banner "Project 08 - Semgrep: rules you write, test and trust" \
  "Five custom rules in YAML: two follow tainted data, two fix code for you, all have unit tests."
fact "Semgrep began as sgrep, written at Facebook in 2009 and used there to enforce nearly 1,000 rules."
fact "Its pattern syntax comes from Coccinelle, a C code-transformation tool from academic research."

hits() {  # hits <semgrep.json> <rule-id> -> number of findings for that rule
  jq --arg r "$2" '[.results[] | select(.check_id | endswith($r))] | length' "$1"
}

step "1. Why not grep? Find SQL injection in app/views.py"
grep_all=$(grep -c '\.execute(' "$HERE/app/views.py")
grep_fstr=$(grep -cE 'execute\(f"' "$HERE/app/views.py")
semgrep scan "${SG[@]}" --config "$HERE/rules/kbx-sqli-taint.yaml" --json -o "$OUT/sqli.json" "$HERE/app" 2>/dev/null
taint=$(hits "$OUT/sqli.json" kbx-sqli-taint)
note "grep '.execute('            -> $grep_all hits (every query in the file)"
note "grep 'execute(f\"'           -> $grep_fstr hits (one of them only uses a constant)"
note "semgrep taint rule          -> $taint hit: request.args -> f-string -> cur.execute(...)"
for line in $(jq -r '.results[].start.line' "$OUT/sqli.json"); do
  note "line $line: $(sed -n "${line}p" "$HERE/app/views.py" | sed 's/^ *//')"
done
expect_eq "real SQL injections found by the taint rule" "$taint" "1"
check "grep would have raised more alarms than there are bugs" test "$grep_all" -gt "$taint" -a "$grep_fstr" -gt "$taint"

step "2. Unit-test every rule before it gates anything (semgrep --test)"
semgrep --test "${SG[@]}" "$HERE/rules" > "$OUT/rule-tests.txt" 2>&1
grep -E 'tests passed|tests failed|fix tests' "$OUT/rule-tests.txt" | sed 's/^/    /'
check "all rule tests pass (true positives AND true negatives)" grep -q 'All tests passed' "$OUT/rule-tests.txt"
check "all autofix tests pass" grep -q 'All fix tests passed' "$OUT/rule-tests.txt"

step "3. Scan the app with all five rules"
semgrep scan "${SG[@]}" --config "$HERE/rules" --json -o "$OUT/scan.json" "$HERE/app" 2>/dev/null
jq -r '.results[] | "    \(.extra.severity | .[0:7])  line \(.start.line | tostring | .[0:3])  \(.check_id | split(".") | last)"' "$OUT/scan.json"
for r in kbx-sqli-taint kbx-shell-injection-taint kbx-requests-no-tls-verify kbx-jwt-no-signature-check kbx-flask-debug; do
  expect_eq "$r" "$(hits "$OUT/scan.json" "$r")" "1"
done

step "4. Autofix: let two rules repair the code (on a copy)"
cp -r "$HERE/app" "$OUT/app-fixed"
semgrep scan "${SG[@]}" --config "$HERE/rules" --autofix "$OUT/app-fixed" >/dev/null 2>&1
diff -u "$HERE/app/views.py" "$OUT/app-fixed/views.py" | grep -E '^[-+] ' | sed 's/^/    /'
semgrep scan "${SG[@]}" --config "$HERE/rules" --json -o "$OUT/scan-fixed.json" "$OUT/app-fixed" 2>/dev/null
expect_eq "findings left after autofix (the three that need a human)" "$(jq '.results | length' "$OUT/scan-fixed.json")" "3"

step "5. Reports for CI"
semgrep scan "${SG[@]}" --config "$HERE/rules" --sarif -o "$OUT/semgrep.sarif" "$HERE/app" 2>/dev/null
expect_eq "results in the SARIF file for GitHub code scanning" "$(jq '[.runs[].results[]] | length' "$OUT/semgrep.sarif")" "5"
note "In CI: semgrep scan --config rules/ --error  (exit code 1 when any rule matches)"

note "finished in $(( $(date +%s) - start ))s; reports are in out/"
summary "Project 08 - Semgrep"
