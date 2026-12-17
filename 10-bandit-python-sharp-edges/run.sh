#!/usr/bin/env bash
# Project 10 - Bandit: Python's sharp edges, with proof.
# Bandit flags risky Python. For each finding, a small proof script shows the risk is real,
# then the fixed module passes, and a baseline lets a legacy codebase adopt Bandit today.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need bandit jq
PY="$HOME/.venvs/devsecops/bin/python"; [[ -x "$PY" ]] || PY=python3   # the venv has PyYAML and requests
OUT="$(out_dir "$HERE")"
start=$(date +%s)

banner "Project 10 - Bandit: Python's sharp edges, with proof" \
  "Every finding comes with a ten-line proof that the risk is real, then the fix."
fact "Bandit began inside the OpenStack Security Project and later moved to PyCQA."
fact "Python's own documentation opens the pickle page with: \"The pickle module is not secure.\""

step "1. Scan the ops helper (app/service.py)"
bandit -q -r -f json -o "$OUT/app.json" "$HERE/app" 2>/dev/null
jq -r '.results | sort_by(({"HIGH":0,"MEDIUM":1,"LOW":2}[.issue_severity])) | .[]
       | "    \(.issue_severity | .[0:6])  \(.test_id)  line \(.line_number | tostring | .[0:3])  \(.issue_text | .[0:70])"' "$OUT/app.json"
medium_plus=$(jq '[.results[] | select(.issue_severity != "LOW")] | length' "$OUT/app.json")
expect_ge "findings of medium or high severity" "$medium_plus" 7

step "2. Proof that each one is real (harmless demonstrations)"
for p in "$HERE"/proofs/p*.py; do
  name="$(basename "$p" .py)"
  printf '  %s%s%s\n' "$C_DIM" "$(sed -n '1{s/^"""//;s/"""$//;p}' "$p")" "$C_OFF"
  out="$("$PY" "$p" 2>&1)"
  echo "$out"
  check "$name: risk demonstrated" grep -q '\[proof\]\|INJECTED-COMMAND-RAN' <<<"$out"
  if [[ $name == p4_* ]]; then page; fi   # guided mode: split the seven proofs over two screens
done

step "3. The fixed module"
bandit -q -r -f json -o "$OUT/app_fixed.json" "$HERE/app_fixed" 2>/dev/null
expect_eq "Bandit findings in app_fixed/" "$(jq '.results | length' "$OUT/app_fixed.json")" "0"
note "skipped with a reason (# nosec B603 B607 - ...): $(jq '.metrics._totals.skipped_tests // 0' "$OUT/app_fixed.json") findings"
grep -n 'nosec' "$HERE/app_fixed/service.py" | sed 's/^/      /'

step "4. Adopting Bandit in legacy code: a baseline, so only NEW issues fail the build"
(cd "$HERE/app" && bandit -q -r . -f json -o "$OUT/baseline.json" 2>/dev/null)
cp -r "$HERE/app" "$OUT/app-next"
cat > "$OUT/app-next/new_feature.py" <<'EOF'
def run_report(user_code: str):
    exec(user_code)   # a new mistake, added after the baseline was taken
EOF
(cd "$OUT/app-next" && bandit -q -r . -b "$OUT/baseline.json" -f json -o "$OUT/new-only.json" 2>/dev/null)
jq -r '.results[] | "    NEW  \(.test_id)  \(.filename)  line \(.line_number)  \(.issue_text | .[0:60])"' "$OUT/new-only.json"
expect_eq "issues reported against the baseline (old ones are known, the new one is not)" \
  "$(jq '.results | length' "$OUT/new-only.json")" "1"

step "5. The CI gate: medium severity and above fails"
if bandit -q -r -ll "$HERE/app" >/dev/null 2>&1; then fail "app/ should fail the gate"; else pass "app/ fails: bandit -r -ll"; fi
if bandit -q -r -ll "$HERE/app_fixed" >/dev/null 2>&1; then pass "app_fixed/ passes the same gate"; else fail "app_fixed/ should pass"; fi

note "finished in $(( $(date +%s) - start ))s; reports are in out/"
summary "Project 10 - Bandit"
