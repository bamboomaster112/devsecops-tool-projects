#!/usr/bin/env bash
# Project 11 - Kyverno CLI: policy as code, tested like code. No cluster needed.
# Four ValidatingPolicies and one MutatingPolicy (CEL), a test matrix that pins the expected
# verdict for every pod, and proof that the tests catch a policy that was weakened by mistake.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need kyverno jq
OUT="$(out_dir "$HERE")"
start=$(date +%s)

banner "Project 11 - Kyverno CLI: policy tests without a cluster" \
  "Admission policies are code. Unit-test them in CI before they guard production."
fact "Kyverno joined the CNCF sandbox in November 2020 and graduated on 16 March 2026"
fact "(announced 24 March at KubeCon Europe), joining Kubernetes, Prometheus and Envoy."

step "1. Run the test matrix: 4 policies x 5 pods, plus the mutation"
kyverno test "$HERE" --detailed-results > "$OUT/test.txt" 2>&1; rc=$?
grep -E '^\s*│|^\s*\|' "$OUT/test.txt" | head -30 | cut -c1-120 | sed 's/^/  /' > "$OUT/table.txt"
head -15 "$OUT/table.txt"; page; tail -n +16 "$OUT/table.txt"   # page: guided mode only
grep -iE 'test summary' "$OUT/test.txt" | sed 's/^/    /'
expect_eq "kyverno test exit code" "$rc" "0"
check "no failed test cases" grep -qiE 'tests passed and 0 tests failed' "$OUT/test.txt"

step "2. What each pod would get at admission (kyverno apply, no cluster)"
for pod in "$HERE"/resources/*.yaml; do
  name="$(basename "$pod" .yaml)"
  kyverno apply "$HERE/policies" --resource "$pod" > "$OUT/apply-$name.txt" 2>&1
  verdict="$(grep -oE 'pass: [0-9]+, fail: [0-9]+' "$OUT/apply-$name.txt" | tail -1)"
  msg="$(grep -oE '(set securityContext|privileged containers|hostPath volumes|images must come)[^"]*' "$OUT/apply-$name.txt" | head -1)"
  printf '    %-15s %-20s %s\n' "$name" "${verdict:-?}" "${msg:-admitted}"
done
check "good-pod passes every validating policy" grep -q 'fail: 0' "$OUT/apply-good-pod.txt"
check "root-pod is denied with a message that says how to fix it" grep -q 'runAsNonRoot' "$OUT/apply-root-pod.txt"

step "3. Mutation: safe defaults added to a pod that did not set them"
mkdir -p "$OUT/mutated"
kyverno apply "$HERE/policies/add-safe-defaults.yaml" --resource "$HERE/resources/good-pod.yaml" \
  -o "$OUT/mutated" > "$OUT/mutate.txt" 2>&1
mutated="$(cat "$OUT"/mutated/*.yaml 2>/dev/null)"
grep -E 'automountServiceAccountToken|seccompProfile|type: RuntimeDefault' <<<"$mutated" | sed 's/^/    /'
check "automountServiceAccountToken: false was added" grep -q 'automountServiceAccountToken: false' <<<"$mutated"
check "seccompProfile RuntimeDefault was added" grep -q 'RuntimeDefault' <<<"$mutated"

step "4. Do the tests catch a regression? Weaken one policy and run them again"
cp -r "$HERE/policies" "$HERE/resources" "$HERE/patched" "$HERE/kyverno-test.yaml" "$OUT/"
mkdir -p "$OUT/weakened" && mv "$OUT/policies" "$OUT/resources" "$OUT/patched" "$OUT/kyverno-test.yaml" "$OUT/weakened/"
python3 - "$OUT/weakened/policies/disallow-privileged.yaml" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()
# Someone "simplifies" the rule and forgets the privileged check: it now always passes.
s = re.sub(r"(- expression: >-\n)(\s+object\.spec\.containers[^\n]*\n[^\n]*privileged == false\))",
           lambda m: m.group(1) + "        true", s)
open(p, "w").write(s)
PY
grep -A1 'expression' "$OUT/weakened/policies/disallow-privileged.yaml" | sed 's/^/    weakened: /'
kyverno test "$OUT/weakened" > "$OUT/test-weakened.txt" 2>&1; rc=$?
grep -iE 'test summary' "$OUT/test-weakened.txt" | sed 's/^/    /'
check "the test run fails, so the weakened policy never reaches the cluster" test "$rc" -ne 0

note "finished in $(( $(date +%s) - start ))s; outputs are in out/"
summary "Project 11 - Kyverno"
