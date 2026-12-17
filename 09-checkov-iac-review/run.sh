#!/usr/bin/env bash
# Project 09 - Checkov: review infrastructure and pipelines before they exist.
# Terraform with four classic cloud mistakes, a GitHub Actions workflow with four classic
# CI mistakes, a custom YAML policy, two custom Python checks, and an approved exception.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need checkov jq python3
OUT="$(out_dir "$HERE")"
GATE="CKV_AWS_20,CKV_AWS_24,CKV_AWS_17,CKV_AWS_16,CKV_AWS_62,CKV2_AWS_6,CKV2_KBX_1"
start=$(date +%s)

banner "Project 09 - Checkov: review infrastructure and pipelines before they exist" \
  "Catch the public bucket, the open SSH port and the 'pwn request' workflow in a pull request."
fact "Gartner predicted that through 2025, 99% of cloud security failures would be the customer's fault,"
fact "mostly misconfiguration. Checkov's maker Bridgecrew was bought by Palo Alto Networks in 2021 for \$156M."

ck() {  # ck <dir> <framework> <out.json> [extra args...] -> runs Checkov, never fails the script
  local dir="$1" fw="$2" out="$3"; shift 3
  checkov -d "$dir" --framework "$fw" --external-checks-dir "$HERE/policies" -o json --compact "$@" \
    2>/dev/null > "$out" || true
}
summ() { jq -r '(if type == "array" then .[0] else . end).summary | "passed \(.passed), failed \(.failed), skipped \(.skipped)"' "$1"; }
failed_ids() { jq -r '(if type == "array" then .[0] else . end).results.failed_checks // [] | .[].check_id' "$1" | sort -u; }

step "1. Terraform: scan infra/ (four mistakes, plus the custom owner-tag policy)"
ck "$HERE/infra" terraform "$OUT/infra.json"
note "all checks: $(summ "$OUT/infra.json")"
jq -r '(if type == "array" then .[0] else . end).results.failed_checks[]
       | select(.check_id | IN("CKV_AWS_20","CKV_AWS_24","CKV_AWS_17","CKV_AWS_16","CKV_AWS_62","CKV2_AWS_6","CKV2_KBX_1"))
       | "    \(.check_id | .[0:11])  \(.resource | .[0:26])  \(.check_name | .[0:72])"' "$OUT/infra.json" | sort -u
ids="$(failed_ids "$OUT/infra.json")"
for id in CKV_AWS_20 CKV_AWS_24 CKV_AWS_17 CKV_AWS_16 CKV_AWS_62; do
  check "infra/ fails $id" grep -qx "$id" <<<"$ids"
done
check "infra/ fails our custom policy CKV2_KBX_1 (owner and data_classification tags)" grep -qx CKV2_KBX_1 <<<"$ids"

step "2. Pick a gate: the checks that must never fail, and the rest as backlog"
note "gate checks: $GATE"
ck "$HERE/infra" terraform "$OUT/infra-gate.json" --check "$GATE"
ck "$HERE/infra-fixed" terraform "$OUT/infra-fixed-gate.json" --check "$GATE"
ck "$HERE/infra-fixed" terraform "$OUT/infra-fixed.json"
note "infra/       gate: $(summ "$OUT/infra-gate.json")"
note "infra-fixed/ gate: $(summ "$OUT/infra-fixed-gate.json")"
expect_eq "gate failures in infra-fixed/" "$(jq '(if type == "array" then .[0] else . end).summary.failed' "$OUT/infra-fixed-gate.json")" "0"
note "infra-fixed/ against ALL checks: $(summ "$OUT/infra-fixed.json")"
note "Those remaining items (Multi-AZ, access logs, replication...) are hardening backlog, not blockers."

step "3. An exception with a reason: the public marketing bucket"
jq -r '(if type == "array" then .[0] else . end).results.skipped_checks[]
       | "    skipped \(.check_id) on \(.resource): \(.check_result.suppress_comment | sub("^ +"; ""))"' "$OUT/infra-fixed.json"
check "the skip is recorded with its review reference, not silently ignored" \
  jqt '(if type == "array" then .[0] else . end).results.skipped_checks[] | select(.check_result.suppress_comment | test("SEC-142"))' "$OUT/infra-fixed.json"

step "4. The pipeline is infrastructure too: scan the GitHub Actions workflow"
ck "$HERE/ci" github_actions "$OUT/ci.json"
ck "$HERE/ci-fixed" github_actions "$OUT/ci-fixed.json"
jq -r '(if type == "array" then .[0] else . end).results.failed_checks[]
       | "    \(.check_id | .[0:11])  lines \(.file_line_range | map(tostring) | join("-") | .[0:6])  \(.check_name | .[0:74])"' "$OUT/ci.json"
ids="$(failed_ids "$OUT/ci.json")"
check "built-in CKV_GHA_2: PR title injected into a shell command" grep -qx CKV_GHA_2 <<<"$ids"
check "built-in CKV2_GHA_1: permissions: write-all" grep -qx CKV2_GHA_1 <<<"$ids"
check "custom CKV_KBX_101: checks out the fork's code (pwn request)" grep -qx CKV_KBX_101 <<<"$ids"
check "custom CKV_KBX_102: action pinned to a tag, not a commit SHA" grep -qx CKV_KBX_102 <<<"$ids"
expect_eq "failed checks in ci-fixed/" "$(jq '(if type == "array" then .[0] else . end).summary.failed' "$OUT/ci-fixed.json")" "0"
fact "March 2026: the Trivy supply-chain attack began with a GitHub Actions misconfiguration; Snyk traces"
fact "it to a pull_request_target workflow. Then 75 of 76 trivy-action tags were moved to malicious commits."

step "5. Reports for CI"
checkov -d "$HERE/infra" --framework terraform --external-checks-dir "$HERE/policies" --check "$GATE" \
  -o sarif --output-file-path "$OUT" --compact >/dev/null 2>&1 || true
check "SARIF report written for GitHub code scanning" test -s "$OUT/results_sarif.sarif"

note "finished in $(( $(date +%s) - start ))s; reports are in out/"
summary "Project 09 - Checkov"
