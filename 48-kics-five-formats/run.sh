#!/usr/bin/env bash
# Project 48 - KICS: one scanner for five IaC formats. Terraform, Kubernetes, a Dockerfile, an Ansible playbook
# and a CloudFormation template in one run, a custom Rego query for a company rule, and a gate on HIGH.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq
OUT="$(out_dir "$HERE")"
WORK="$OUT/iac"
KICS_IMAGE="checkmarx/kics:v2.2.3"
T0=$(date +%s)

kics() {  # kics <report name> [extra options]: built-in queries plus ours; returns KICS's exit code
  docker run --rm -u "$(id -u):$(id -g)" -v "$WORK:/scan:ro" -v "$HERE/custom-queries:/custom:ro" -v "$OUT:/out" "$KICS_IMAGE" \
    scan -p /scan -q /app/bin/assets/queries -q /custom -o /out --report-formats json --output-name "$1" \
    --no-progress --disable-secrets --silent "${@:2}" >/dev/null 2>&1
}
matrix() {  # findings per platform and severity
  printf '    %-15s %9s %6s %7s %5s %5s\n' platform CRITICAL HIGH MEDIUM LOW INFO
  jq -r '[.queries[] | {p: .platform, s: .severity, n: (.files | length)}] | group_by(.p)[] |
    [.[0].p, ([.[] | select(.s == "CRITICAL") | .n] | add // 0), ([.[] | select(.s == "HIGH") | .n] | add // 0),
     ([.[] | select(.s == "MEDIUM") | .n] | add // 0), ([.[] | select(.s == "LOW") | .n] | add // 0),
     ([.[] | select(.s == "INFO") | .n] | add // 0)] | @tsv' "$OUT/$1.json" |
    awk -F'\t' '{printf "    %-15s %9s %6s %7s %5s %5s\n", $1, $2, $3, $4, $5, $6}'
}
high() {
  jq -r '.queries[] | select(.severity == "CRITICAL" or .severity == "HIGH") | [.severity, .platform, .query_name] | @tsv' "$OUT/$1.json" |
    sort -t$'\t' -k2,2 -k1,1 | awk -F'\t' '{printf "    %-9s %-15s %s\n", $1, $2, $3}'
}
count() { jq --arg s "$2" '[.queries[] | select(.severity == $s) | .files | length] | add // 0' "$OUT/$1.json"; }

banner "Project 48 - KICS: one scanner for five IaC formats" \
       "Terraform, Kubernetes, Docker, Ansible and CloudFormation in one run, plus one rule of your own in Rego."
fact "KICS (Keeping Infrastructure as Code Secure) is by Checkmarx; every one of its queries is a small Rego policy you can read."
fact "Custom queries use the same format as the built-in ones: a metadata.json and a query.rego in a folder."

step "0. Five files, five formats"
docker image inspect "$KICS_IMAGE" >/dev/null 2>&1 || quiet docker pull "$KICS_IMAGE"
cp -r "$HERE/iac" "$WORK"
note "terraform/main.tf           a security group with SSH open to 0.0.0.0/0"
note "kubernetes/deployment.yaml  a privileged container, image tag latest, no team label"
note "docker/Dockerfile           FROM python:latest, ADD from a URL, no USER"
note "ansible/playbook.yml        a password without no_log, apt state latest, mode 0777"
note "cloudformation/template.yaml  a public, unencrypted RDS instance"
note "custom-queries/k8s_workload_team_label: company rule KBX-K8S-3, every Deployment needs a team label (HIGH)"
check "KICS $KICS_IMAGE is available" bash -c "docker image inspect $KICS_IMAGE >/dev/null"

step "1. One scan"
S=$(date +%s); kics scan-1 --fail-on critical,high; rc=$?
matrix scan-1
note "$(jq .queries_total "$OUT/scan-1.json") queries ran on $(jq .files_scanned "$OUT/scan-1.json") files in $(( $(date +%s) - S ))s; exit code $rc (60 means a CRITICAL finding; 50 would be HIGH)."
expect_eq "platforms with findings" "$(jq '[.queries[].platform] | unique | length' "$OUT/scan-1.json")" 5
expect_eq "exit code with --fail-on critical,high" "$rc" 60

step "2. The findings that block the merge"
high scan-1
check "the custom query flags the Deployment" jqt '[.queries[] | select(.query_name == "Workload Without Team Label")] | length == 1' "$OUT/scan-1.json"
note "Everything else (medium, low, info) is in out/scan-1.json for the team to work through."

step "3. Fix the CRITICAL and HIGH findings"
sed -i 's#cidr_blocks = \["0.0.0.0/0"\]#cidr_blocks = ["10.20.0.0/16"]#' "$WORK/terraform/main.tf"
python3 - "$WORK/kubernetes/deployment.yaml" <<'EOF'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("  labels:\n    app: orders\nspec:", "  labels:\n    app: orders\n    team: payments\nspec:", 1)
s = s.replace("            privileged: true", "            privileged: false\n            allowPrivilegeEscalation: false")
open(p, "w").write(s)
EOF
sed -i 's#^CMD #USER 10001\nCMD #' "$WORK/docker/Dockerfile"
sed -i 's/PubliclyAccessible: true/PubliclyAccessible: false/; s/StorageEncrypted: false/StorageEncrypted: true\n      KmsKeyId: alias\/reports-db/' "$WORK/cloudformation/template.yaml"
diff -r "$HERE/iac" "$WORK" | grep -E '^[<>]' | sed 's/^/      /'
kics scan-2 --fail-on critical,high; rc=$?
matrix scan-2
note "Exit code $rc: no CRITICAL or HIGH findings left; the medium and low ones are still in the report."
expect_eq "CRITICAL and HIGH findings" "$(( $(count scan-2 CRITICAL) + $(count scan-2 HIGH) ))" 0
expect_eq "exit code" "$rc" 0

note "finished in $(( $(date +%s) - T0 ))s; both KICS JSON reports are in out/"
summary "Project 48 - KICS"
