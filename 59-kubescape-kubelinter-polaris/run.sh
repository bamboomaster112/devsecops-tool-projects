#!/usr/bin/env bash
# Project 59 - Three views of the same manifests: Kubescape (NSA and MITRE frameworks), kube-linter and Polaris
# on one app's manifests and on a Helm chart, side by side, before and after the fixes. No cluster needed.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need kubescape kube-linter polaris helm python3 jq
OUT="$(out_dir "$HERE")"
T0=$(date +%s)

ks() { kubescape scan framework nsa,mitre "$1" --keep-local --format json --output "$OUT/$2.json" >"$OUT/$2.txt" 2>&1; }
kl() { kube-linter lint "${@:3}" "$1" --format json > "$OUT/$2.json" 2>/dev/null; }
pol() { polaris audit "${@:3}" --audit-path "$1" --format json > "$OUT/$2.json" 2>/dev/null; }
score() { jq -r '.Score' "$OUT/$1.json"; }
c() { python3 "$HERE/compare.py" "$@"; }
nsa() { jq -r '.summaryDetails.frameworks[] | select(.name == "NSA") | .complianceScore | floor' "$OUT/$1.json"; }

banner "Project 59 - Three views of the same manifests" \
       "Kubescape, kube-linter and Polaris on one app and one Helm chart: what each finds, and what only some do."
fact "Kubescape scores manifests against frameworks such as the NSA/CISA Kubernetes Hardening Guide and MITRE ATT&CK."
fact "kube-linter is a linter with a short default list; Polaris scores best practices and turns the score into a grade."

step "0. The manifests"
note "manifests/payments.yaml: payments-api and payments-worker Deployments, a NodePort Service, a ClusterRoleBinding."
note "manifests-fixed/payments.yaml: the same app after review. chart/payments: the API as a Helm chart."
note "Kubescape $(kubescape version 2>&1 | awk '/version is/ {print $NF}'), kube-linter $(kube-linter version), Polaris $(polaris version | cut -d: -f2), Helm $(helm version --short | cut -d+ -f1)"
check "the manifests parse" bash -c "kube-linter lint '$HERE/manifests' >/dev/null 2>&1; [ \$? -le 1 ]"

step "1. Kubescape: the NSA and MITRE frameworks"
ks "$HERE/manifests" ks
note "Compliance: $(c "$OUT/ks.json" --scores)"
note "Failed controls:"
jq -r '.summaryDetails.controls | to_entries[] | select(.value.ResourceCounters.failedResources > 0) |
  "      \(.key)  \(.value.name) (\(.value.ResourceCounters.failedResources) resources)"' "$OUT/ks.json" | sort
check "the NSA score is below 50%" test "$(nsa ks)" -lt 50

step "2. kube-linter: the defaults, then a config"
kl "$HERE/manifests" kl
note "Default checks: $(c "$OUT/kl.json" --kl-count) errors:"
jq -r '.Reports[] | "      \(.Check)  \(.Object.K8sObject.Name)"' "$OUT/kl.json" | sort
kl "$HERE/manifests" klc --config "$HERE/.kube-linter.yaml"
note ".kube-linter.yaml adds cluster-admin-role-binding, two probe checks, non-isolated-pod and a custom env-var-credential check:"
note "$(c "$OUT/klc.json" --kl-count) errors. New ones:"
diff <(jq -r '.Reports[] | "\(.Check)  \(.Object.K8sObject.Name)"' "$OUT/kl.json" | sort) \
     <(jq -r '.Reports[] | "\(.Check)  \(.Object.K8sObject.Name)"' "$OUT/klc.json" | sort) | sed -n 's/^> /      /p'
check "the custom check finds the password in the env var" bash -c "jq -e '.Reports[] | select(.Check == \"env-var-credential\")' '$OUT/klc.json' >/dev/null"

step "3. Polaris: a score"
pol "$HERE/manifests" pol
note "Score $(score pol) out of 100, $(jq '[.. | objects | select(has("Success") and .Success == false and .Severity == "danger")] | length' "$OUT/pol.json") danger and $(jq '[.. | objects | select(has("Success") and .Success == false and .Severity == "warning")] | length' "$OUT/pol.json") warning results."
note "Danger:"
jq -r '[.. | objects | select(has("Success") and .Success == false and .Severity == "danger") | .ID] | group_by(.) | map("      \(.[0]) (\(length))") | .[]' "$OUT/pol.json"
check "the Polaris score is below 50" test "$(score pol)" -lt 50

step "4. Side by side"
c "$OUT/ks.json" "$OUT/kl.json" "$OUT/klc.json" "$OUT/pol.json"
note "All three agree on the container basics. Kubescape cannot judge the cluster-admin binding from files: the"
note "ClusterRole lives in the cluster, not in the manifests. Polaris flags the most, and has the most availability noise."
expect_ge "problems all three tools find" "$(c "$OUT/ks.json" "$OUT/kl.json" "$OUT/klc.json" "$OUT/pol.json" | awk 'NR > 1 && $(NF-3) == "yes" && $(NF-1) == "yes" && $NF == "yes"' | wc -l)" 8

step "5. The fixed manifests"
ks "$HERE/manifests-fixed" ks-fixed; kl "$HERE/manifests-fixed" klc-fixed --config "$HERE/.kube-linter.yaml"; pol "$HERE/manifests-fixed" pol-fixed
note "Kubescape: $(c "$OUT/ks-fixed.json" --scores)   kube-linter (config): $(c "$OUT/klc-fixed.json" --kl-count) errors   Polaris: $(score pol-fixed)"
note "What Polaris still lists: availability checks, and missingNetworkPolicy, which it reports from files even though"
note "the file has a default-deny policy for the namespace (it does not match policies to pods outside a cluster):"
jq -r '[.. | objects | select(has("Success") and .Success == false) | .ID] | unique | "      " + join(", ")' "$OUT/pol-fixed.json"
expect_eq "NSA score of the fixed manifests" "$(nsa ks-fixed)" 100
expect_eq "kube-linter errors in the fixed manifests" "$(c "$OUT/klc-fixed.json" --kl-count)" 0
expect_ge "Polaris score of the fixed manifests" "$(score pol-fixed)" 90

step "6. The Helm chart: defaults and production values"
helm template pay "$HERE/chart/payments" > "$OUT/chart-default.yaml"
helm template pay "$HERE/chart/payments" -f "$HERE/chart/values-prod.yaml" > "$OUT/chart-prod.yaml"
for v in default prod; do
  ks "$OUT/chart-$v.yaml" ks-chart-$v; kl "$OUT/chart-$v.yaml" kl-chart-$v --config "$HERE/.kube-linter.yaml"; pol "$OUT/chart-$v.yaml" pol-chart-$v
  note "values $(printf '%-8s' "$v") Kubescape $(c "$OUT/ks-chart-$v.json" --scores)   kube-linter $(c "$OUT/kl-chart-$v.json" --kl-count) errors   Polaris $(score pol-chart-$v)"
done
note "The chart's templates are fine; its defaults (tag latest, no resources, no securityContext) are what fail."
note "Scan the chart with the values you deploy, and make the defaults safe, because someone will install it without -f."
expect_eq "kube-linter errors with production values" "$(c "$OUT/kl-chart-prod.json" --kl-count)" 0
check "the default values score lower in Polaris" test "$(score pol-chart-default)" -lt "$(score pol-chart-prod)"

note "finished in $(( $(date +%s) - T0 ))s; every report is in out/"
summary "Project 59 - Three views of the same manifests"
