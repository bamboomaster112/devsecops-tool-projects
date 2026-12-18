#!/usr/bin/env bash
# Project 64 - OPA Gatekeeper: policy in Rego. Two ConstraintTemplates written in Rego (trusted registries, required
# labels), Constraints in deny and warn mode, and the audit that lists the pods that were there before the policy.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need kubectl helm jq
OUT="$(out_dir "$HERE")"
NS="kbx64"; GK_VERSION="3.24.0"
T0=$(date +%s)

cleanup() {
  kubectl delete -f "$HERE/constraints.yaml" --ignore-not-found >/dev/null 2>&1
  kubectl delete -f "$HERE/template-allowed-registries.yaml" -f "$HERE/template-required-labels.yaml" --ignore-not-found >/dev/null 2>&1
  kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1
  helm uninstall gatekeeper -n gatekeeper-system >/dev/null 2>&1
  kubectl delete namespace gatekeeper-system --wait=false >/dev/null 2>&1
  kubectl get crd -o name | grep gatekeeper.sh | xargs -r kubectl delete --wait=false >/dev/null 2>&1
}
trap cleanup EXIT
pod() {  # pod <name> <image> [labels]: try to create a pod; print what the API server says
  kubectl -n "$NS" run "$1" --image="$2" --restart=Never ${3:+--labels="$3"} 2>&1 | tr '\n' ' ' | cut -c1-230
}

banner "Project 64 - OPA Gatekeeper: policy in Rego" \
       "Trusted registries and required labels as Rego policies; deny, warn, and an audit of what was already running."
fact "Gatekeeper is a validating admission webhook: the API server asks it about every matching request before storing it."
fact "A ConstraintTemplate holds the Rego and becomes a new resource kind; each Constraint of that kind sets parameters and scope."

step "0. The cluster, Gatekeeper and some pods that were there first"
kind_up
helm upgrade --install gatekeeper gatekeeper --repo https://open-policy-agent.github.io/gatekeeper/charts \
  --version "$GK_VERSION" -n gatekeeper-system --create-namespace --wait --timeout 6m \
  --set replicas=1 --set auditInterval=10 --set postInstall.labelNamespace.enabled=false \
  --set postInstall.probeWebhook.enabled=false >/dev/null
kubectl create namespace "$NS" >/dev/null 2>&1
kubectl label namespace "$NS" kbx64-policy=on --overwrite >/dev/null
kubectl -n "$NS" run legacy-nginx --image=docker.io/library/nginx:1.29-alpine --restart=Never >/dev/null
kubectl -n "$NS" run legacy-tools --image=docker.io/library/busybox:1.37 --restart=Never --labels=owner=ops --command -- sleep 3600 >/dev/null
note "Gatekeeper $GK_VERSION (Helm chart, one replica, audit every 10 seconds) in gatekeeper-system."
note "Before any policy, two pods start in $NS from Docker Hub without the labels the team agreed on."
check "Gatekeeper is running" quiet kubectl -n gatekeeper-system rollout status deploy/gatekeeper-controller-manager --timeout=60s

step "1. The policies, in Rego"
kubectl apply -f "$HERE/template-allowed-registries.yaml" -f "$HERE/template-required-labels.yaml" >/dev/null
for _ in $(seq 60); do
  kubectl get crd kbxallowedregistries.constraints.gatekeeper.sh kbxrequiredlabels.constraints.gatekeeper.sh >/dev/null 2>&1 && break; sleep 2
done
note "template-allowed-registries.yaml: a violation for every container whose image does not start with a trusted prefix."
note "template-required-labels.yaml: a violation for each missing label, and for each label that does not match its regex."
note "Gatekeeper compiled them into two new kinds: $(kubectl api-resources --api-group constraints.gatekeeper.sh -o name | tr '\n' ' ')"
kubectl apply -f "$HERE/constraints.yaml" >/dev/null
sleep 15
note "Constraints: trusted-registries (deny: registry.k8s.io/, ghcr.io/kbx/) and owner-and-team (warn: owner, team)."
check "both ConstraintTemplates are created" bash -c "kubectl get constrainttemplate kbxallowedregistries kbxrequiredlabels -o jsonpath='{.items[*].status.created}' | grep -q 'true true'"

step "2. New pods, at admission"
N1=$(pod new-nginx docker.io/library/nginx:1.29-alpine owner=ana.silva,team=payments)
P1=$(pod new-pause1 registry.k8s.io/pause:3.10)
P2=$(pod new-pause2 registry.k8s.io/pause:3.10 owner=ana.silva,team=payments)
note "Docker Hub image:                    $N1"
note "Trusted registry, no labels:         $P1"
note "Trusted registry, labels as agreed:  $P2"
check "Gatekeeper denied the Docker Hub pod" bash -c "grep -q 'denied the request: \[trusted-registries\]' <<<\"\$1\" && ! kubectl -n $NS get pod new-nginx >/dev/null 2>&1" _ "$N1"
check "the pod without labels was created, with a warning" bash -c "grep -q 'Warning: \[owner-and-team\]' <<<\"\$1\" && kubectl -n $NS get pod new-pause1 >/dev/null 2>&1" _ "$P1"
check "the pod with the agreed labels was created, no warning" bash -c "! grep -q 'Warning' <<<\"\$1\" && kubectl -n $NS get pod new-pause2 >/dev/null 2>&1" _ "$P2"

step "3. Audit: what was already running"
for _ in $(seq 30); do
  [ "$(kubectl get kbxallowedregistries trusted-registries -o jsonpath='{.status.totalViolations}' 2>/dev/null)" -ge 2 ] 2>/dev/null && break; sleep 3
done
for c in kbxallowedregistries/trusted-registries kbxrequiredlabels/owner-and-team; do
  kubectl get "$c" -o json > "$OUT/audit-${c##*/}.json"
  note "$c: $(jq -r '.status.totalViolations' "$OUT/audit-${c##*/}.json") violations"
  jq -r '.status.violations[]? | "      \(.enforcementAction)  \(.namespace)/\(.name): \(.message)"' "$OUT/audit-${c##*/}.json" | cut -c1-150
done
note "Admission only sees new requests. The audit finds the pods that were running before the policy existed."
expect_ge "pods from untrusted registries found by the audit" "$(jq -r '.status.totalViolations' "$OUT/audit-trusted-registries.json")" 2
check "the audit names legacy-nginx" grep -q legacy-nginx "$OUT/audit-trusted-registries.json"

note "finished in $(( $(date +%s) - T0 ))s; Gatekeeper is removed again at the end"
summary "Project 64 - OPA Gatekeeper"
