#!/usr/bin/env bash
# Project 65 - Built-in guardrails: Pod Security Admission on a namespace (warn, then baseline, then restricted), and
# ValidatingAdmissionPolicies written in CEL, enforced by the API server with nothing installed.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need kubectl
OUT="$(out_dir "$HERE")"
NS="kbx65"
T0=$(date +%s)

cleanup() {
  kubectl delete -f "$HERE/cel-policies.yaml" --ignore-not-found >/dev/null 2>&1
  kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1
}
trap cleanup EXIT
say() { tr '\n' ' ' | sed 's/  */ /g' | fold -s -w 112 | sed 's/^/      /'; echo; }   # wrap the API server's answer
psa() { kubectl label namespace "$NS" "$@" --overwrite 2>&1; }

banner "Project 65 - Built-in guardrails: Pod Security Admission and CEL policies" \
       "The restricted Pod Security Standard on a namespace, and two CEL policies the API server enforces by itself."
fact "Pod Security Admission is built into the API server: one label per mode (enforce, audit, warn) and level per namespace."
fact "ValidatingAdmissionPolicy is GA since Kubernetes 1.30: rules in CEL, evaluated in the API server, with no webhook to run."

step "0. The cluster and a namespace"
kind_up
kubectl create namespace "$NS" >/dev/null 2>&1; kind_wait_sa "$NS"
note "Pod Security levels: privileged (no limits), baseline (blocks known privilege escalations), restricted (hardened)."
check "the namespace exists" quiet kubectl get namespace "$NS"

step "1. warn=restricted: find out first"
psa pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/warn-version=latest >/dev/null
note "kubectl apply -f app.yaml:"
kubectl -n "$NS" apply -f "$HERE/app.yaml" 2>&1 | tee "$OUT/1-warn.txt" | say
note "The Deployment is created; every gap to restricted is listed as a warning, to the person who applied it."
check "the warning names the missing seccompProfile" grep -q seccompProfile "$OUT/1-warn.txt"

step "2. enforce=baseline: the dangerous things stop now"
psa pod-security.kubernetes.io/enforce=baseline pod-security.kubernetes.io/enforce-version=latest >/dev/null
note "A privileged pod in the host's PID namespace:"
kubectl -n "$NS" apply -f "$HERE/privileged-pod.yaml" 2>&1 | tee "$OUT/2-privileged.txt" | say
check "baseline rejects the privileged pod" grep -q 'violates PodSecurity "baseline:latest"' "$OUT/2-privileged.txt"

step "3. enforce=restricted: check before you switch"
note "kubectl label --dry-run=server lists what already runs that would break the new level:"
kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=restricted --overwrite --dry-run=server 2>&1 | tee "$OUT/3-dryrun.txt" | say
psa pod-security.kubernetes.io/enforce=restricted >/dev/null
kubectl -n "$NS" rollout restart deploy/shop >/dev/null 2>&1; sleep 5
note "After the switch, the Deployment's new ReplicaSet cannot create pods:"
kubectl -n "$NS" get events --field-selector reason=FailedCreate -o jsonpath='{.items[-1:].message}' 2>/dev/null | say
kubectl -n "$NS" apply -f "$HERE/app-restricted.yaml" 2>&1 | say
kubectl -n "$NS" rollout status deploy/shop --timeout=120s >/dev/null 2>&1
for _ in $(seq 30); do [ "$(kubectl -n "$NS" get pods -l app=shop --no-headers 2>/dev/null | wc -l)" -eq 1 ] && break; sleep 2; done
note "With runAsNonRoot, a seccomp profile, no privilege escalation and no capabilities, the pod runs: $(kubectl -n "$NS" get pods -l app=shop --field-selector=status.phase=Running --no-headers 2>/dev/null | wc -l) running."
check "the dry run warned about the existing pod" grep -q "existing pods" "$OUT/3-dryrun.txt"
check "the restricted Deployment runs" quiet kubectl -n "$NS" rollout status deploy/shop --timeout=5s

step "4. CEL policies: what Pod Security does not cover"
kubectl apply -f "$HERE/cel-policies.yaml" >/dev/null; sleep 3
note "kbx65-no-latest-tag: a Deployment with image :latest:"
kubectl -n "$NS" create deployment latest --image=registry.k8s.io/pause:latest --dry-run=server 2>&1 | grep -v "^Warning:" | tee "$OUT/4-latest.txt" | say
note "kbx65-no-nodeport: a NodePort Service:"
kubectl -n "$NS" create service nodeport shop --tcp=80:8080 --dry-run=server 2>&1 | tee "$OUT/4-nodeport.txt" | say
note "A ClusterIP Service: $(kubectl -n "$NS" create service clusterip shop --tcp=80:8080 2>&1)"
check "the :latest Deployment is denied by the CEL policy" grep -q "kbx65-no-latest-tag" "$OUT/4-latest.txt"
check "the NodePort Service is denied" grep -q "kbx65-no-nodeport" "$OUT/4-nodeport.txt"
check "the ClusterIP Service exists" quiet kubectl -n "$NS" get service shop

note "finished in $(( $(date +%s) - T0 ))s"
summary "Project 65 - Built-in guardrails"
