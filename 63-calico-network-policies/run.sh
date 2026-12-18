#!/usr/bin/env bash
# Project 63 - NetworkPolicies with Calico: everything reaches the database until a default-deny policy stops it;
# one allow rule opens exactly one path; then a Calico GlobalNetworkPolicy keeps a guardrail no namespace can undo.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kind kubectl
OUT="$(out_dir "$HERE")"
T0=$(date +%s)

cleanup() {
  kubectl delete -f "$HERE/guardrail.yaml" --ignore-not-found >/dev/null 2>&1
  kubectl delete namespace kbx63 kbx63-sandbox --wait=false >/dev/null 2>&1
}
trap cleanup EXIT
reach() {  # reach <namespace> <pod>: does the pod get an answer from the database?
  kubectl -n "$1" exec "$2" -- wget -qO- -T 3 http://db.kbx63.svc.cluster.local:5432/ 2>/dev/null | grep -q 'customer records' && echo yes || echo no
}
matrix() {  # one line: who reaches the database now
  A=$(reach kbx63 api); W=$(reach kbx63 web); E=$(reach kbx63-sandbox experiment)
  printf '      api %-4s  web %-4s  sandbox/experiment %s\n' "$A" "$W" "$E"
}
settle() { sleep 5; }   # Calico programs the rules on the node within a second or two
matrix_until() {  # matrix_until <expected> <file>: on a busy node, DNS and Calico can take longer; retry up to 6 times
  local m
  for _ in 1 2 3 4 5 6; do m=$(matrix); grep -qE "$1" <<<"$m" && break; sleep 4; done
  printf '%s\n' "$m" | tee "$2"
}

banner "Project 63 - NetworkPolicies with Calico" \
       "Default deny, one allow rule, and a cluster-wide Calico guardrail that a namespace's own policy cannot override."
fact "Without a NetworkPolicy every pod can reach every other pod, in every namespace."
fact "NetworkPolicies are enforced by the network plugin: the cluster's CNI here is Calico, which also adds global policies."

step "0. The cluster, the database and three clients"
kind_up
for image in alpine:3.22 busybox:1.37; do docker image inspect "$image" >/dev/null 2>&1 || quiet docker pull "$image"; done
kind_load alpine:3.22 busybox:1.37
kubectl apply -f "$HERE/app.yaml" >/dev/null 2>&1   # the namespaces; their pods can race the default service account
kind_wait_sa kbx63 kbx63-sandbox
kubectl apply -f "$HERE/app.yaml" >/dev/null
kubectl -n kbx63 wait --for=condition=Ready pod --all --timeout=180s >/dev/null
kubectl -n kbx63-sandbox wait --for=condition=Ready pod --all --timeout=180s >/dev/null
note "Calico $(kubectl -n kube-system get ds calico-node -o jsonpath='{.spec.template.spec.containers[0].image}' | sed 's/.*://')"
note "kbx63 (env=prod): db (port 5432), api, web.   kbx63-sandbox (env=sandbox): experiment."
check "the pods are ready" quiet kubectl -n kbx63 wait --for=condition=Ready pod/db --timeout=10s

step "1. No policy: everyone reaches the database"
matrix_until "api yes +web yes +sandbox/experiment yes" "$OUT/1-none.txt"
check "the sandbox reaches production's database" grep -q 'experiment yes' "$OUT/1-none.txt"

step "2. Default deny in kbx63"
kubectl apply -f "$HERE/default-deny.yaml" >/dev/null; settle
matrix_until "api no +web no +sandbox/experiment no" "$OUT/2-deny.txt"
check "nobody reaches the database" grep -q 'api no    web no    sandbox/experiment no' "$OUT/2-deny.txt"

step "3. One allow rule: api to db on 5432"
kubectl apply -f "$HERE/allow-api-to-db.yaml" >/dev/null; settle
matrix_until "api yes +web no +sandbox/experiment no" "$OUT/3-allow.txt"
check "only api reaches the database" grep -q 'api yes   web no    sandbox/experiment no' "$OUT/3-allow.txt"

step "4. Someone adds a rule that is too broad"
kubectl apply -f "$HERE/too-broad.yaml" >/dev/null; settle
matrix_until "experiment yes" "$OUT/4-broad.txt"
note "Policies add up: allow-db-from-anywhere opens port 5432 to every namespace, the sandbox included."
check "the sandbox reaches the database again" grep -q 'experiment yes' "$OUT/4-broad.txt"

step "5. A Calico guardrail: sandbox never reaches prod"
kubectl apply -f "$HERE/guardrail.yaml" >/dev/null; settle
matrix_until "api yes .*experiment no" "$OUT/5-guardrail.txt"
note "The GlobalNetworkPolicy has order 100; Calico gives Kubernetes NetworkPolicies order 1000, so it is evaluated first."
note "Its Deny ends the evaluation for sandbox traffic; its Pass hands all other traffic on to the namespace's own policies."
check "the guardrail blocks the sandbox despite the broad rule" grep -q 'experiment no' "$OUT/5-guardrail.txt"
check "api still reaches the database" grep -q 'api yes' "$OUT/5-guardrail.txt"

note "finished in $(( $(date +%s) - T0 ))s"
summary "Project 63 - NetworkPolicies with Calico"
