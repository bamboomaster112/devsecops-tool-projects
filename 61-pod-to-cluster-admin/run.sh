#!/usr/bin/env bash
# Project 61 - From pod to cluster-admin: an attacker with a shell in a web app's pod uses its service account
# token to start a privileged pod, reads the node's admin kubeconfig and owns the cluster. Three fixes, each of
# which breaks the chain on its own.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kind kubectl
OUT="$(out_dir "$HERE")"
NS="kbx61"; SA="system:serviceaccount:$NS:webapp"
T0=$(date +%s)

cleanup() {
  kubectl delete -f "$HERE/webapp.yaml" --ignore-not-found --wait=false >/dev/null 2>&1
  kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1
}
trap cleanup EXIT
attack() {  # attack <log name>: copy the files in and run the attacker's script inside the web app's pod
  local pod; pod=$(kubectl -n "$NS" get pod -l app=webapp -o jsonpath='{.items[0].metadata.name}')
  kubectl -n "$NS" exec -i "$pod" -- sh -c 'cat > /tmp/escape.yaml' < "$HERE/escape-pod.yaml"
  kubectl -n "$NS" exec -i "$pod" -- sh -s < "$HERE/attack.sh" > "$OUT/$1.txt" 2>&1
  sed 's/^/    /' "$OUT/$1.txt"
}
can() { kubectl auth can-i "$@" --as "$SA" 2>/dev/null; }

banner "Project 61 - From pod to cluster-admin" \
       "A service account token in a web app's pod is all it takes to own the cluster. Three fixes, each one enough."
fact "Every pod gets its service account's token mounted at /var/run/secrets/kubernetes.io/serviceaccount, unless told not to."
fact "Anyone who can create pods in a namespace without Pod Security can run a privileged pod there, and own its node."

step "0. The cluster and the web app"
kind_up
for image in alpine:3.22 registry.k8s.io/kubectl:v1.37.4; do docker image inspect "$image" >/dev/null 2>&1 || quiet docker pull "$image"; done
docker image inspect kbx61-webapp:1 >/dev/null 2>&1 || quiet docker build -t kbx61-webapp:1 -f "$HERE/webapp.Dockerfile" "$HERE"
kind_load kbx61-webapp:1 alpine:3.22
kubectl create namespace "$NS" >/dev/null 2>&1
kubectl apply -f "$HERE/webapp.yaml" >/dev/null
kubectl -n "$NS" rollout status deploy/webapp --timeout=180s >/dev/null
note "webapp runs as uid 10001 with the service account webapp, which a RoleBinding gives kbx61-pod-manager:"
note "create, get, list and delete pods, and exec into them, in $NS. The namespace has no Pod Security labels."
check "the web app is running" quiet kubectl -n "$NS" rollout status deploy/webapp --timeout=10s

step "1. The attack, from a shell inside the web app's pod"
attack before
kubectl -n "$NS" delete pod kbx61-escape --wait=false >/dev/null 2>&1
check "the attacker reached cluster-admin" grep -q "CLUSTER-ADMIN" "$OUT/before.txt"
check "can-i '*' '*' answered yes" grep -q "can-i '\*' '\*' --all-namespaces: yes" "$OUT/before.txt"

step "2. Fix 1: no token in a pod that does not call the API"
kubectl -n "$NS" patch serviceaccount webapp -p '{"automountServiceAccountToken": false}' >/dev/null
kubectl -n "$NS" patch deploy webapp -p '{"spec":{"template":{"spec":{"automountServiceAccountToken": false}}}}' >/dev/null
kubectl -n "$NS" rollout status deploy/webapp --timeout=180s >/dev/null
for _ in $(seq 30); do [ "$(kubectl -n "$NS" get pod -l app=webapp -o name | wc -l)" -eq 1 ] && break; sleep 2; done  # old pod gone
note "automountServiceAccountToken: false on the service account and the pod. The same attack:"
attack fix1
check "the attack stops at step 1" bash -c "grep -q BLOCKED '$OUT/fix1.txt' && ! grep -q '\[2\]' '$OUT/fix1.txt'"

step "3. Fix 2: no rights the app does not use"
note "Suppose the token leaks some other way (a mounted kubeconfig, a CI variable). What can the service account do?"
note "  before: create pods $(can create pods -n $NS), exec into pods $(can create pods/exec -n $NS)"
kubectl -n "$NS" delete rolebinding webapp-pod-manager >/dev/null
note "  after deleting the RoleBinding: create pods $(can create pods -n $NS), exec into pods $(can create pods/exec -n $NS)"
TOKEN=$(kubectl -n "$NS" create token webapp --duration=10m)
CA=$(mktemp); kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$CA"
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
# --kubeconfig=/dev/null: only the token authenticates (the admin kubeconfig's client certificate would win otherwise)
LEAK=$(kubectl --kubeconfig=/dev/null --server "$SERVER" --certificate-authority "$CA" --token "$TOKEN" \
  apply --dry-run=server -f "$HERE/escape-pod.yaml" 2>&1 | head -1); rm -f "$CA"
note "  the escape pod sent with a fresh token for webapp:"
printf '%s\n' "$LEAK" | fold -w 116 | sed 's/^/      /'
expect_eq "can the service account create pods" "$(can create pods -n "$NS")" no
expect_eq "can it exec into pods" "$(can create pods/exec -n "$NS")" no
check "the leaked token is refused" grep -q "forbidden" <<<"$LEAK"

step "4. Fix 3: Pod Security on the namespace"
note "Suppose someone gets pod create rights again. The namespace gets the restricted Pod Security Standard."
LBL=$(kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=latest --overwrite 2>&1 >/dev/null)
note "Labelling the namespace does not stop running pods; the API server only warns about them:"
printf '%s\n' "$LBL" | sed 's/^Warning: //' | fold -w 116 | sed 's/^/      /'
note "New pods are checked at admission. The escape pod, sent again:"
PSA=$(kubectl apply --dry-run=server -f "$HERE/escape-pod.yaml" 2>&1 | head -1)
printf '%s\n' "$PSA" | fold -w 116 | sed 's/^/      /'
note "That was the cluster admin's own request (server-side dry run): admission rejects the pod whoever sends it."
check "Pod Security rejects the escape pod" bash -c "grep -q 'violates PodSecurity' <<< \"\$1\"" _ "$PSA"

note "finished in $(( $(date +%s) - T0 ))s; the attack transcripts are in out/"
summary "Project 61 - From pod to cluster-admin"
