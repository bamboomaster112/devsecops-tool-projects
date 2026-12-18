#!/usr/bin/env bash
# Project 60 - RBAC least privilege from audit logs: an app bound to the built-in "edit" role, the API calls it
# really makes read from the audit log, the smallest Role built from them with audit2rbac, and who can read Secrets.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kubectl audit2rbac rbac-tool jq python3
OUT="$(out_dir "$HERE")"
NS="kbx60"; SA="system:serviceaccount:$NS:reporter"; NODE="$KBX_CLUSTER-control-plane"
T0=$(date +%s)

cleanup() { kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1; }
trap cleanup EXIT
can() { kubectl auth can-i "$@" --as "$SA" -n "$NS" 2>/dev/null; }
calls() {  # the reporter's API calls in the audit log since the given time: verb, resource, name, response code
  # -R with fromjson?: a line the API server was still writing (or a damaged one) is skipped, not fatal
  docker exec "$NODE" cat /var/log/kubernetes/audit/audit.log |
    jq -R -c --arg u "$SA" --arg t "$1" 'fromjson? | select(.user.username == $u and .stageTimestamp >= $t)' > "$OUT/audit-$2.jsonl"
}
last_status() { kubectl -n "$NS" logs deploy/reporter --tail=1 2>/dev/null; }

banner "Project 60 - RBAC least privilege from audit logs" \
       "The API calls an app really makes, read from the audit log, turned into the smallest Role that lets it work."
fact "The built-in edit role can read every Secret in its namespace, and create or delete Deployments, Pods and Services."
fact "The API server's audit log records who made each request, the verb, the resource and the answer."

step "0. The cluster and the reporter app"
kind_up
kubectl create namespace "$NS" >/dev/null 2>&1
kubectl -n "$NS" create secret generic reporter-db --from-literal=password="kbx60-$(rand_hex 8)" >/dev/null
kubectl apply -f "$HERE/reporter.yaml" >/dev/null
kubectl -n "$NS" rollout status deploy/reporter --timeout=180s >/dev/null
START=$(date -u +%Y-%m-%dT%H:%M:%S)
note "reporter lists the pods in $NS and reads its ConfigMap every 5 seconds, as $SA."
note "It is bound to the built-in ClusterRole edit through the RoleBinding reporter-edit."
sleep 6
note "Last log line: $(last_status)"
check "the reporter's calls succeed" bash -c "kubectl -n $NS logs deploy/reporter --tail=1 | grep -q 'list pods: 200  get configmap: 200'"

step "1. What edit allows"
note "kubectl auth can-i --list for the reporter, rules for this namespace (first 12):"
kubectl auth can-i --list --as "$SA" -n "$NS" 2>/dev/null | head -13 | sed 's/^/      /'
note "can it read Secrets?        $(can get secrets)"
note "can it delete Deployments?  $(can delete deployments)"
note "can it create Pods?         $(can create pods)"
rbac-tool who-can get secrets > "$OUT/who-can-before.txt" 2>&1
note "rbac-tool who-can get secrets: $(grep -c 'ServiceAccount' "$OUT/who-can-before.txt") service accounts in the cluster can, including these from $NS:"
grep 'ServiceAccount' "$OUT/who-can-before.txt" | grep -w "$NS" | sed 's/^ */      /'
expect_eq "the reporter can read Secrets" "$(can get secrets)" yes
check "rbac-tool lists the reporter" bash -c "grep 'ServiceAccount' '$OUT/who-can-before.txt' | grep -w '$NS' | grep -qw reporter"

step "2. What the reporter actually did"
sleep 20
calls "$START" before
note "Audit events from $SA in the last $(( $(date +%s) - $(date -d "$START" +%s) )) seconds: $(wc -l < "$OUT/audit-before.jsonl")"
jq -r '"\(.verb) \(.objectRef.resource)\(if .objectRef.name then "/" + .objectRef.name else "" end) -> \(.responseStatus.code)"' \
  "$OUT/audit-before.jsonl" | sort | uniq -c | sed 's/^/      /'
note "Two calls, over and over: list pods, and get one ConfigMap by name. Nothing else."
expect_ge "audit events from the reporter" "$(wc -l < "$OUT/audit-before.jsonl")" 4

step "3. audit2rbac: the smallest Role"
audit2rbac --filename "$OUT/audit-before.jsonl" --serviceaccount "$NS:reporter" --generate-name reporter-least \
  > "$OUT/reporter-least.yaml" 2>"$OUT/audit2rbac.err"
note "Generated from the audit log (out/reporter-least.yaml):"
sed -n '/^kind: Role$/,/^---/p' "$OUT/reporter-least.yaml" | grep -v '^---' | sed 's/^/      /'
check "audit2rbac wrote a Role and a RoleBinding" bash -c "grep -q '^kind: Role\$' '$OUT/reporter-least.yaml' && grep -q '^kind: RoleBinding\$' '$OUT/reporter-least.yaml'"

step "4. Swap edit for the small Role"
kubectl apply -f "$OUT/reporter-least.yaml" >/dev/null
kubectl -n "$NS" delete rolebinding reporter-edit >/dev/null
SWAP=$(date -u +%Y-%m-%dT%H:%M:%S)
sleep 12
note "Last log line: $(last_status)"
note "can it read Secrets?        $(can get secrets)"
note "can it delete Deployments?  $(can delete deployments)"
note "can it list pods?           $(can list pods)"
calls "$SWAP" after
note "Calls since the swap: $(wc -l < "$OUT/audit-after.jsonl"), refused (403): $(jq -s '[.[] | select(.responseStatus.code == 403)] | length' "$OUT/audit-after.jsonl")"
check "the reporter still works" bash -c "kubectl -n $NS logs deploy/reporter --tail=1 | grep -q 'list pods: 200  get configmap: 200'"
expect_eq "the reporter can read Secrets" "$(can get secrets)" no
expect_eq "the reporter can delete Deployments" "$(can delete deployments)" no
expect_eq "refused calls since the swap" "$(jq -s '[.[] | select(.responseStatus.code == 403)] | length' "$OUT/audit-after.jsonl")" 0

step "5. Who can read Secrets now"
rbac-tool who-can get secrets > "$OUT/who-can-after.txt" 2>&1
note "rbac-tool who-can get secrets: $(grep -c 'ServiceAccount' "$OUT/who-can-after.txt") service accounts, from $NS: $(grep 'ServiceAccount' "$OUT/who-can-after.txt" | grep -cw "$NS")"
check "the reporter is no longer on the list" bash -c "grep -q 'ServiceAccount' '$OUT/who-can-after.txt' && ! grep 'ServiceAccount' '$OUT/who-can-after.txt' | grep -w '$NS' | grep -qw reporter"

note "finished in $(( $(date +%s) - T0 ))s; the audit events and the generated Role are in out/"
summary "Project 60 - RBAC least privilege from audit logs"
