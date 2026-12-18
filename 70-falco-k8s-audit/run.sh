#!/usr/bin/env bash
# Project 70 - Falco on Kubernetes audit logs. A normal hour on the cluster, then a stolen CI token, an exec,
# a port-forward and a debug container. Falco's k8saudit plugin reads the API server's audit log file:
# first with the upstream rules as published (noise), then tuned (signal).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kind kubectl python3
OUT="$(out_dir "$HERE")"
NS="kbx70"; NODE="$KBX_CLUSTER-control-plane"
FALCO_IMAGE="${FALCO_IMAGE:-falcosecurity/falco:0.45.2}"
PLUGINS="$HOME/.kbx/falco-plugins"; RULES="$HOME/.kbx/falco-rules/k8saudit-0.18.0"
T0=$(date +%s)

cleanup() { kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1; pkill -f "port-forward -n $NS" 2>/dev/null; }
trap cleanup EXIT
r() { python3 "$HERE/falco_report.py" "$@"; }
falco_run() {  # falco_run <config> <alerts file>: Falco over out/logs/audit.jsonl, no driver, no network
  # Falco exits at the end of the file; the timeout (SIGINT, like Ctrl-C) is only a safety net.
  timeout -s INT 300 docker run --rm --network none -e HOST_ROOT=/ \
    -v "$HERE/$1:/kbx/falco.yaml:ro" -v "$RULES:/kbx/rules:ro" -v "$HERE:/kbx/local:ro" \
    -v "$PLUGINS:/kbx/plugins:ro" -v "$OUT/logs:/kbx/logs:ro" \
    --entrypoint /usr/bin/falco "$FALCO_IMAGE" -c /kbx/falco.yaml --disable-source syscall \
    > "$OUT/$2.raw" 2> "$OUT/$2.log"
  local rc=$?; grep '^{' "$OUT/$2.raw" > "$OUT/$2" || true; return $rc
}

banner "Project 70 - Falco on Kubernetes audit logs" \
       "A stolen CI token, an exec and a debug container, found in the API server's audit log."
fact "Every request to the Kubernetes API can be written to an audit log: who, what verb, which object, from where, allowed or not."
fact "Falco's k8saudit plugin turns those events into alerts with the same rule language it uses for system calls."

step "0. The cluster, the plugin and the app"
for f in "$PLUGINS/libk8saudit.so" "$PLUGINS/libjson.so" "$RULES/k8s_audit_rules.yaml"; do
  check "$(basename "$f") is installed (setup/install-series2.sh)" test -s "$f"
done
docker image inspect "$FALCO_IMAGE" >/dev/null 2>&1 || quiet docker pull "$FALCO_IMAGE"
kind_up
docker image inspect alpine:3.22 >/dev/null 2>&1 || quiet docker pull alpine:3.22
kind_load alpine:3.22
START=$(date -u +%Y-%m-%dT%H:%M:%S)
note "Audit window opens at $START UTC. The API server writes Metadata-level events to $(kind_audit_log)."
kubectl create namespace "$NS" >/dev/null
kubectl -n "$NS" create secret generic db-creds --from-literal=password="kbx70-$(rand_alnum 20)" >/dev/null
kubectl apply -f "$HERE/app.yaml" >/dev/null
kubectl -n "$NS" rollout status deploy/app --timeout=180s >/dev/null
POD=$(kubectl -n "$NS" get pod -l app=app -o jsonpath='{.items[0].metadata.name}')
note "Namespace $NS: deployment app ($POD), Secret db-creds, service account ci-bot that may get Secrets in $NS."

step "1. A normal hour: an admin looks around"
for c in "get pods" "get deploy" "describe deploy app" "logs deploy/app" "get events"; do
  kubectl -n "$NS" $c >/dev/null 2>&1; note "kubectl -n $NS $c"
done

step "2. The incident"
note "a) The CI token leaks (a build log, a laptop). Someone uses it from outside the cluster:"
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$OUT/ca.crt"
TOK=$(kubectl -n "$NS" create token ci-bot --duration=10m)
CI=(kubectl --kubeconfig=/dev/null --server="$SERVER" --certificate-authority="$OUT/ca.crt" --token="$TOK")
"${CI[@]}" -n "$NS" get secret db-creds -o jsonpath='{.data.password}' >/dev/null 2>&1 && note "   ci-bot: get secret db-creds in $NS -> allowed"
"${CI[@]}" -n kube-system get secret bootstrap-token-abcdef >/dev/null 2>&1 || note "   ci-bot: get a Secret in kube-system -> forbidden"
"${CI[@]}" auth can-i --list -n "$NS" >/dev/null 2>&1; note "   ci-bot: auth can-i --list"
note "b) An admin execs into the pod and reads a file:"
kubectl -n "$NS" exec "$POD" -- cat /etc/hostname >/dev/null; note "   kubectl exec $POD -- cat /etc/hostname"
note "c) A port-forward to the pod:"
kubectl port-forward -n "$NS" --address 127.0.0.1 "pod/$POD" 18070:8080 >/dev/null 2>&1 & PF=$!
sleep 3; curl -s -m 2 -o /dev/null http://127.0.0.1:18070/ 2>/dev/null; kill "$PF" 2>/dev/null; wait "$PF" 2>/dev/null
note "   kubectl port-forward --address 127.0.0.1 pod/$POD 18070:8080, and one connection through it"
note "d) A debug container added to the running pod:"
kubectl -n "$NS" debug "$POD" --image=alpine:3.22 --image-pull-policy=IfNotPresent -c dbg -- sleep 5 >/dev/null 2>&1
note "   kubectl debug $POD --image=alpine:3.22 -c dbg"
sleep 3

step "3. Read the audit log"
mkdir -p "$OUT/logs"
docker exec "$NODE" cat /var/log/kubernetes/audit/audit.log | python3 -c '
import json, sys
start = sys.argv[1]
for line in sys.stdin:
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get("stageTimestamp", "")[:19] >= start:
        sys.stdout.write(line)' "$START" > "$OUT/logs/audit.jsonl"
N=$(wc -l < "$OUT/logs/audit.jsonl" | tr -d ' ')
note "$N audit events in the window ($(du -h "$OUT/logs/audit.jsonl" | cut -f1)), from these users:"
python3 - "$OUT/logs/audit.jsonl" <<'PY' | sed 's/^/      /'
import collections, json, sys
c = collections.Counter(json.loads(l)["user"]["username"] for l in open(sys.argv[1]))
for u, n in c.most_common(6): print(f"{n:5d}  {u}")
PY
expect_ge "audit events in the window" "$N" 50

step "4. Falco with the upstream rules as published"
falco_run falco-raw.yaml alerts-raw.jsonl; RC=$?
RAW=$(r "$OUT/alerts-raw.jsonl" --total)
note "k8saudit-rules 0.18, every priority: $RAW alerts for $N events. The rules that fired most:"
r "$OUT/alerts-raw.jsonl" --top 8 | sed 's/^/    /'
note "Half of it is INFO bookkeeping (every namespace gets a service account), and the controller manager creating its own"
note "service accounts in kube-system at start, which the upstream rule reports as a WARNING."
expect_eq "falco exit code" "$RC" 0

step "5. Tuned: NOTICE and above, one exception, one new rule"
note "kbx_k8s_rules.yaml: the controller manager may create service accounts in kube-system; a service account token used"
note "from outside the pod network (10.244.0.0/16) is CRITICAL. falco-tuned.yaml keeps only NOTICE and above."
falco_run falco-tuned.yaml alerts.jsonl
TUNED=$(r "$OUT/alerts.jsonl" --total)
note "$TUNED alerts, in order:"
r "$OUT/alerts.jsonl" --timeline | sed 's/^/    /'

step "6. Checks"
expect_ge "Attach/Exec Pod" "$(r "$OUT/alerts.jsonl" --count 'Attach/Exec Pod')" 1
expect_ge "K8s Secret Get Successfully by ci-bot" "$(r "$OUT/alerts.jsonl" --count 'K8s Secret Get Successfully' --user "system:serviceaccount:$NS:ci-bot")" 1
expect_ge "K8s Secret Get Unsuccessfully Tried" "$(r "$OUT/alerts.jsonl" --count 'K8s Secret Get Unsuccessfully Tried')" 1
expect_ge "KBX Service Account Token Used Off The Pod Network" "$(r "$OUT/alerts.jsonl" --count 'KBX Service Account Token Used Off The Pod Network')" 3
expect_ge "port-forward" "$(r "$OUT/alerts.jsonl" --count 'port-forward')" 1
expect_ge "EphemeralContainers Created" "$(r "$OUT/alerts.jsonl" --count 'EphemeralContainers Created')" 1
expect_eq "service accounts the controller manager created, after tuning" "$(python3 - "$OUT/alerts.jsonl" <<'PY'
import json, sys
print(sum(1 for l in open(sys.argv[1]) if json.loads(l).get("output_fields", {}).get("ka.user.name", "") == "system:kube-controller-manager"))
PY
)" 0
check "tuning cut the alerts by more than half" test "$(( TUNED * 2 ))" -lt "$RAW"

note "finished in $(( $(date +%s) - T0 ))s; the audit window and both alert files are in out/"
summary "Project 70 - Falco on Kubernetes audit logs"
