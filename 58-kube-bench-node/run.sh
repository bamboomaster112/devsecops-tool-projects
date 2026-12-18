#!/usr/bin/env bash
# Project 58 - kube-bench: the CIS Kubernetes Benchmark for a cluster node. Run it as a Job on the kind node,
# trace each FAIL to the flag or file behind it, fix four flags in the static pod manifests, run it again, restore.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kubectl python3
OUT="$(out_dir "$HERE")"
NS="kbx58"; NODE="$KBX_CLUSTER-control-plane"; MANIFESTS="/etc/kubernetes/manifests"; BACKUP="/etc/kubernetes/kbx58-backup"
T0=$(date +%s)

restore() {  # put the original static pod manifests back (kubelet restarts the pods), once
  docker exec "$NODE" test -d "$BACKUP" 2>/dev/null || return 0
  docker exec "$NODE" sh -c "cp $BACKUP/*.yaml $MANIFESTS/ && rm -rf $BACKUP"
  wait_api
}
cleanup() { restore; kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1; }
trap cleanup EXIT
wait_api() { sleep 5; for _ in $(seq 90); do kubectl get --raw /readyz >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
bench() {  # bench <name>: run kube-bench as a Job, JSON in out/<name>.json
  kubectl -n "$NS" delete job kube-bench --ignore-not-found >/dev/null 2>&1
  kubectl -n "$NS" apply -f "$HERE/kube-bench-job.yaml" >/dev/null
  kubectl -n "$NS" wait --for=condition=complete job/kube-bench --timeout=300s >/dev/null
  kubectl -n "$NS" logs job/kube-bench > "$OUT/$1.json"
}
b() { python3 "$HERE/bench_json.py" "$OUT/$1.json" "${@:2}"; }
add_flag() {  # add_flag <component> <flag>: add a command-line flag to a static pod manifest on the node
  docker exec "$NODE" sed -i -E "s|^( *)- $1\$|&\n\1- $2|" "$MANIFESTS/$1.yaml"
}
flag_live() {  # flag_live <component> <flag>: the running pod has the flag
  kubectl -n kube-system get pod "$1-$NODE" -o jsonpath='{.spec.containers[0].command}' 2>/dev/null | grep -q -- "$2"
}
test_for() { python3 - "$OUT/$1.json" "$2" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
for c in data["Controls"]:
    for g in c["tests"]:
        for r in g["results"]:
            if sys.argv[2] in r["test_desc"] and r["status"] == "FAIL":
                print(r["test_number"]); sys.exit(0)
PY
}

banner "Project 58 - kube-bench: the CIS benchmark for a cluster node" \
       "Control plane, etcd and kubelet checks on the kind node; each FAIL traced to its flag, four of them fixed."
fact "The CIS Kubernetes Benchmark checks the flags and config files of the API server, controller manager, scheduler, etcd and kubelet."
fact "kube-bench runs as a Job with hostPID and the node's config folders mounted read-only, so it sees what the node runs."

step "0. The cluster and the bench"
kind_up
kubectl create namespace "$NS" >/dev/null 2>&1
note "kind cluster $KBX_CLUSTER: $(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}'), node $NODE."
note "kube-bench v0.17.0 knows Kubernetes up to 1.35, so the Job names the CIS 2.0 benchmark (--benchmark cis-2.0)."
check "the node is Ready" quiet kubectl wait --for=condition=Ready "node/$NODE" --timeout=60s

step "1. Run kube-bench on the node"
bench before
b before
check "kube-bench produced a report" test -s "$OUT/before.json"

step "2. Four FAILs, traced to their flags"
T_API=$(python3 - "$OUT/before.json" <<'PY'
import json, sys
for c in json.load(open(sys.argv[1]))["Controls"]:
    for g in c["tests"]:
        for r in g["results"]:
            if r["status"] == "FAIL" and "--profiling" in r["test_desc"]:
                print(r["test_number"], c["id"])
PY
)
note "The --profiling checks that fail (test, section):"
printf '%s\n' "$T_API" | sed 's/^/      /'
T_MAXAGE=$(test_for before "audit-log-maxage")
note "and the audit log retention check: ${T_MAXAGE:-none failing}"
note "kube-apiserver's command in $MANIFESTS/kube-apiserver.yaml on the node has no --profiling flag, so it defaults to true:"
docker exec "$NODE" grep -cE -- '--profiling' "$MANIFESTS/kube-apiserver.yaml" | sed 's/^/      lines with --profiling: /'
expect_ge "--profiling FAILs before the fix" "$(printf '%s\n' "$T_API" | grep -c .)" 3

step "3. Fix four flags in the static pod manifests"
docker exec "$NODE" sh -c "mkdir -p $BACKUP && cp $MANIFESTS/*.yaml $BACKUP/"
add_flag kube-apiserver --profiling=false
add_flag kube-apiserver --audit-log-maxage=30
add_flag kube-controller-manager --profiling=false
add_flag kube-scheduler --profiling=false
note "Backed up the manifests to $BACKUP on the node, then added the flags. The kubelet restarts each static pod."
wait_api
for _ in $(seq 60); do
  flag_live kube-apiserver profiling=false && flag_live kube-controller-manager profiling=false && flag_live kube-scheduler profiling=false && break
  sleep 3
done
check "all three components run with --profiling=false" bash -c "for c in kube-apiserver kube-controller-manager kube-scheduler; do kubectl -n kube-system get pod \$c-$NODE -o jsonpath='{.spec.containers[0].command}' | grep -q profiling=false || exit 1; done"

step "4. Run kube-bench again"
bench after
b after | head -8
note "What changed:"
python3 "$HERE/bench_json.py" "$OUT/before.json" "$OUT/after.json" --diff
expect_eq "--profiling FAILs after the fix" "$(python3 - "$OUT/after.json" <<'PY'
import json, sys
print(sum(1 for c in json.load(open(sys.argv[1]))["Controls"] for g in c["tests"] for r in g["results"]
          if r["status"] == "FAIL" and "--profiling" in r["test_desc"]))
PY
)" 0
check "fewer FAILs than before" test "$(b after --fails | grep -c .)" -lt "$(b before --fails | grep -c .)"

step "5. Put the cluster back"
restore
note "The original manifests are back, so the next projects start from kind's defaults."
check "the API server answers after the restore" bash -c "kubectl get --raw /readyz >/dev/null"

note "finished in $(( $(date +%s) - T0 ))s; before.json and after.json are in out/"
summary "Project 58 - kube-bench"
