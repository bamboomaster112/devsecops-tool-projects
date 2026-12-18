#!/usr/bin/env bash
# Project 68 - OpenBao and External Secrets Operator: a password kept in OpenBao, synced into a Kubernetes Secret by
# ESO (which logs in with a service account token, not a stored credential), rotated in OpenBao, and picked up by the
# running pod without a redeploy.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kind kubectl helm
OUT="$(out_dir "$HERE")"
NS="kbx68"; BAO_NS="kbx68-bao"; ESO_CHART="2.15.0"
T0=$(date +%s)

cleanup() {
  kubectl delete namespace "$NS" "$BAO_NS" --wait=false >/dev/null 2>&1
  kubectl delete clusterrolebinding kbx68-openbao-tokenreview --ignore-not-found >/dev/null 2>&1
  helm uninstall external-secrets -n external-secrets >/dev/null 2>&1
  kubectl delete namespace external-secrets --wait=false >/dev/null 2>&1
  kubectl get crd -o name | grep external-secrets.io | xargs -r kubectl delete --wait=false >/dev/null 2>&1
}
trap cleanup EXIT
bao() { kubectl -n "$BAO_NS" exec -i deploy/openbao -- env BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN="$ROOT" bao "$@"; }
k8s_secret() { kubectl -n "$NS" get secret db-creds -o jsonpath='{.data.password}' 2>/dev/null | base64 -d; }
app_line() { kubectl -n "$NS" logs deploy/app --tail=1 2>/dev/null; }

banner "Project 68 - OpenBao and External Secrets Operator" \
       "A password lives in OpenBao; ESO keeps a Kubernetes Secret in step; rotating it reaches the running pod."
fact "OpenBao is the open-source fork of HashiCorp Vault under the Linux Foundation; ESO's Vault provider works with it."
fact "ESO logs in to OpenBao with a short-lived token for its own service account: no OpenBao credential is stored in the cluster."

step "0. OpenBao, External Secrets Operator and the app's namespace"
kind_up
docker image inspect alpine:3.22 >/dev/null 2>&1 || quiet docker pull alpine:3.22
kind_load alpine:3.22
kubectl create namespace "$BAO_NS" >/dev/null 2>&1; kubectl create namespace "$NS" >/dev/null 2>&1
ROOT="kbx68-root-$(rand_alnum 20)"
kubectl -n "$BAO_NS" create secret generic bao-root --from-literal=token="$ROOT" >/dev/null
kubectl apply -f "$HERE/openbao.yaml" >/dev/null
helm upgrade --install external-secrets external-secrets --repo https://charts.external-secrets.io --version "$ESO_CHART" \
  -n external-secrets --create-namespace --wait --timeout 6m >/dev/null
kubectl -n "$BAO_NS" rollout status deploy/openbao --timeout=180s >/dev/null
note "OpenBao $(bao version 2>/dev/null | awk '{print $2}') in dev mode in $BAO_NS (in memory, root token in a Secret: lab only)."
note "External Secrets Operator $ESO_CHART in external-secrets."
check "OpenBao answers" bash -c "kubectl -n $BAO_NS exec deploy/openbao -- wget -qO- http://127.0.0.1:8200/v1/sys/health | grep -q '\"sealed\":false'"

step "1. The secret, and who may read it"
P1="kbx68-$(rand_alnum 16)"
bao kv put secret/kbx68/db password="$P1" >/dev/null
bao kv put secret/kbx68-admin/db password="admin-$(rand_alnum 16)" >/dev/null
bao auth enable kubernetes >/dev/null 2>&1
bao write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc:443 >/dev/null
printf 'path "secret/data/kbx68/*" {\n  capabilities = ["read"]\n}\n' | bao policy write kbx68-read - >/dev/null
bao write auth/kubernetes/role/kbx68-app bound_service_account_names=eso-reader bound_service_account_namespaces="$NS" \
  policies=kbx68-read ttl=10m >/dev/null
note "secret/kbx68/db = $P1 (version 1). secret/kbx68-admin/db holds something else."
note "Policy kbx68-read: read on secret/data/kbx68/* only. Role kbx68-app: service account eso-reader in $NS gets that policy."
check "the role exists" bash -c "kubectl -n $BAO_NS exec deploy/openbao -- env BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN='$ROOT' bao read auth/kubernetes/role/kbx68-app >/dev/null"

step "2. ExternalSecret: OpenBao to a Kubernetes Secret"
kubectl apply -f "$HERE/sync.yaml" >/dev/null
for _ in $(seq 60); do [ -n "$(k8s_secret)" ] && break; sleep 2; done
note "SecretStore openbao: $(kubectl -n "$NS" get secretstore openbao -o jsonpath='{.status.conditions[0].message}')"
note "ExternalSecret db-creds: $(kubectl -n "$NS" get externalsecret db-creds -o jsonpath='{.status.conditions[0].message}')"
note "Secret db-creds now holds: $(k8s_secret)"
kubectl apply -f "$HERE/app.yaml" >/dev/null
kubectl -n "$NS" rollout status deploy/app --timeout=180s >/dev/null; sleep 4
POD=$(kubectl -n "$NS" get pod -l app=app -o jsonpath='{.items[0].metadata.name}')
note "The app ($POD): $(app_line)"
expect_eq "the synced password" "$(k8s_secret)" "$P1"

step "3. Rotate it in OpenBao"
P2="kbx68-$(rand_alnum 16)"
bao kv put secret/kbx68/db password="$P2" >/dev/null
T_ROT=$(date +%s)
note "secret/kbx68/db = $P2 (version 2). Nobody touches the cluster."
for _ in $(seq 30); do [ "$(k8s_secret)" = "$P2" ] && break; sleep 2; done
note "Kubernetes Secret updated by ESO after $(( $(date +%s) - T_ROT ))s (refreshInterval 10s)."
for _ in $(seq 60); do app_line | grep -q "file=$P2" && break; sleep 3; done
note "Mounted file updated in the pod after $(( $(date +%s) - T_ROT ))s (the kubelet refreshes Secret volumes on its own schedule)."
note "The app: $(app_line)"
note "Same pod: $(kubectl -n "$NS" get pod -l app=app -o jsonpath='{.items[0].metadata.name}'), restarts: $(kubectl -n "$NS" get pod -l app=app -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')"
note "The environment variable still has the old value: env vars are set when the container starts."
expect_eq "the Secret after rotation" "$(k8s_secret)" "$P2"
check "the mounted file shows the new password" bash -c "kubectl -n $NS logs deploy/app --tail=1 | grep -q 'file=$P2'"
expect_eq "the pod is the same one" "$(kubectl -n "$NS" get pod -l app=app -o jsonpath='{.items[0].metadata.name}')" "$POD"

step "4. Least privilege in OpenBao"
sed 's|key: kbx68/db|key: kbx68-admin/db|; s|name: db-creds$|name: admin-creds|' "$HERE/sync.yaml" | sed -n '/kind: ExternalSecret/,$p' |
  sed '1i apiVersion: external-secrets.io/v1' | kubectl apply -f - >/dev/null
sleep 12
MSG=$(kubectl -n "$NS" get externalsecret admin-creds -o jsonpath='{.status.conditions[0].message}' 2>/dev/null)
note "An ExternalSecret for secret/kbx68-admin/db through the same store: $MSG"
DENIED=$(kubectl -n external-secrets logs deploy/external-secrets --tail=400 2>/dev/null | grep 'admin-creds' |
  grep -o 'URL: GET [^ ]*kbx68-admin/db.\{0,40\}Code: 403' | head -1 | sed 's/\\n/ /g')
[ -n "$DENIED" ] && note "OpenBao's answer, from ESO's log: $DENIED, permission denied"
check "no Secret was created for the admin path" bash -c "! kubectl -n $NS get secret admin-creds >/dev/null 2>&1"

note "finished in $(( $(date +%s) - T0 ))s; OpenBao, ESO and both namespaces are removed at the end"
summary "Project 68 - OpenBao and External Secrets Operator"
