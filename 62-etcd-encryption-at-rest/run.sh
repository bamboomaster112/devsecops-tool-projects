#!/usr/bin/env bash
# Project 62 - Encrypt Secrets at rest in etcd: read a Secret straight out of etcd in plain text, turn on the API
# server's encryption with an EncryptionConfiguration, rewrite the Secrets, read etcd again, then roll back safely.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kubectl python3
OUT="$(out_dir "$HERE")"
NS="kbx62"; NODE="$KBX_CLUSTER-control-plane"; MANIFEST="/etc/kubernetes/manifests/kube-apiserver.yaml"
ENC_DIR="/etc/kubernetes/kbx62-enc"; BACKUP="/etc/kubernetes/kbx62-backup"
T0=$(date +%s)

wait_api() { sleep 5; for _ in $(seq 90); do kubectl get --raw /readyz >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
restore() {  # put the original API server manifest back; only safe once every Secret is stored in plain text again
  docker exec "$NODE" test -f "$BACKUP/kube-apiserver.yaml" 2>/dev/null || return 0
  docker exec "$NODE" sh -c "cp $BACKUP/kube-apiserver.yaml $MANIFEST && rm -rf $BACKUP $ENC_DIR"
  wait_api
}
cleanup() { kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1; }
trap cleanup EXIT
etcd_get() {  # etcd_get <namespace> <name>: the raw value of a Secret's key in etcd, printable characters only
  kubectl -n kube-system exec "etcd-$NODE" -- etcdctl --cacert /etc/kubernetes/pki/etcd/ca.crt \
    --cert /etc/kubernetes/pki/etcd/server.crt --key /etc/kubernetes/pki/etcd/server.key \
    get "/registry/secrets/$1/$2" --print-value-only 2>/dev/null | LC_ALL=C tr -c '[:print:]\n' '.'
}
rewrite_all() { kubectl get secrets -A -o json | kubectl replace -f - >/dev/null 2>&1; }
enc_config() {  # enc_config <first provider: secretbox|identity>: write the EncryptionConfiguration on the node
  local first="$1" second
  [ "$first" = secretbox ] && second=identity || second=secretbox
  docker exec -i "$NODE" sh -c "mkdir -p $ENC_DIR && cat > $ENC_DIR/config.yaml && chmod 600 $ENC_DIR/config.yaml" <<YAML
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["secrets"]
    providers:
      - $first:$( [ "$first" = secretbox ] && printf '\n          keys:\n            - name: key1\n              secret: %s' "$KEY" || printf ' {}')
      - $second:$( [ "$second" = secretbox ] && printf '\n          keys:\n            - name: key1\n              secret: %s' "$KEY" || printf ' {}')
YAML
}

banner "Project 62 - Encrypt Secrets at rest in etcd" \
       "A Secret read straight out of etcd, in plain text; then the API server encrypts it, and the same read shows noise."
fact "A Kubernetes Secret is base64 in the API, not encrypted. In etcd it is stored as it arrives, unless the API server encrypts it."
fact "Encryption at rest applies when a Secret is written: Secrets that already exist stay in plain text until they are rewritten."

step "0. A Secret"
kind_up
kubectl create namespace "$NS" >/dev/null 2>&1
PASSWORD="kbx62-$(rand_alnum 16)"
kubectl -n "$NS" create secret generic db-creds --from-literal=password="$PASSWORD" >/dev/null
note "kbx62/db-creds holds a password made for this run: $PASSWORD"
note "kubectl shows it base64-encoded: $(kubectl -n "$NS" get secret db-creds -o jsonpath='{.data.password}')"
check "the Secret exists" quiet kubectl -n "$NS" get secret db-creds

step "1. Read it straight from etcd"
etcd_get "$NS" db-creds > "$OUT/etcd-before.txt"
note "etcdctl get /registry/secrets/$NS/db-creds, printable characters:"
cut -c1-110 "$OUT/etcd-before.txt" | head -3 | sed 's/^/      /'
note "and further down, the data field:"
grep -o ".\{0,30\}$PASSWORD.\{0,12\}" "$OUT/etcd-before.txt" | head -1 | sed 's/^/      /'
note "The password is there as typed. Anyone with etcd's client certificate, a backup of etcd, or a copy of its disk has it."
check "the password is readable in etcd" grep -q "$PASSWORD" "$OUT/etcd-before.txt"

step "2. Turn on encryption at rest"
KEY=$(head -c 32 /dev/urandom | base64)
docker exec "$NODE" sh -c "mkdir -p $BACKUP && cp $MANIFEST $BACKUP/"
enc_config secretbox
docker exec "$NODE" sed -i -E \
  -e "s|^( *)- kube-apiserver\$|&\n\1- --encryption-provider-config=$ENC_DIR/config.yaml|" \
  -e "s|^( *)volumeMounts:\$|&\n\1- mountPath: $ENC_DIR\n\1  name: kbx62-enc\n\1  readOnly: true|" \
  -e "s|^( *)volumes:\$|&\n\1- hostPath:\n\1    path: $ENC_DIR\n\1    type: DirectoryOrCreate\n\1  name: kbx62-enc|" "$MANIFEST"
note "EncryptionConfiguration on the node ($ENC_DIR/config.yaml, mode 600): secretbox first, with a new 32-byte key;"
note "identity second, so Secrets still in plain text can be read. The API server gets --encryption-provider-config."
wait_api
for _ in $(seq 60); do
  kubectl -n kube-system get pod "kube-apiserver-$NODE" -o jsonpath='{.spec.containers[0].command}' 2>/dev/null | grep -q encryption-provider-config && break
  sleep 3
done
wait_api
check "the API server runs with the encryption config" bash -c "kubectl -n kube-system get pod kube-apiserver-$NODE -o jsonpath='{.spec.containers[0].command}' | grep -q encryption-provider-config"

step "3. Existing Secrets: still plain text, until rewritten"
etcd_get "$NS" db-creds > "$OUT/etcd-after-restart.txt"
note "Right after the restart: $(grep -q "$PASSWORD" "$OUT/etcd-after-restart.txt" && echo "the password is still readable in etcd" || echo "not readable")."
rewrite_all
etcd_get "$NS" db-creds > "$OUT/etcd-encrypted.txt"
note "After kubectl get secrets -A -o json | kubectl replace -f - (every Secret rewritten through the API server):"
cut -c1-110 "$OUT/etcd-encrypted.txt" | head -2 | sed 's/^/      /'
kubectl -n "$NS" create secret generic api-key --from-literal=key="kbx62-$(rand_alnum 16)" >/dev/null
note "A Secret created now starts with: $(etcd_get "$NS" api-key | tr '\n' '.' | cut -c1-40)"
note "kubectl still returns the password: $(kubectl -n "$NS" get secret db-creds -o jsonpath='{.data.password}' | base64 -d)"
check "the old Secret was in plain text until rewritten" grep -q "$PASSWORD" "$OUT/etcd-after-restart.txt"
check "after the rewrite, etcd holds secretbox ciphertext" grep -q '^k8s:enc:secretbox:v1:key1:' "$OUT/etcd-encrypted.txt"
check "the password is no longer readable in etcd" bash -c "! grep -q '$PASSWORD' '$OUT/etcd-encrypted.txt'"
expect_eq "the API still returns the password" "$(kubectl -n "$NS" get secret db-creds -o jsonpath='{.data.password}' | base64 -d)" "$PASSWORD"

step "4. Rolling back, the safe way"
note "Removing the flag now would leave every Secret unreadable: the API server would no longer have the key."
note "So: identity first (new writes in plain text), secretbox second (old ones still readable), rewrite, then remove."
enc_config identity
note "The API server reads the config at start, so restart it: move its manifest out of the kubelet's folder and back."
docker exec "$NODE" sh -c "mv $MANIFEST $BACKUP/running.yaml && sleep 20 && mv $BACKUP/running.yaml $MANIFEST"
wait_api
rewrite_all
note "After the rewrite with identity first: $(etcd_get "$NS" db-creds | grep -q "$PASSWORD" && echo "plain text again" || echo "still encrypted")"
restore
note "Original API server manifest restored; the key and the config are gone from the node."
check "the Secret is readable through the API after the rollback" bash -c "[ \"\$(kubectl -n $NS get secret db-creds -o jsonpath='{.data.password}' | base64 -d)\" = '$PASSWORD' ]"

note "finished in $(( $(date +%s) - T0 ))s"
summary "Project 62 - Encrypt Secrets at rest in etcd"
