#!/usr/bin/env bash
# Project 67 - Secrets in Git, safely: a plain Secret committed by mistake, then the same Secret as a SealedSecret
# (only the cluster can open it) and as a SOPS file encrypted with age (only the key holder can open it).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need kubectl kubeseal sops age age-keygen git gitleaks jq
OUT="$(out_dir "$HERE")"
NS="kbx67"; OTHER="kbx67-other"; SS_VERSION="0.41.2"
SS_MANIFEST="https://github.com/bitnami-labs/sealed-secrets/releases/download/v$SS_VERSION/controller.yaml"
SS_SHA256="5973b18ef77ae91e464bac62542a12c48844a08da69d80e45a8fc7f0d67fe205"
REPO="$OUT/gitops"
T0=$(date +%s)

cleanup() {
  kubectl delete namespace "$NS" "$OTHER" --wait=false >/dev/null 2>&1
  [ -f "$OUT/controller.yaml" ] && kubectl delete -f "$OUT/controller.yaml" --ignore-not-found --wait=false >/dev/null 2>&1
}
trap cleanup EXIT
commit() { git -C "$REPO" add -A && git -C "$REPO" -c user.name=kbx -c user.email=kbx@example.invalid commit -qm "$1"; }

banner "Project 67 - Secrets in Git, safely" \
       "The same database password three ways: a plain Secret, a SealedSecret and a SOPS file. Only one belongs in Git."
fact "A Secret's data is base64, which anyone can decode: committing a Secret manifest commits the password."
fact "Sealed Secrets encrypts for the cluster's own key; SOPS encrypts the values for chosen recipients, such as an age key."

step "0. A GitOps repository and a password"
kind_up
kubectl create namespace "$NS" >/dev/null 2>&1; kubectl create namespace "$OTHER" >/dev/null 2>&1
mkdir -p "$REPO" && git -C "$REPO" init -q -b main
PASSWORD="kbx67-$(rand_alnum 20)"
kubectl -n "$NS" create secret generic db-creds --from-literal=password="$PASSWORD" --dry-run=client -o yaml > "$REPO/db-creds.yaml"
commit "Add database credentials"
note "A new password, made for this run: $PASSWORD"
note "Commit 1 adds db-creds.yaml, a plain Secret. Its data.password is: $(grep 'password:' "$REPO/db-creds.yaml" | awk '{print $2}')"
note "base64 -d gives back: $(grep 'password:' "$REPO/db-creds.yaml" | awk '{print $2}' | base64 -d)"
check "the committed file gives the password back" bash -c "grep password: '$REPO/db-creds.yaml' | awk '{print \$2}' | base64 -d | grep -qx '$PASSWORD'"

step "1. Sealed Secrets: only the cluster can open it"
curl -fsSL -o "$OUT/controller.yaml" "$SS_MANIFEST"
echo "$SS_SHA256  $OUT/controller.yaml" | sha256sum -c --quiet || { echo "controller.yaml checksum mismatch" >&2; exit 1; }
kubectl apply -f "$OUT/controller.yaml" >/dev/null
kubectl -n kube-system rollout status deploy/sealed-secrets-controller --timeout=300s >/dev/null
kubeseal --controller-namespace kube-system --fetch-cert > "$OUT/sealing-cert.pem"
kubeseal --cert "$OUT/sealing-cert.pem" --format yaml < "$REPO/db-creds.yaml" > "$REPO/db-creds.sealed.yaml"
git -C "$REPO" rm -q db-creds.yaml
commit "Replace the plain Secret with a SealedSecret"
note "Controller $SS_VERSION in kube-system. kubeseal encrypts with the cluster's public certificate:"
grep -A1 'encryptedData:' "$REPO/db-creds.sealed.yaml" | tail -1 | cut -c1-100 | sed 's/^/      /'
kubectl apply -f "$REPO/db-creds.sealed.yaml" >/dev/null
for _ in $(seq 30); do kubectl -n "$NS" get secret db-creds >/dev/null 2>&1 && break; sleep 2; done
note "Applied to $NS, the controller opens it: $(kubectl -n "$NS" get secret db-creds -o jsonpath='{.data.password}' | base64 -d)"
sed "s/namespace: $NS/namespace: $OTHER/" "$REPO/db-creds.sealed.yaml" | kubectl apply -f - >/dev/null
sleep 8
note "The same SealedSecret copied into $OTHER: $(kubectl -n "$OTHER" get sealedsecret db-creds -o jsonpath='{.status.conditions[0].message}' 2>/dev/null | cut -c1-90)"
note "The default strict scope binds the ciphertext to its name and namespace: it cannot be replayed elsewhere."
expect_eq "the password the controller unsealed" "$(kubectl -n "$NS" get secret db-creds -o jsonpath='{.data.password}' | base64 -d)" "$PASSWORD"
check "no Secret appears in the other namespace" bash -c "! kubectl -n $OTHER get secret db-creds >/dev/null 2>&1"

step "2. SOPS with age: only the key holder can open it"
age-keygen -o "$OUT/age.key" 2>/dev/null
RECIPIENT=$(age-keygen -y "$OUT/age.key")
sed "s|AGE_RECIPIENT|$RECIPIENT|" "$HERE/.sops.yaml.template" > "$REPO/.sops.yaml"
kubectl -n "$NS" create secret generic api-creds --from-literal=password="$PASSWORD" --from-literal=user=reporting \
  --dry-run=client -o yaml > "$REPO/api-creds.enc.yaml"
(cd "$REPO" && sops encrypt -i api-creds.enc.yaml)
commit "Add API credentials, encrypted with SOPS"
note "age key pair: out/age.key (private, kept out of Git); recipient ${RECIPIENT:0:24}... (${#RECIPIENT} characters)"
note "age 1.4 makes a post-quantum hybrid key (ML-KEM-768 + X25519) by default; age-keygen -pq=false gives the short X25519 kind."
note "api-creds.enc.yaml in Git: names and keys readable, values encrypted:"
grep -E '^ *(kind|name|password|user):' "$REPO/api-creds.enc.yaml" | cut -c1-100 | sed 's/^/      /'
note "With the key:    $(SOPS_AGE_KEY_FILE="$OUT/age.key" sops decrypt "$REPO/api-creds.enc.yaml" | grep 'password:' | awk '{print $2}' | base64 -d)"
note "Without the key: $(env -u SOPS_AGE_KEY_FILE HOME="$OUT/nohome" sops decrypt "$REPO/api-creds.enc.yaml" 2>&1 | grep -m1 -iE 'error|fail' | cut -c1-80)"
SOPS_AGE_KEY_FILE="$OUT/age.key" sops decrypt "$REPO/api-creds.enc.yaml" | kubectl apply -f - >/dev/null
expect_eq "the password SOPS decrypted into the cluster" "$(kubectl -n "$NS" get secret api-creds -o jsonpath='{.data.password}' | base64 -d)" "$PASSWORD"

step "3. Change one value: what the diff shows"
NEWUSER="reporting2"
(cd "$REPO" && SOPS_AGE_KEY_FILE="$OUT/age.key" sops set api-creds.enc.yaml '["data"]["user"]' "\"$(printf %s "$NEWUSER" | base64)\"")
note "SOPS: git diff after changing the user:"
git -C "$REPO" diff --stat | sed 's/^/      /'
git -C "$REPO" diff -U0 | grep -E '^[-+] ' | cut -c1-60 | sed 's/^/      /'
note "Only the changed value and SOPS's own metadata move; reviewers still see which field changed."
commit "Rename the API user"
check "the diff touches the user field" bash -c "git -C '$REPO' show -U0 HEAD | grep -qE '^[-+] +user:'"

step "4. gitleaks on the repository"
gitleaks git "$REPO" --no-banner --report-format json --report-path "$OUT/gitleaks.json" >/dev/null 2>&1
note "Default rules: $(jq length "$OUT/gitleaks.json") findings"
jq -r '.[] | "      commit \(.Commit[0:7])  \(.File)  \(.RuleID)"' "$OUT/gitleaks.json"
note "The sealed file's ciphertext looks like a key to the generic rule: a false positive, and a common one."
gitleaks git "$REPO" --no-banner --config "$HERE/gitleaks.toml" --report-format json --report-path "$OUT/gitleaks-tuned.json" >/dev/null 2>&1
note "With gitleaks.toml (default rules, *.sealed.yaml allowed): $(jq length "$OUT/gitleaks-tuned.json") findings"
jq -r '.[] | "      commit \(.Commit[0:7])  \(.File)  \(.RuleID)"' "$OUT/gitleaks-tuned.json"
if jq -e '.[] | select(.File == "db-creds.yaml")' "$OUT/gitleaks-tuned.json" >/dev/null 2>&1; then
  note "What is left is real: the plain Secret in the first commit. Deleting the file did not remove it from history; rotate it."
fi
check "the default rules flag the sealed file (false positive)" bash -c "jq -r '.[].File' '$OUT/gitleaks.json' | grep -q sealed"
check "after tuning, nothing in the sealed or SOPS files" bash -c "! jq -r '.[].File' '$OUT/gitleaks-tuned.json' | grep -qE 'sealed|enc'"
check "after tuning, the plain Secret in history is still found" bash -c "jq -r '.[].File' '$OUT/gitleaks-tuned.json' | grep -qx 'db-creds.yaml'"

note "finished in $(( $(date +%s) - T0 ))s; the repository, keys and reports are in out/ (lab keys only)"
summary "Project 67 - Secrets in Git, safely"
