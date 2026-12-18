#!/usr/bin/env bash
# Project 66 - Only signed images run: Sigstore policy-controller checks every pod's image against a Cosign public
# key at admission. Images live in a local registry; a signed one starts, an unsigned one and a moved tag do not.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kubectl helm cosign jq
OUT="$(out_dir "$HERE")"
NS="kbx66"; NODE="$KBX_CLUSTER-control-plane"; PC_CHART="0.10.8"
REG="registry.local:5000"; PUSH="localhost:5066"   # the same registry, as the cluster and as this host see it
T0=$(date +%s)

cleanup() {
  kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1
  kubectl delete clusterimagepolicy kbx66-signed --ignore-not-found >/dev/null 2>&1
  helm uninstall policy-controller -n cosign-system >/dev/null 2>&1
  kubectl delete namespace cosign-system --wait=false >/dev/null 2>&1
  docker rm -f kbx66-registry >/dev/null 2>&1
  docker exec "$NODE" rm -rf "/etc/containerd/certs.d/$REG" >/dev/null 2>&1
}
trap cleanup EXIT
build() {  # build <tag> <version label>: a tiny image with its own digest
  printf 'FROM alpine:3.22\nLABEL org.opencontainers.image.version="%s"\nCMD ["sleep", "3600"]\n' "$2" |
    docker build -q -t "$PUSH/kbx66/app:$1" - >/dev/null && docker push -q "$PUSH/kbx66/app:$1" >/dev/null
  docker image inspect -f '{{index .RepoDigests 0}}' "$PUSH/kbx66/app:$1" | sed 's/.*@//'
}
run_pod() {  # run_pod <name> <image>: what the API server says
  kubectl -n "$NS" run "$1" --image="$2" --restart=Never 2>&1 | tr '\n' ' ' | sed 's/  */ /g' | cut -c1-240
}

banner "Project 66 - Only signed images run" \
       "Cosign signs an image in a local registry; Sigstore policy-controller admits only pods whose image it can verify."
fact "policy-controller is an admission webhook: for each pod it resolves every image to a digest and checks a signature for it."
fact "A Cosign signature is stored next to the image, in the same repository, under a tag derived from the image's digest."

step "0. A local registry the cluster can pull from"
kind_up
docker image inspect alpine:3.22 >/dev/null 2>&1 || quiet docker pull alpine:3.22
docker rm -f kbx66-registry >/dev/null 2>&1
docker run -d --name kbx66-registry --network kind --network-alias registry.local -p 127.0.0.1:5066:5000 registry:3 >/dev/null
docker exec -i "$NODE" sh -c "mkdir -p /etc/containerd/certs.d/$REG && cat > /etc/containerd/certs.d/$REG/hosts.toml" <<TOML
server = "http://$REG"
[host."http://$REG"]
  capabilities = ["pull", "resolve"]
TOML
for _ in $(seq 20); do curl -fs "http://$PUSH/v2/" >/dev/null && break; sleep 1; done
note "registry:3 on the kind network as $REG (the cluster's view) and on 127.0.0.1:5066 here (where we push)."
note "Names ending in .local count as plain-HTTP registries for Cosign and policy-controller; containerd gets a hosts.toml."
check "the registry answers" bash -c "curl -fs http://$PUSH/v2/ >/dev/null"

step "1. Build, push and sign"
SIGNED=$(build signed 1.0.0); UNSIGNED=$(build unsigned 1.0.1)
export COSIGN_PASSWORD; COSIGN_PASSWORD="$(rand_alnum 24)"
(cd "$OUT" && cosign generate-key-pair >/dev/null 2>&1)
cosign sign --yes --key "$OUT/cosign.key" --new-bundle-format=false --use-signing-config=false --tlog-upload=false "$PUSH/kbx66/app@$SIGNED" >"$OUT/sign.log" 2>&1
note "kbx66/app:signed   $SIGNED  signed with out/cosign.key (no transparency log upload: a private lab key)"
note "--new-bundle-format=false keeps Cosign 3's classic layout (a .sig tag), which policy-controller reads."
note "kbx66/app:unsigned $UNSIGNED"
note "The signature is a tag in the same repository: $(curl -fs "http://$PUSH/v2/kbx66/app/tags/list" | jq -r '.tags | map(select(endswith(".sig"))) | .[]')"
check "cosign verifies the signed image" bash -c "cosign verify --key '$OUT/cosign.pub' --insecure-ignore-tlog '$PUSH/kbx66/app@$SIGNED' >/dev/null 2>&1"
check "cosign finds no signature on the unsigned one" bash -c "! cosign verify --key '$OUT/cosign.pub' --insecure-ignore-tlog '$PUSH/kbx66/app@$UNSIGNED' >/dev/null 2>&1"

step "2. policy-controller and a ClusterImagePolicy"
helm upgrade --install policy-controller policy-controller --repo https://sigstore.github.io/helm-charts \
  --version "$PC_CHART" -n cosign-system --create-namespace --wait --timeout 6m >/dev/null
kubectl create namespace "$NS" >/dev/null 2>&1
kubectl label namespace "$NS" policy.sigstore.dev/include=true --overwrite >/dev/null
{ cat <<'YAML'
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: kbx66-signed
spec:
  images:
    - glob: "registry.local:5000/kbx66/**"
  authorities:
    # A key authority with no ctlog section: the signature is checked against this key only, with no
    # transparency log lookup (the lab key's signatures were never uploaded to Rekor).
    - key:
        data: |
YAML
  sed 's/^/          /' "$OUT/cosign.pub"; } > "$OUT/policy.yaml"
kubectl apply -f "$OUT/policy.yaml" >/dev/null; sleep 5
note "policy-controller $(kubectl -n cosign-system get deploy policy-controller-webhook -o jsonpath='{.spec.template.spec.containers[0].image}' | sed 's/@.*//; s/.*://') in cosign-system; namespace $NS opted in with policy.sigstore.dev/include=true."
note "ClusterImagePolicy kbx66-signed: images under $REG/kbx66/ need a signature from out/cosign.pub."
check "the policy exists" quiet kubectl get clusterimagepolicy kbx66-signed

step "3. Admission"
note "signed:   $(run_pod signed "$REG/kbx66/app:signed")"
note "unsigned: $(run_pod unsigned "$REG/kbx66/app:unsigned")"
kubectl -n "$NS" wait --for=condition=Ready pod/signed --timeout=120s >/dev/null 2>&1
note "The admitted pod's image, as stored: $(kubectl -n "$NS" get pod signed -o jsonpath='{.spec.containers[0].image}' 2>/dev/null)"
note "policy-controller replaced the tag with the digest it verified, so the node runs exactly that image."
check "the signed pod runs" quiet kubectl -n "$NS" wait --for=condition=Ready pod/signed --timeout=5s
check "the unsigned pod was rejected" bash -c "! kubectl -n $NS get pod unsigned >/dev/null 2>&1"

step "4. A moved tag"
docker tag "$PUSH/kbx66/app:unsigned" "$PUSH/kbx66/app:signed" && docker push -q "$PUSH/kbx66/app:signed" >/dev/null
note "Someone pushes the unsigned build under the signed tag. kbx66/app:signed now resolves to $UNSIGNED."
note "moved tag: $(run_pod moved "$REG/kbx66/app:signed")"
note "The signature belongs to a digest, not to a tag: moving the tag does not move the signature."
check "the moved tag is rejected" bash -c "! kubectl -n $NS get pod moved >/dev/null 2>&1"

note "finished in $(( $(date +%s) - T0 ))s; the key pair and the policy are in out/ (the private key is for this lab only)"
summary "Project 66 - Only signed images run"
