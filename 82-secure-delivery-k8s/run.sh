#!/usr/bin/env bash
# Project 82 - Secure delivery to Kubernetes. A pipeline scans an image with Trivy, signs it and attests the
# scan with Cosign; in the cluster, Gatekeeper admits only the company registry and policy-controller only
# signed, scanned images. A tampered tag is refused, and a shell in the running pod raises a Falco alert.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kubectl helm cosign trivy jq python3
OUT="$(out_dir "$HERE")"
NS="kbx82"; NODE="$KBX_CLUSTER-control-plane"; PC_CHART="0.10.8"; GK_VERSION="3.24.0"
REG="registry.local:5000"; PUSH="localhost:5082"
FALCO_IMAGE="${FALCO_IMAGE:-falcosecurity/falco:0.45.2}"
PLUGINS="$HOME/.kbx/falco-plugins"; RULES="$HOME/.kbx/falco-rules/k8saudit-0.18.0"
T0=$(date +%s)

cleanup() {
  kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1
  kubectl delete clusterimagepolicy kbx82-signed-and-scanned --ignore-not-found >/dev/null 2>&1
  kubectl delete -f "$HERE/constraint.yaml" --ignore-not-found >/dev/null 2>&1
  helm uninstall policy-controller -n cosign-system >/dev/null 2>&1
  helm uninstall gatekeeper -n gatekeeper-system >/dev/null 2>&1
  kubectl delete namespace cosign-system gatekeeper-system --wait=false >/dev/null 2>&1
  kubectl get crd -o name | grep -E 'gatekeeper.sh|policy.sigstore.dev' | xargs -r kubectl delete --wait=false >/dev/null 2>&1
  docker rm -f kbx82-registry >/dev/null 2>&1
  docker exec "$NODE" rm -rf "/etc/containerd/certs.d/$REG" >/dev/null 2>&1
}
trap cleanup EXIT
build() {  # build <tag> <version>: build and push, print the digest
  docker build -q --build-arg VERSION="$2" -t "$PUSH/kbx82/app:$1" -f "$HERE/app.Dockerfile" "$HERE" >/dev/null &&
    docker push -q "$PUSH/kbx82/app:$1" >/dev/null &&
    docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$PUSH/kbx82/app:$1" | grep -m1 "^$PUSH/kbx82/app@" | cut -d@ -f2
}
signit() { cosign sign --yes --key "$OUT/cosign.key" --new-bundle-format=false --use-signing-config=false --tlog-upload=false "$PUSH/kbx82/app@$1" >>"$OUT/cosign.log" 2>&1; }
attest() { cosign attest --yes --key "$OUT/cosign.key" --type vuln --predicate "$2" --new-bundle-format=false --use-signing-config=false --tlog-upload=false "$PUSH/kbx82/app@$1" >>"$OUT/cosign.log" 2>&1; }
try_pod() {  # try_pod <name> <image>: what admission says
  kubectl -n "$NS" run "$1" --image="$2" --restart=Never --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":10001}}}' 2>&1 |
    tr '\n' ' ' | sed -E 's/  +/ /g; s/Error from server \(BadRequest\): //; s/admission webhook //' | cut -c1-230
}

banner "Project 82 - Secure delivery to Kubernetes" \
       "Scanned, signed and attested in the pipeline; checked twice at admission; watched at runtime."
fact "Each control answers a different question: is it ours (registry), is it unchanged (signature), was it checked (attestation)."
fact "Admission control only sees what starts. Runtime detection covers what happens after: here, a shell in a running pod."

step "0. The cluster and the company registry"
kind_up
docker rm -f kbx82-registry >/dev/null 2>&1
docker run -d --name kbx82-registry --network kind --network-alias registry.local -p 127.0.0.1:5082:5000 registry:3 >/dev/null
docker exec -i "$NODE" sh -c "mkdir -p /etc/containerd/certs.d/$REG && cat > /etc/containerd/certs.d/$REG/hosts.toml" <<TOML
server = "http://$REG"
[host."http://$REG"]
  capabilities = ["pull", "resolve"]
TOML
for _ in $(seq 20); do curl -fs "http://$PUSH/v2/" >/dev/null && break; sleep 1; done
docker image inspect alpine:3.22 >/dev/null 2>&1 || quiet docker pull alpine:3.22
note "registry:3 as $REG for the cluster and $PUSH here; the kind node pulls from it over plain HTTP (hosts.toml)."
check "the registry answers" bash -c "curl -fs http://$PUSH/v2/ >/dev/null"

step "1. The pipeline: build, scan, sign, attest"
D1=$(build 1.0 1.0)
trivy image --quiet --skip-db-update --severity CRITICAL --ignore-unfixed --exit-code 1 "$PUSH/kbx82/app:1.0" > "$OUT/trivy-gate.txt" 2>&1; GATE=$?
trivy image --quiet --skip-db-update --format cosign-vuln -o "$OUT/vuln-1.0.json" "$PUSH/kbx82/app:1.0" 2>/dev/null
export COSIGN_PASSWORD; COSIGN_PASSWORD="$(rand_alnum 24)"
(cd "$OUT" && rm -f cosign.key cosign.pub && cosign generate-key-pair >/dev/null 2>&1)
signit "$D1"; attest "$D1" "$OUT/vuln-1.0.json"
note "kbx82/app:1.0 $D1"
note "  Trivy gate: no fixable CRITICAL (exit $GATE). The full scan becomes a Cosign vuln predicate ($(jq -r '.scanner.uri' "$OUT/vuln-1.0.json")),"
note "  signed with the pipeline's key and stored next to the image: $(curl -fs "http://$PUSH/v2/kbx82/app/tags/list" | jq -r '[.tags[] | select(startswith("sha256-")) | .[72:]] | join(" and ")') tags."
expect_eq "the Trivy gate" "$GATE" 0
check "the signature and the attestation verify" bash -c "cosign verify --key '$OUT/cosign.pub' --insecure-ignore-tlog '$PUSH/kbx82/app@$D1' >/dev/null 2>&1 && cosign verify-attestation --key '$OUT/cosign.pub' --type vuln --insecure-ignore-tlog '$PUSH/kbx82/app@$D1' >/dev/null 2>&1"

step "2. Two admission controllers"
helm upgrade --install gatekeeper gatekeeper --repo https://open-policy-agent.github.io/gatekeeper/charts \
  --version "$GK_VERSION" -n gatekeeper-system --create-namespace --wait --timeout 6m \
  --set replicas=1 --set auditInterval=60 --set postInstall.labelNamespace.enabled=false \
  --set postInstall.probeWebhook.enabled=false >/dev/null 2>>"$OUT/helm.log"
helm upgrade --install policy-controller policy-controller --repo https://sigstore.github.io/helm-charts \
  --version "$PC_CHART" -n cosign-system --create-namespace --wait --timeout 6m >/dev/null 2>>"$OUT/helm.log"
# Images that no ClusterImagePolicy covers are Gatekeeper's to judge, so policy-controller only warns on them.
kubectl -n cosign-system patch configmap config-policy-controller --type merge -p '{"data":{"no-match-policy":"warn"}}' >/dev/null
kubectl apply -f "$KBX_ROOT/64-gatekeeper-rego/template-allowed-registries.yaml" >/dev/null
for _ in $(seq 60); do kubectl get crd kbxallowedregistries.constraints.gatekeeper.sh >/dev/null 2>&1 && break; sleep 2; done
sleep 3; kubectl apply -f "$HERE/constraint.yaml" >/dev/null
{ cat <<'YAML'
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: kbx82-signed-and-scanned
spec:
  images:
    - glob: "registry.local:5000/kbx82/**"
  authorities:
    - name: pipeline
      key:
        data: |
YAML
  sed 's/^/          /' "$OUT/cosign.pub"
  cat <<'YAML'
      attestations:
        - name: scanned
          predicateType: vuln
YAML
} > "$OUT/policy.yaml"
kubectl apply -f "$OUT/policy.yaml" >/dev/null
kubectl create namespace "$NS" >/dev/null 2>&1; kind_wait_sa "$NS"
kubectl label namespace "$NS" kbx82-delivery=on policy.sigstore.dev/include=true --overwrite >/dev/null
sleep 8
note "Gatekeeper $GK_VERSION: KbxAllowedRegistries (the template from project 64), only $REG/kbx82/ in $NS."
note "policy-controller (chart $PC_CHART): images under $REG/kbx82/ need the pipeline's signature and a signed vuln attestation."
check "both policies exist" bash -c "kubectl get kbxallowedregistries kbx82-company-registry >/dev/null && kubectl get clusterimagepolicy kbx82-signed-and-scanned >/dev/null"

step "3. What gets in"
D2=$(build 1.1 1.1); signit "$D2"
D3=$(build 1.2 1.2)
note "1.1 is signed but has no scan attestation; 1.2 has neither."
sed "s|IMAGE|$REG/kbx82/app:1.0|" "$HERE/deploy.yaml" | kubectl apply -f - >/dev/null 2>"$OUT/deploy.err"
kubectl -n "$NS" rollout status deploy/app --timeout=180s >/dev/null 2>&1
note "deploy app with $REG/kbx82/app:1.0 -> $(kubectl -n "$NS" get deploy app -o jsonpath='{.status.readyReplicas}' 2>/dev/null || echo 0) ready; the pod runs $(kubectl -n "$NS" get pod -l app=app -o jsonpath='{.items[0].spec.containers[0].image}' | sed 's/.*@sha256:/@sha256:/' | cut -c1-20)..."
R_HUB=$(try_pod hub docker.io/library/alpine:3.22); note "docker.io/library/alpine:3.22  -> $R_HUB"
R_11=$(try_pod v11 "$REG/kbx82/app:1.1");          note "kbx82/app:1.1 (signed, not scanned) -> $R_11"
R_12=$(try_pod v12 "$REG/kbx82/app:1.2");          note "kbx82/app:1.2 (unsigned)            -> $R_12"
docker tag "$PUSH/kbx82/app:1.2" "$PUSH/kbx82/app:1.0" && docker push -q "$PUSH/kbx82/app:1.0" >/dev/null
R_TAG=$(try_pod moved "$REG/kbx82/app:1.0");       note "kbx82/app:1.0 after someone pushed 1.2 under its tag -> $R_TAG"
check "the signed and scanned image runs" bash -c "[ \"\$(kubectl -n $NS get deploy app -o jsonpath='{.status.readyReplicas}')\" = 1 ]"
check "Gatekeeper refused the Docker Hub image" bash -c "printf '%s' \"\$1\" | grep -q 'gatekeeper' && ! kubectl -n $NS get pod hub >/dev/null 2>&1" _ "$R_HUB"
check "policy-controller refused the image without a scan" bash -c "! kubectl -n $NS get pod v11 >/dev/null 2>&1"
check "policy-controller refused the unsigned image" bash -c "! kubectl -n $NS get pod v12 >/dev/null 2>&1"
check "the moved tag was refused" bash -c "! kubectl -n $NS get pod moved >/dev/null 2>&1"

step "4. At runtime: a shell in the pod"
START=$(date -u +%Y-%m-%dT%H:%M:%S); sleep 1
POD=$(kubectl -n "$NS" get pod -l app=app -o jsonpath='{.items[0].metadata.name}')
kubectl -n "$NS" exec "$POD" -- sh -c 'id; head -2 /etc/passwd' > "$OUT/exec.txt" 2>&1
note "kubectl exec $POD -- sh -c 'id; head -2 /etc/passwd':"
sed 's/^/      /' "$OUT/exec.txt"
sleep 3; mkdir -p "$OUT/logs"
docker exec "$NODE" cat /var/log/kubernetes/audit/audit.log | python3 -c '
import json, sys
for line in sys.stdin:
    try: e = json.loads(line)
    except ValueError: continue
    if e.get("stageTimestamp", "")[:19] >= sys.argv[1]: sys.stdout.write(line)' "$START" > "$OUT/logs/audit.jsonl"
docker image inspect "$FALCO_IMAGE" >/dev/null 2>&1 || quiet docker pull "$FALCO_IMAGE"
timeout -s INT 300 docker run --rm --network none -e HOST_ROOT=/ -v "$HERE/falco.yaml:/kbx/falco.yaml:ro" -v "$RULES:/kbx/rules:ro" \
  -v "$HERE:/kbx/local:ro" -v "$PLUGINS:/kbx/plugins:ro" -v "$OUT/logs:/kbx/logs:ro" \
  --entrypoint /usr/bin/falco "$FALCO_IMAGE" -c /kbx/falco.yaml --disable-source syscall 2>"$OUT/falco.log" | grep '^{' > "$OUT/alerts.jsonl"
note "Falco (k8saudit plugin, the API server's audit log since $START UTC):"
jq -r '"      \(.priority)  \(.output | .[0:150])"' "$OUT/alerts.jsonl"
expect_ge "alerts for the shell" "$(jq -s '[.[] | select(.rule == "KBX Shell In A Delivered App")] | length' "$OUT/alerts.jsonl")" 1

note "finished in $(( $(date +%s) - T0 ))s; scan, policy, cosign log and alerts are in out/ (the key pair is for this lab only)"
summary "Project 82 - Secure delivery to Kubernetes"
