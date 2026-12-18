#!/usr/bin/env bash
# Project 69 - Linkerd: mutual TLS without code changes. Sniff a bearer token in plain text between two pods,
# add the mesh with one namespace annotation, sniff again, prove the identities with Linkerd's own tools,
# then allow only the web service account to call the orders service.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/kind.sh
source "$HERE/../lib/kind.sh"
need docker kind kubectl linkerd jq
OUT="$(out_dir "$HERE")"
NS="kbx69"; NS_OUT="kbx69-outside"; IMG="kbx69-tools:1"
GW_API="v1.2.1"; GW_API_SHA256="97598bf6ab3b33b9b5c5432bdd24de091e4e9c3aa0575ebb0710a2a19cd64d64"
T0=$(date +%s)

cleanup() {
  kubectl delete namespace "$NS" "$NS_OUT" --wait=false >/dev/null 2>&1
  linkerd_remove
  [ -f "$OUT/gateway-api.yaml" ] && kubectl delete --ignore-not-found -f "$OUT/gateway-api.yaml" >/dev/null 2>&1
}
linkerd_remove() {  # --force: uninstall even while meshed pods still exist (they are being deleted with their namespaces)
  if kubectl get namespace linkerd >/dev/null 2>&1; then
    linkerd uninstall --force 2>/dev/null | kubectl delete --ignore-not-found --wait=false -f - >/dev/null 2>&1
    kubectl wait --for=delete namespace/linkerd --timeout=180s >/dev/null 2>&1
  fi
}
trap cleanup EXIT
pod_of() {  # the running pod of a deployment, not one that is still terminating after a restart
  kubectl -n "$NS" get pod -l "app=$1" -o json |
    jq -r '[.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running")][0].metadata.name'
}
sniff_start() {  # sniff_start <name> <seconds>: tcpdump on the orders pod's eth0, in an ephemeral container
  # Port 4143 too: a meshed client's proxy may connect straight to the server proxy's inbound port.
  local pod; pod=$(pod_of orders)
  kubectl -n "$NS" debug "$pod" --image="$IMG" --image-pull-policy=IfNotPresent --profile=netadmin -c "$1" \
    -- timeout "$2" tcpdump -i eth0 -p -nn -l -A -s0 'tcp port 8080 or tcp port 4143' >/dev/null 2>&1
  for _ in $(seq 30); do
    [ -n "$(kubectl -n "$NS" get pod "$pod" -o jsonpath="{.status.ephemeralContainerStatuses[?(@.name==\"$1\")].state.running}")" ] && break
    sleep 1
  done
  printf '%s' "$pod"
}
sniff_collect() {  # sniff_collect <pod> <name>: wait for the sniffer to end, capture in out/<name>.txt
  for _ in $(seq 90); do
    [ -n "$(kubectl -n "$NS" get pod "$1" -o jsonpath="{.status.ephemeralContainerStatuses[?(@.name==\"$2\")].state.terminated}")" ] && break
    sleep 1
  done
  kubectl -n "$NS" logs "$1" -c "$2" > "$OUT/$2.txt" 2>&1
}
packets() { grep -oE '^[0-9]+ packets captured' "$OUT/$1.txt" | awk '{print $1}'; }
rollout_all() {  # every deployment rolled out, and no pod of an older ReplicaSet still running (they would still talk in plain text)
  for d in orders web intruder; do kubectl -n "$NS" rollout status "deploy/$d" --timeout=240s >/dev/null; done
  for _ in $(seq 60); do
    [ "$(kubectl -n "$NS" get pod -o name 2>/dev/null | wc -l)" -eq 3 ] && break
    sleep 2
  done
}
web_last() { kubectl -n "$NS" logs "$(pod_of web)" -c app --tail=1 2>/dev/null; }

banner "Project 69 - Linkerd: mutual TLS without code changes" \
       "A bearer token readable on the wire, then the same calls under mTLS after one annotation."
fact "Inside a cluster, pod-to-pod traffic is plain TCP unless something encrypts it: anyone who can capture on a node sees it."
fact "Linkerd gives every pod an identity from its service account, a certificate that lives 24 hours, and mTLS between meshed pods."

step "0. Two services that talk in plain HTTP"
kind_up
TOKEN="kbx69-$(rand_alnum 24)"
quiet docker build -q -t "$IMG" -f "$HERE/tools.Dockerfile" "$HERE"
kind_load "$IMG"
kubectl create namespace "$NS" >/dev/null 2>&1; kubectl create namespace "$NS_OUT" >/dev/null 2>&1
kubectl -n "$NS" create secret generic web-token --from-literal=token="$TOKEN" >/dev/null
kubectl apply -f "$HERE/app.yaml" >/dev/null
rollout_all; kubectl -n "$NS_OUT" rollout status deploy/outsider --timeout=180s >/dev/null
sleep 4
note "web calls orders every 2 seconds with a bearer token (generated for this run: $TOKEN)."
note "web: $(web_last)"
kubectl -n "$NS" get pods -o custom-columns=POD:.metadata.name,READY:.status.containerStatuses[*].ready,SA:.spec.serviceAccountName | sed 's/^/      /'

step "1. Sniff the wire in the orders pod"
P=$(sniff_start sniff-plain 8); sniff_collect "$P" sniff-plain
note "tcpdump on orders' eth0 for 8 seconds (an ephemeral container with NET_RAW): $(packets sniff-plain) packets"
grep -m1 -E "Authorization: Bearer" "$OUT/sniff-plain.txt" | sed 's/^/      /'
grep -m1 -E "orders: 3 open" "$OUT/sniff-plain.txt" | sed 's/^/      /'
expect_ge "captures with the token in clear text" "$(grep -c "Bearer $TOKEN" "$OUT/sniff-plain.txt")" 1

step "2. Install Linkerd"
curl -fsSL -o "$OUT/gateway-api.yaml" "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GW_API/standard-install.yaml"
echo "$GW_API_SHA256  $OUT/gateway-api.yaml" | sha256sum -c --quiet || { echo "gateway-api.yaml checksum mismatch" >&2; exit 1; }
kubectl apply --server-side -f "$OUT/gateway-api.yaml" >/dev/null
linkerd_remove   # a fresh control plane, even if an earlier run left one behind
linkerd check --pre > "$OUT/check-pre.txt" 2>&1
note "Gateway API $GW_API CRDs (Linkerd needs them). linkerd check --pre: $(tail -1 "$OUT/check-pre.txt")"
linkerd install --crds 2>/dev/null | kubectl apply -f - >/dev/null
linkerd install 2>/dev/null | kubectl apply -f - >/dev/null
linkerd check --wait 8m > "$OUT/check.txt" 2>&1
note "Linkerd $(linkerd version --client --short) control plane in namespace linkerd. linkerd check: $(tail -1 "$OUT/check.txt")"
note "linkerd install created a trust anchor (root CA) and an issuer for this cluster; identity signs each proxy's certificate."
kubectl -n linkerd get deploy -o custom-columns=DEPLOYMENT:.metadata.name,READY:.status.readyReplicas | sed 's/^/      /'
check "linkerd check passes" grep -q "Status check results are" "$OUT/check.txt"

step "3. Mesh the namespace: one annotation, a restart, no code changes"
kubectl annotate namespace "$NS" linkerd.io/inject=enabled --overwrite >/dev/null
kubectl -n "$NS" rollout restart deploy/orders deploy/web deploy/intruder >/dev/null
rollout_all
note "kubectl annotate namespace $NS linkerd.io/inject=enabled; kubectl rollout restart"
kubectl -n "$NS" get pods --field-selector=status.phase=Running \
  -o custom-columns=POD:.metadata.name,SIDECAR:.spec.initContainers[*].name,CONTAINERS:.spec.containers[*].name | sed 's/^/      /'
note "The proxy runs as a native sidecar (an init container that keeps running); linkerd-init set up iptables to route through it."
# The new web pod's first calls can fail while its proxy learns about orders: wait up to a minute for a 200.
for _ in $(seq 30); do W=$(web_last); grep -q ' 200 ' <<<"$W" && break; sleep 2; done
note "web: $W"
check "web still gets 200 from orders" grep -q ' 200 ' <<<"$W"

step "4. Sniff again"
P=$(sniff_start sniff-mtls 60)
sleep 3; kubectl -n "$NS" rollout restart deploy/web >/dev/null   # a new web pod opens a new TLS connection
sniff_collect "$P" sniff-mtls
note "tcpdump on orders' eth0 for 60 seconds while web restarts: $(packets sniff-mtls) packets"
SNI=$(grep -aoE "orders\.kbx69\.serviceaccount\.identity\.linkerd\.cluster\.local" "$OUT/sniff-mtls.txt" | head -1)
note "The TLS handshake names the server's identity: ${SNI:-not captured in this window}"
note "Lines with the token: $(grep -c "Bearer $TOKEN" "$OUT/sniff-mtls.txt"); lines with the response body: $(grep -c "orders: 3 open" "$OUT/sniff-mtls.txt")"
expect_ge "packets on the wire" "$(packets sniff-mtls)" 1
expect_eq "captures with the token" "$(grep -c "Bearer $TOKEN" "$OUT/sniff-mtls.txt")" 0
check "the handshake carries the orders identity" test -n "$SNI"

step "5. What Linkerd says about it"
rollout_all; sleep 8
linkerd identity -n "$NS" -l app=orders > "$OUT/identity.txt" 2>&1
note "linkerd identity -n $NS -l app=orders (the certificate the orders proxy presents):"
grep -E "Issuer:|Not After|Subject:" "$OUT/identity.txt" | sed 's/^ */      /'
linkerd diagnostics proxy-metrics -n "$NS" deploy/orders > "$OUT/orders-metrics.txt" 2>&1
note "linkerd diagnostics proxy-metrics -n $NS deploy/orders, inbound requests by client identity:"
grep -E '^request_total\{direction="inbound"' "$OUT/orders-metrics.txt" | grep -oE 'tls="[^"]*",client_id="[^"]*"|client_id="[^"]*".*tls="[^"]*"' | sort -u | head -3 | sed 's/^/      /'
check "inbound requests to orders arrive over TLS from web's identity" \
  grep -qE 'request_total\{direction="inbound".*client_id="web\.kbx69\.serviceaccount\.identity\.linkerd\.cluster\.local"' "$OUT/orders-metrics.txt"

step "6. Encrypted is not the same as allowed: only web may call orders"
call() { kubectl -n "$1" exec "deploy/$2" -c app -- curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://orders.kbx69:8080/ 2>/dev/null; }
note "Before any policy: intruder (meshed, its own service account) gets $(call "$NS" intruder); outsider (not meshed) gets $(call "$NS_OUT" outsider)."
kubectl apply -f "$HERE/authz.yaml" >/dev/null; sleep 8
note "Applied a Server for orders port 8080, a MeshTLSAuthentication for service account web, and an AuthorizationPolicy."
linkerd authz -n "$NS" deploy/orders 2>/dev/null | sed 's/^/      /'
sleep 4; W=$(web_last); I=$(call "$NS" intruder); O=$(call "$NS_OUT" outsider)
{ linkerd diagnostics policy -n "$NS" "po/$(pod_of orders)" 8080; echo "--- orders proxy"; kubectl -n "$NS" logs "$(pod_of orders)" -c linkerd-proxy --tail=40
  echo "--- web proxy"; kubectl -n "$NS" logs "$(pod_of web)" -c linkerd-proxy --tail=40; } > "$OUT/authz-debug.txt" 2>&1
note "web: $W"
note "intruder: $I    outsider: $O"
check "web is still allowed" grep -q ' 200 ' <<<"$W"
expect_eq "intruder, a meshed pod with another identity" "$I" 403
check "outsider, a pod without the mesh, is refused" test "$O" != 200

note "finished in $(( $(date +%s) - T0 ))s; captures, linkerd check output and metrics are in out/; Linkerd is uninstalled at the end"
summary "Project 69 - Linkerd mutual TLS"
