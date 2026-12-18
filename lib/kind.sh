#!/usr/bin/env bash
# Shared kind cluster for the Kubernetes projects (58 to 70, 82). Source after lib/common.sh.
#   kind_up        create the cluster "kbx2" if it is not running: one node, Calico, API server audit log
#   kind_audit_log the path of the audit log on this host
#   kind_load      copy local images into the node
#   kind_wait_sa   wait for a new namespace's default service account (bare pods fail without it)
# The cluster stays up between projects (creating it takes a few minutes); each project uses its own namespaces
# and removes what it installed. Remove the cluster with: kind delete cluster --name kbx2
KBX_CLUSTER="kbx2"
KBX_KIND_IMAGE="kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
KBX_CALICO_VERSION="v3.33.1"
KBX_CALICO_SHA256="3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495"
KBX_KIND_HOME="$HOME/.kbx/kind/$KBX_CLUSTER"
export KUBECONFIG="$HOME/.kube/$KBX_CLUSTER.config"

kind_audit_log() { printf '%s' "$KBX_KIND_HOME/audit/audit.log"; }

_kind_config() {  # the cluster config, with this host's absolute paths
  local setup; setup="$(cd "$(dirname "${BASH_SOURCE[0]}")/../setup/kind" && pwd)"
  local cgroup_patch=""
  # kubelet 1.35+ refuses cgroup v1 unless told otherwise; Ubuntu 24.04 (the KodeBox) uses cgroup v2.
  if [ "$(stat -fc %T /sys/fs/cgroup)" != "cgroup2fs" ]; then
    cgroup_patch=$'  - |\n    kind: KubeletConfiguration\n    failCgroupV1: false'
  fi
  cat <<CFG
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: "10.244.0.0/16"
nodes:
- role: control-plane
  extraMounts:
  - hostPath: $setup/audit-policy.yaml
    containerPath: /etc/kubernetes/audit/policy.yaml
    readOnly: true
  - hostPath: $KBX_KIND_HOME/audit
    containerPath: /var/log/kubernetes/audit
  kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    apiServer:
      extraArgs:
      - name: audit-policy-file
        value: /etc/kubernetes/audit/policy.yaml
      - name: audit-log-path
        value: /var/log/kubernetes/audit/audit.log
      - name: audit-log-maxsize
        value: "50"
      - name: audit-log-maxbackup
        value: "2"
      extraVolumes:
      - name: audit-policy
        hostPath: /etc/kubernetes/audit
        mountPath: /etc/kubernetes/audit
        readOnly: true
        pathType: DirectoryOrCreate
      - name: audit-log
        hostPath: /var/log/kubernetes/audit
        mountPath: /var/log/kubernetes/audit
        pathType: DirectoryOrCreate
$cgroup_patch
CFG
}

kind_up() {
  need kind kubectl
  if kind get clusters 2>/dev/null | grep -qx "$KBX_CLUSTER"; then
    [ "$(docker inspect -f '{{.State.Running}}' "$KBX_CLUSTER-control-plane" 2>/dev/null)" = true ] ||
      docker start "$KBX_CLUSTER-control-plane" >/dev/null
    for _ in $(seq 60); do kubectl get --raw /readyz >/dev/null 2>&1 && break; sleep 2; done
    if kubectl get --raw /readyz >/dev/null 2>&1; then
      kubectl wait --for=condition=Ready nodes --all --timeout=180s >/dev/null 2>&1 && return 0
    fi
    note "the $KBX_CLUSTER cluster does not answer; creating it again"
    kind delete cluster --name "$KBX_CLUSTER" >/dev/null 2>&1
  fi
  note "creating the kind cluster $KBX_CLUSTER (one node, Kubernetes 1.37.0, Calico $KBX_CALICO_VERSION, audit log on): a few minutes"
  mkdir -p "$KBX_KIND_HOME/audit" "$(dirname "$KUBECONFIG")"
  _kind_config > "$KBX_KIND_HOME/kind.yaml"
  kind create cluster --name "$KBX_CLUSTER" --image "$KBX_KIND_IMAGE" --config "$KBX_KIND_HOME/kind.yaml" \
    --kubeconfig "$KUBECONFIG" --wait 0s >/dev/null 2>"$KBX_KIND_HOME/create.err" || {
    echo "kind create cluster failed: see $KBX_KIND_HOME/create.err" >&2; return 1; }
  local calico="$KBX_KIND_HOME/calico-$KBX_CALICO_VERSION.yaml"
  if ! echo "$KBX_CALICO_SHA256  $calico" | sha256sum -c --quiet >/dev/null 2>&1; then
    curl -fsSL -o "$calico" "https://raw.githubusercontent.com/projectcalico/calico/$KBX_CALICO_VERSION/manifests/calico.yaml"
    echo "$KBX_CALICO_SHA256  $calico" | sha256sum -c --quiet || { echo "calico.yaml checksum mismatch" >&2; return 1; }
  fi
  # The manifest's IP pool must match the cluster's pod subnet.
  sed -e 's|# - name: CALICO_IPV4POOL_CIDR|- name: CALICO_IPV4POOL_CIDR|' \
      -e 's|#   value: "192.168.0.0/16"|  value: "10.244.0.0/16"|' "$calico" | kubectl apply -f - >/dev/null
  kubectl -n kube-system rollout status daemonset/calico-node --timeout=600s >/dev/null
  kubectl wait --for=condition=Ready nodes --all --timeout=300s >/dev/null
  kubectl -n kube-system rollout status deployment/coredns --timeout=300s >/dev/null
}

kind_load() {  # kind_load <image>...: copy local images into the node's containerd
  # `kind load docker-image` imports with --all-platforms, which fails for a pulled multi-platform image when
  # Docker keeps images in its containerd store (only linux/amd64 is on disk). Save that one platform instead.
  local img
  for img in "$@"; do
    docker save --platform linux/amd64 "$img" |
      docker exec -i "$KBX_CLUSTER-control-plane" ctr --namespace=k8s.io images import --digests --snapshotter=overlayfs - >/dev/null ||
      { echo "could not load $img into the kind node" >&2; return 1; }
  done
}

kind_wait_sa() {  # kind_wait_sa <namespace>...: wait until each new namespace has its default service account
  local ns
  for ns in "$@"; do
    for _ in $(seq 30); do kubectl -n "$ns" get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done
  done
}
