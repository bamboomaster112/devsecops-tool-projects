#!/usr/bin/env bash
# Install the tools that the Series 2 labs (13 onward) need on top of Series 1.
#
#   Single binaries  -> ~/.kbx/bin (lib/common.sh puts it first on PATH)
#   Python tools     -> the Series 1 venv at ~/.venvs/devsecops (pinned versions)
#   Container images -> pulled on first use by each lab, pinned by tag in the lab's run.sh
#
# Every downloaded archive is checked against the SHA-256 published with the release.
# Safe to re-run: anything already at the pinned version is skipped.
set -euo pipefail

BIN="$HOME/.kbx/bin"
VENV="${VENV:-$HOME/.venvs/devsecops}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$BIN"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

log()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
skip() { printf '    %s already at %s\n' "$1" "$2"; }

# install_tgz <command> <version> <tarball url> <sha256> [path inside the tarball]
install_tgz() {
  local cmd="$1" version="$2" url="$3" sha="$4" member="${5:-$1}"
  if [[ -x "$BIN/$cmd" && -f "$BIN/.$cmd.version" && "$(cat "$BIN/.$cmd.version")" == "$version" ]]; then
    skip "$cmd" "$version"; return
  fi
  log "Installing $cmd $version"
  curl -fsSL -o "$tmp/$cmd.tgz" "$url"
  echo "$sha  $tmp/$cmd.tgz" | sha256sum -c --quiet
  tar -xzf "$tmp/$cmd.tgz" -C "$tmp" "$member"
  install -m 0755 "$tmp/$member" "$BIN/$cmd"
  echo "$version" > "$BIN/.$cmd.version"
}

# install_bin <command> <version> <binary url> <sha256>: a release that is a single binary
install_bin() {
  local cmd="$1" version="$2" url="$3" sha="$4"
  if [[ -x "$BIN/$cmd" && -f "$BIN/.$cmd.version" && "$(cat "$BIN/.$cmd.version")" == "$version" ]]; then
    skip "$cmd" "$version"; return
  fi
  log "Installing $cmd $version"
  curl -fsSL -o "$tmp/$cmd" "$url"
  echo "$sha  $tmp/$cmd" | sha256sum -c --quiet
  install -m 0755 "$tmp/$cmd" "$BIN/$cmd"
  echo "$version" > "$BIN/.$cmd.version"
}

# --- CI tools (labs 13 to 16) ---------------------------------------------------
install_tgz act 0.2.99 \
  https://github.com/nektos/act/releases/download/v0.2.99/act_Linux_x86_64.tar.gz \
  244abf6b011257ae959be907d618a8243863991020190c9107e151b545e32cdd
install_tgz actionlint 1.7.12 \
  https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
  8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8

# --- SCA tools (labs 17 to 24) ----------------------------------------------------
install_bin osv-scanner 2.8.0 \
  https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64 \
  8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494

# --- SAST tools (labs 25 to 30) ---------------------------------------------------
install_tgz gosec 2.30.0 \
  https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_amd64.tar.gz \
  3fcce2c4e802ff4169217874602a7df355e9a37bcb6ffaa34b08f3d5f336cdfb

install_tgz bearer 2.1.3 \
  https://github.com/Bearer/bearer/releases/download/v2.1.3/bearer_2.1.3_linux_amd64.tar.gz \
  974d4ad7bb71bc578675684d444e345e8fbad91c85557aac035406ef5cc04c68

# install_zip <command> <version> <zip url> <sha256>: a release that is a zip with the binary at its top level
install_zip() {
  local cmd="$1" version="$2" url="$3" sha="$4"
  if [[ -x "$BIN/$cmd" && -f "$BIN/.$cmd.version" && "$(cat "$BIN/.$cmd.version")" == "$version" ]]; then
    skip "$cmd" "$version"; return
  fi
  log "Installing $cmd $version"
  curl -fsSL -o "$tmp/$cmd.zip" "$url"
  echo "$sha  $tmp/$cmd.zip" | sha256sum -c --quiet
  python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract(sys.argv[2], sys.argv[3])' "$tmp/$cmd.zip" "$cmd" "$tmp"
  install -m 0755 "$tmp/$cmd" "$BIN/$cmd"
  echo "$version" > "$BIN/.$cmd.version"
}

# --- Secrets tools (labs 33 to 36) ------------------------------------------------
install_tgz trufflehog 3.100.2 \
  https://github.com/trufflesecurity/trufflehog/releases/download/v3.100.2/trufflehog_3.100.2_linux_amd64.tar.gz \
  95768c11ecada399e88df145e9ea00fee3a83f473a63498892b492b168b06ee6
install_bin talisman 1.37.0 \
  https://github.com/thoughtworks/talisman/releases/download/v1.37.0/talisman_linux_amd64 \
  8e0ae8bb7b160bf10c4fa1448beb04a32a35e63505b3dddff74a092bccaaa7e4
# Kingfisher publishes no separate checksum file: this is the SHA-256 of the v2.23.0 archive when it was pinned.
install_tgz kingfisher 2.23.0 \
  https://github.com/mongodb/kingfisher/releases/download/v2.23.0/kingfisher-linux-x64.tgz \
  88cdd642b62d5a324b05bbdf0f66826c59a8eb2e6054bf5b6c3fa5da32652e0e

# --- DAST tools (labs 42 and 43) -----------------------------------------------------
install_zip nuclei 3.11.1 \
  https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip \
  ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
# Katana publishes no checksum file for v1.9.0: this is the SHA-256 of the archive when it was pinned.
install_zip katana 1.9.0 \
  https://github.com/projectdiscovery/katana/releases/download/v1.9.0/katana_1.9.0_linux_amd64.zip \
  143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f

# --- IaC tools (labs 44 to 49) -------------------------------------------------------
install_zip tflint 0.66.0 \
  https://github.com/terraform-linters/tflint/releases/download/v0.66.0/tflint_linux_amd64.zip \
  22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e
install_zip tofu 1.13.12 \
  https://github.com/opentofu/opentofu/releases/download/v1.13.12/tofu_1.13.12_linux_amd64.zip \
  8b3aaaedb04ee0744419d9af85b19f86f7c2e9573c1624bb6cadd3d7ed4634db
install_tgz dive 0.13.1 \
  https://github.com/wagoodman/dive/releases/download/v0.13.1/dive_0.13.1_linux_amd64.tar.gz \
  0970549eb4a306f8825a84145a2534153badb4d7dcf3febd1967c706367c3d0e
install_tgz trivy 0.77.0 \
  https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
  c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
install_bin tfsec 1.28.14 \
  https://github.com/aquasecurity/tfsec/releases/download/v1.28.14/tfsec-linux-amd64 \
  a32d0799bbefababaa4fcd814da9f4d251cd932789590b99d1d5fcb89ace6f68
# The TFLint AWS ruleset goes where TFLINT_PLUGIN_DIR points in lab 46, so tflint --init is not needed.
TFLINT_AWS_DIR="$HOME/.kbx/tflint-plugins/github.com/terraform-linters/tflint-ruleset-aws/0.50.0"
if [[ -x "$TFLINT_AWS_DIR/tflint-ruleset-aws" ]]; then
  skip tflint-ruleset-aws 0.50.0
else
  log "Installing tflint-ruleset-aws 0.50.0"
  curl -fsSL -o "$tmp/aws.zip" https://github.com/terraform-linters/tflint-ruleset-aws/releases/download/v0.50.0/tflint-ruleset-aws_linux_amd64.zip
  echo "cdd433fdbc0929e7b9f9709dd9e72237fdfe1fc235674445c284b1e4b94a5c26  $tmp/aws.zip" | sha256sum -c --quiet
  mkdir -p "$TFLINT_AWS_DIR"
  python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("tflint-ruleset-aws", sys.argv[2])' "$tmp/aws.zip" "$TFLINT_AWS_DIR"
  chmod 0755 "$TFLINT_AWS_DIR/tflint-ruleset-aws"
fi

# --- Kubernetes tools (projects 58 to 70, 82) ---------------------------------------
# kind v0.33.0's default node image is kindest/node:v1.37.0, so kubectl is pinned to the same minor version.
install_bin kind 0.33.0 \
  https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 \
  aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
install_bin kubectl 1.37.4 \
  https://dl.k8s.io/release/v1.37.4/bin/linux/amd64/kubectl \
  dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8
install_tgz helm 4.3.3 \
  https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz \
  6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 linux-amd64/helm

# --- Kubernetes manifest scanners (project 59) --------------------------------------
install_bin kubescape 4.0.23 \
  https://github.com/kubescape/kubescape/releases/download/v4.0.23/kubescape_4.0.23_linux_amd64 \
  f45a23693afc143b0930bc8980c392f575fb9f833e17322ea8ba6e90aa4083b2
# kube-linter publishes Sigstore bundles, not checksum files: this is the SHA-256 of the v0.8.3 release asset.
install_tgz kube-linter 0.8.3 \
  https://github.com/stackrox/kube-linter/releases/download/v0.8.3/kube-linter-linux.tar.gz \
  1a6d8419b11971372971fdbc22682b684ebfb7cf1c39591662d1b6ca736c41df
install_tgz polaris 10.2.9 \
  https://github.com/FairwindsOps/polaris/releases/download/v10.2.9/polaris_10.2.9_linux_amd64.tar.gz \
  640b40ab485fd4bf139ab7f3b0cecaa2ac678955d6dd165f09d2eacac1b9f666

# --- RBAC tools (project 60) ------------------------------------------------------
# audit2rbac publishes no checksum file: this is the SHA-256 of the v0.10.0 release asset.
install_tgz audit2rbac 0.10.0 \
  https://github.com/liggitt/audit2rbac/releases/download/v0.10.0/audit2rbac-linux-amd64.tar.gz \
  8bb0e6bc4f8fdd1cc988bbc05a70974653068350b26d6cd3673f3fbc9394a355
install_tgz rbac-tool 1.20.0 \
  https://github.com/alcideio/rbac-tool/releases/download/v1.20.0/rbac-tool_v1.20.0_linux_amd64.tar.gz \
  f30d5e3bbb48df0c82950b15689883449f15cc70dd3c081144ed3dca1bcfbb55

# --- Secrets in Git (project 67) ---------------------------------------------------
install_tgz kubeseal 0.41.2 \
  https://github.com/bitnami-labs/sealed-secrets/releases/download/v0.41.2/kubeseal-0.41.2-linux-amd64.tar.gz \
  666b5db6788ad1dedb56e2d97064e1cc3779aa77bbd6f4b56b62beeb1941ed79
install_bin sops 3.13.3 \
  https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.amd64 \
  e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
# age publishes signed proofs, not a checksum file: this is the SHA-256 of the v1.4.0 release asset.
install_tgz age 1.4.0 \
  https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz \
  63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd age/age
install_tgz age-keygen 1.4.0 \
  https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz \
  63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd age/age-keygen

# --- Build provenance (project 71) ------------------------------------------------
install_tgz witness 0.12.0 \
  https://github.com/in-toto/witness/releases/download/v0.12.0/witness_0.12.0_linux_amd64.tar.gz \
  543d05898731fe5b9c176443ec596a0242bd27f0b327d73aff60f6f7398b7dd0

# --- VEX (project 72) ---------------------------------------------------------------
# vexctl publishes signed binaries but no checksum file: this is the SHA-256 of the v0.4.4 asset.
install_bin vexctl 0.4.4 \
  https://github.com/openvex/vexctl/releases/download/v0.4.4/vexctl-linux-amd64 \
  d315e2778af88b999ad4bba30a08aa2677ed701638e16c341b6d57b43c1e064d

# --- GuardDog (project 73) ------------------------------------------------------------
# GuardDog pins its own dependencies (yara-python, pygit2...), so it gets a venv of its own.
GD_VENV="$HOME/.venvs/guarddog"
if [[ -x "$GD_VENV/bin/guarddog" && "$("$GD_VENV/bin/guarddog" --version 2>/dev/null | tail -1)" == "3.2.0" ]]; then
  skip guarddog 3.2.0
else
  log "Installing guarddog 3.2.0 into $GD_VENV"
  python3 -m venv "$GD_VENV" && "$GD_VENV/bin/pip" install -q --disable-pip-version-check guarddog==3.2.0
fi

# --- pytm and Graphviz (project 79) ------------------------------------------------------
PYTM_VENV="$HOME/.venvs/pytm"
if [[ -x "$PYTM_VENV/bin/python" ]] && "$PYTM_VENV/bin/python" -c 'import importlib.metadata as m; assert m.version("pytm") == "1.4.1"' 2>/dev/null; then
  skip pytm 1.4.1
else
  log "Installing pytm 1.4.1 into $PYTM_VENV"
  python3 -m venv "$PYTM_VENV" && "$PYTM_VENV/bin/pip" install -q --disable-pip-version-check pytm==1.4.1
fi
if command -v dot >/dev/null 2>&1; then
  skip graphviz "$(dot -V 2>&1 | awk '{print $5}')"
elif sudo -n true 2>/dev/null && command -v apt-get >/dev/null 2>&1; then
  log "Installing graphviz with apt (sudo)"
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq graphviz >/dev/null
else
  echo "    graphviz (dot) is missing and sudo is not available: install it to draw project 79's diagram" >&2
fi

# --- Service mesh (project 69) -------------------------------------------------------
# Linkerd publishes the edge CLI without a checksum file: this is the SHA-256 of the edge-26.12.4 asset.
install_bin linkerd edge-26.12.4 \
  https://github.com/linkerd/linkerd2/releases/download/edge-26.12.4/linkerd2-cli-edge-26.12.4-linux-amd64 \
  24a89a45fee2e5fd043e2c1fb4c4f0f5b82641452227035da71697aceac0ff1c

# --- Falco k8saudit plugin and rules (project 70) ----------------------------------
# falcoctl verifies the artifacts' signatures; then the SHA-256 of what was tested is checked too.
K8SAUDIT_DIR="$HOME/.kbx/falco-plugins"
K8SAUDIT_RULES_DIR="$HOME/.kbx/falco-rules/k8saudit-0.18.0"
k8saudit_ok() {
  echo "4c28b1bd3b12c5743d70d824055ed147cf3ab355c6d9b4b166959b3b28881acd  $K8SAUDIT_DIR/libk8saudit.so" | sha256sum -c --quiet >/dev/null 2>&1 &&
  echo "4009cbf7301efa36425ee58e3d281a16b3f13055d78729beec036fd3238b78c5  $K8SAUDIT_DIR/libjson.so" | sha256sum -c --quiet >/dev/null 2>&1 &&
  echo "fa53280e337db6edaeb44cf49fbd1be4349f3c48e3cd0017c2575097df901a1e  $K8SAUDIT_RULES_DIR/k8s_audit_rules.yaml" | sha256sum -c --quiet >/dev/null 2>&1
}
if k8saudit_ok; then
  skip "Falco k8saudit plugin and rules" "0.18.0"
else
  log "Installing the Falco k8saudit plugin 0.18.0, json 0.7.4 and k8saudit-rules 0.18 (falcoctl verifies signatures)"
  mkdir -p "$tmp/k8a/plugins" "$tmp/k8a/rules" "$K8SAUDIT_DIR" "$K8SAUDIT_RULES_DIR"
  # falcoctl writes its own config under /etc/falcoctl, so it runs as root in its container; a second
  # container hands the files back to this user (no sudo needed).
  docker run --rm -u 0 -v "$tmp/k8a:/out" falcosecurity/falcoctl:0.14.3 artifact install \
    k8saudit:0.18.0 json:0.7.4 k8saudit-rules:0.18 --plugins-dir=/out/plugins --rulesfiles-dir=/out/rules 2>&1 \
    | grep -E 'verified|installed|ERROR' | sed 's/^/    /'
  docker run --rm -v "$tmp/k8a:/out" alpine:3.22 chown -R "$(id -u):$(id -g)" /out
  cp "$tmp/k8a/plugins/libk8saudit.so" "$tmp/k8a/plugins/libjson.so" "$K8SAUDIT_DIR/"
  cp "$tmp/k8a/rules/k8s_audit_rules.yaml" "$K8SAUDIT_RULES_DIR/"
  k8saudit_ok || { echo "k8saudit plugin or rules checksum mismatch: refusing to use them" >&2; exit 1; }
fi

# --- SCAP Security Guide content (project 53) ----------------------------------------
# The release zip holds content for every product (213 MB); only the Ubuntu 24.04 data stream is kept.
SSG_VERSION=0.1.83
SSG_DIR="$HOME/.kbx/ssg/$SSG_VERSION"
if [[ -f "$SSG_DIR/ssg-ubuntu2404-ds.xml" ]]; then
  skip "SCAP Security Guide" "$SSG_VERSION"
else
  log "Installing SCAP Security Guide $SSG_VERSION (Ubuntu 24.04 data stream)"
  curl -fsSL -o "$tmp/ssg.zip" "https://github.com/ComplianceAsCode/content/releases/download/v$SSG_VERSION/scap-security-guide-$SSG_VERSION.zip"
  echo "3e21457ece7c922204e30c4f03306b7c6d9db1dd1f616335927f3b366e217f80c7ef96ca143c6683883c7837fa9f9ce96983840c7fc229ad943614468739c5b1  $tmp/ssg.zip" | sha512sum -c --quiet
  mkdir -p "$SSG_DIR"
  python3 -c 'import sys, zipfile; d = zipfile.ZipFile(sys.argv[1]).read("scap-security-guide-%s/ssg-ubuntu2404-ds.xml" % sys.argv[3]); open(sys.argv[2], "wb").write(d)' \
    "$tmp/ssg.zip" "$SSG_DIR/ssg-ubuntu2404-ds.xml" "$SSG_VERSION"
  rm -f "$tmp/ssg.zip"
fi

# --- Podman (project 57) ----------------------------------------------------------
# Rootless Podman needs the distribution's package: newuidmap and newgidmap are setuid helpers, and on Ubuntu
# 24.04 an AppArmor profile lets podman create user namespaces. This is the only step that uses sudo.
if command -v podman >/dev/null 2>&1; then
  skip podman "$(podman --version | awk '{print $3}')"
elif sudo -n true 2>/dev/null && command -v apt-get >/dev/null 2>&1; then
  log "Installing podman with apt (sudo)"
  sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman >/dev/null
else
  echo "    podman is missing and sudo is not available: install it to run project 57" >&2
fi

# --- Python tools -----------------------------------------------------------------
if [[ ! -x "$VENV/bin/python" ]]; then
  echo "The Series 1 venv is missing: run ./setup/install-extras.sh first." >&2
  exit 1
fi
log "Installing pinned Python tools for Series 2 into $VENV"
"$VENV/bin/pip" install -q -r "$HERE/requirements-series2.txt"

log "Done. Binaries are in $BIN; lib/common.sh adds it to PATH for every lab."
