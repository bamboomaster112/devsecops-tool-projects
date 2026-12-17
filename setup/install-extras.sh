#!/usr/bin/env bash
# Install what the projects need on top of the KodeBox DevSecOps toolkit.
#
#   Semgrep, Checkov, Bandit, PyYAML -> Python venv at ~/.venvs/devsecops (pinned versions)
#   Kyverno CLI                     -> /usr/local/bin/kyverno (SHA-256 checked against the release)
#   Falco plugins (cloudtrail, json) -> ~/.kbx/falco-plugins (falcoctl checks their signatures,
#                                       then this script checks the SHA-256 we tested with)
#   Base images                     -> python:3.13-slim(-bookworm), python:3.8-slim, nginx:alpine, Falco
#
# Safe to re-run: anything already at the pinned version is skipped.
set -euo pipefail

KYVERNO_VERSION="${KYVERNO_VERSION:-v1.20.0}"
FALCO_IMAGE="${FALCO_IMAGE:-falcosecurity/falco:0.45.2}"
FALCOCTL_IMAGE="${FALCOCTL_IMAGE:-falcosecurity/falcoctl:0.14.3}"
CLOUDTRAIL_PLUGIN="${CLOUDTRAIL_PLUGIN:-cloudtrail:0.17.1}"
JSON_PLUGIN="${JSON_PLUGIN:-json:0.7.4}"
PLUGIN_DIR="$HOME/.kbx/falco-plugins"
VENV="${VENV:-$HOME/.venvs/devsecops}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# SHA-256 of the plugin libraries that falcoctl installed for the versions above (tested 17 Dec 2026).
declare -A PLUGIN_SHA256=(
  [libcloudtrail.so]=4f6fd7b626140be5744a4c9163c4ef0baa127448054d612caced711a0da8f829
  [libjson.so]=4009cbf7301efa36425ee58e3d281a16b3f13055d78729beec036fd3238b78c5
)

log()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
skip() { printf '    %s already at %s\n' "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }

for bin in docker curl jq sha256sum python3 tar; do
  have "$bin" || { echo "missing required command: $bin" >&2; exit 1; }
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# --- Python tools in a venv ---------------------------------------------------
if [[ ! -x "$VENV/bin/python" ]]; then
  log "Creating venv $VENV"
  if ! python3 -m venv "$VENV" 2>/dev/null; then
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv >/dev/null
    python3 -m venv "$VENV"
  fi
fi
log "Installing pinned Python tools into $VENV (Semgrep and Checkov take a minute)"
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q -r "$HERE/requirements-tools.txt"

if ! grep -q 'venvs/devsecops/bin' "$HOME/.bashrc"; then
  echo 'export PATH="$HOME/.venvs/devsecops/bin:$PATH"   # devsecops tools venv' >> "$HOME/.bashrc"
  log "Added $VENV/bin to PATH in ~/.bashrc (run: source ~/.bashrc)"
fi

# --- Kyverno CLI ----------------------------------------------------------------
current="$(kyverno version 2>/dev/null | awk '/Version:/ {print $2; exit}' || true)"
if [[ "$current" == "${KYVERNO_VERSION#v}" || "$current" == "$KYVERNO_VERSION" ]]; then
  skip kyverno "$current"
else
  log "Installing the Kyverno CLI $KYVERNO_VERSION"
  base="https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VERSION}"
  tarball="kyverno-cli_${KYVERNO_VERSION}_linux_x86_64.tar.gz"
  curl -fsSL -o "$tmp/$tarball" "$base/$tarball"
  curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt"
  (cd "$tmp" && grep " ${tarball}\$" checksums.txt | sha256sum -c --quiet)
  tar -xzf "$tmp/$tarball" -C "$tmp" kyverno
  sudo install -m 0755 "$tmp/kyverno" /usr/local/bin/kyverno
fi

# --- Images ---------------------------------------------------------------------
for image in python:3.13-slim python:3.13-slim-bookworm python:3.8-slim nginx:alpine "$FALCO_IMAGE" "$FALCOCTL_IMAGE"; do
  if docker image inspect "$image" >/dev/null 2>&1; then
    skip "$image" "local"
  else
    log "Pulling $image"
    docker pull -q "$image" >/dev/null
  fi
done

# --- Falco plugins for project 12 ------------------------------------------------
plugins_ok() {
  local f
  for f in "${!PLUGIN_SHA256[@]}"; do
    [[ -f "$PLUGIN_DIR/$f" ]] || return 1
    echo "${PLUGIN_SHA256[$f]}  $PLUGIN_DIR/$f" | sha256sum -c --quiet >/dev/null 2>&1 || return 1
  done
}
if plugins_ok; then
  skip "Falco plugins" "$CLOUDTRAIL_PLUGIN $JSON_PLUGIN"
else
  log "Installing Falco plugins $CLOUDTRAIL_PLUGIN and $JSON_PLUGIN (falcoctl verifies their signatures)"
  mkdir -p "$tmp/fp/plugins" "$tmp/fp/rules" "$PLUGIN_DIR"
  docker run --rm -u 0 -v "$tmp/fp:/out" "$FALCOCTL_IMAGE" artifact install \
    "$CLOUDTRAIL_PLUGIN" "$JSON_PLUGIN" --plugins-dir=/out/plugins --rulesfiles-dir=/out/rules 2>&1 \
    | grep -E 'verified|installed|ERROR' | sed 's/^/    /'
  sudo chown -R "$(id -u):$(id -g)" "$tmp/fp"
  cp "$tmp/fp/plugins/"*.so "$PLUGIN_DIR/"
  plugins_ok || { echo "plugin checksum mismatch: refusing to use them" >&2; exit 1; }
fi

log "Done. Run ./setup/check-env.sh to see every tool and version."
