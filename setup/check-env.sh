#!/usr/bin/env bash
# Print every tool the projects use, its version, and the box's spare capacity.
set -uo pipefail
export PATH="$HOME/.venvs/devsecops/bin:$PATH"

ver() {  # ver <name> <command...>  -> prints the first version-looking string
  local name="$1"; shift
  local out
  if out="$("$@" 2>&1)"; then
    printf '  %-12s %s\n' "$name" "$(grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' <<<"$out" | head -1)"
  else
    printf '  %-12s %s\n' "$name" "MISSING"
  fi
}

echo "Toolkit (preinstalled on the KodeBox)"
ver docker    docker --version
ver trivy     trivy --version
ver grype     grype version
ver syft      syft version
ver cosign    cosign version
ver hadolint  hadolint --version
ver gitleaks  gitleaks version
ver dockle    dockle --version

echo "Extras (setup/install-extras.sh)"
ver semgrep   semgrep --version --disable-version-check
ver checkov   checkov --version
ver bandit    bandit --version
ver kyverno   kyverno version
printf '  %-12s %s\n' "falco" "$(docker image inspect falcosecurity/falco:0.45.2 >/dev/null 2>&1 && echo 0.45.2 '(image)' || echo MISSING)"
printf '  %-12s %s\n' "plugins" "$(ls ~/.kbx/falco-plugins 2>/dev/null | tr '\n' ' ' || true)"

echo "Vulnerability databases"
printf '  %-12s %s\n' "trivy db" "$(trivy version -f json 2>/dev/null | jq -r '.VulnerabilityDB.UpdatedAt // "not downloaded"' | cut -c1-10)"
printf '  %-12s %s\n' "grype db" "$(grype db status -o json 2>/dev/null | jq -r '.built // "not downloaded"' | cut -c1-10)"

echo "Capacity"
printf '  %-12s %s\n' "vCPU" "$(nproc)"
printf '  %-12s %s\n' "memory free" "$(free -h | awk '/^Mem/ {print $7}')"
printf '  %-12s %s\n' "disk free" "$(df -h / | awk 'NR==2 {print $4}')"
