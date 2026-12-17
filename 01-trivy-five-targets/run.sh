#!/usr/bin/env bash
# Project 01 - Trivy: one scanner, five targets, and a VEX statement.
#   1 dependencies  2 secrets  3 IaC (Dockerfile + Kubernetes)  4 container image + licenses  5 SBOM
# Everything it writes goes to 01-trivy-five-targets/out/.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need trivy docker jq python3
OUT="$(out_dir "$HERE")"
IMAGE="kbx/notes:1.0"
SUM="python3 $HERE/summarize.py"
VEX_CVE="CVE-2024-22195"   # Jinja2 xmlattr filter XSS; this API returns JSON and renders no templates
start=$(date +%s)

banner "Project 01 - Trivy: one scanner, five targets" \
  "Dependencies, secrets, IaC, a container image and its SBOM, then a VEX statement that says why one CVE does not apply."

step "0. Check the scanner itself"
version="$(trivy --version -f json 2>/dev/null | jq -r '.Version')"
fact "On 19 March 2026 attackers used stolen credentials to publish a credential-stealing Trivy v0.69.4,"
fact "and on 22 March malicious 0.69.5 and 0.69.6 images on Docker Hub. Security tools are supply chain too."
case "$version" in
  0.69.4|0.69.5|0.69.6) fail "Trivy $version is a known-malicious build: remove it and rotate any secrets it saw" ;;
  *) pass "Trivy $version is not one of the known-malicious versions" ;;
esac

step "Prepare a copy of the target with a fake secret in it"
cp -r "$HERE/target" "$OUT/target"
mkdir -p "$OUT/target/config"
printf 'GITHUB_TOKEN=ghp_%s\nLOG_LEVEL=info\n' "$(rand_alnum 36)" > "$OUT/target/config/settings.env"
note "out/target is the app: requirements.txt, Dockerfile, k8s/deployment.yaml, config/settings.env"
note "The token is random and fake. It is generated at run time so the repo never holds one."

step "1/5 Dependencies: trivy fs --scanners vuln"
trivy fs --quiet --scanners vuln --format json -o "$OUT/1-deps.json" "$OUT/target"
$SUM vulns "$OUT/1-deps.json"
expect_ge "known vulnerabilities in the pinned Python dependencies" "$($SUM count "$OUT/1-deps.json" vulns)" 5

step "2/5 Secrets: trivy fs --scanners secret"
trivy fs --quiet --scanners secret --format json -o "$OUT/2-secrets.json" "$OUT/target"
$SUM secrets "$OUT/2-secrets.json"
expect_eq "secrets found" "$($SUM count "$OUT/2-secrets.json" secrets)" "1"
check "the report masks the secret value instead of copying it" \
  bash -c "! grep -q \"\$(cut -d= -f2 '$OUT/target/config/settings.env' | head -1)\" '$OUT/2-secrets.json'"

step "3/5 Infrastructure as code: trivy config (Dockerfile and Kubernetes)"
trivy config --quiet --format json -o "$OUT/3-iac.json" "$OUT/target"
$SUM misconfig "$OUT/3-iac.json"
ids="$(jq -r '[.Results[]?.Misconfigurations[]? | .ID, .AVDID] | join(" ")' "$OUT/3-iac.json")"
check "Dockerfile: running as root is flagged (DS-0002)" grep -qE 'DS-?0*02\b' <<<"$ids"
check "Kubernetes: privileged container is flagged (KSV-0017)" grep -qE 'KSV-?0*17\b' <<<"$ids"
check "Kubernetes: hostPath volume is flagged (KSV-0023)" grep -qE 'KSV-?0*23\b' <<<"$ids"

step "4/5 Container image: build it, then trivy image --scanners vuln,license"
note "docker build -t $IMAGE (installs the pinned packages from PyPI)"
if docker build -q -t "$IMAGE" "$OUT/target" >/dev/null 2>"$OUT/build.log"; then
  pass "image $IMAGE built"
else
  fail "docker build failed (see out/build.log)"; summary "Project 01"; exit 1
fi
trivy image --quiet --scanners vuln,license --format json -o "$OUT/4-image.json" "$IMAGE"
$SUM vulns "$OUT/4-image.json"
$SUM licenses "$OUT/4-image.json"
image_vulns="$($SUM count "$OUT/4-image.json" vulns)"
deps_vulns="$($SUM count "$OUT/1-deps.json" vulns)"
expect_ge "the image has more findings than the app's own dependencies (the base OS adds them)" \
  "$image_vulns" "$((deps_vulns + 1))"
expect_ge "license findings for the packages inside the image" "$($SUM count "$OUT/4-image.json" licenses)" 1

step "5/5 SBOM: write a CycloneDX SBOM, then scan the SBOM instead of the image"
trivy image --quiet --format cyclonedx -o "$OUT/5-sbom.cdx.json" "$IMAGE"
components=$(jq '.components | length' "$OUT/5-sbom.cdx.json")
note "SBOM lists $components components ($(du -h "$OUT/5-sbom.cdx.json" | cut -f1) of JSON)"
trivy sbom --quiet --format json -o "$OUT/5-sbom-scan.json" "$OUT/5-sbom.cdx.json"
image_ids="$($SUM ids "$OUT/4-image.json" | sort)"
sbom_ids="$($SUM ids "$OUT/5-sbom-scan.json" | sort)"
expect_eq "unique CVEs from the SBOM scan match the image scan" \
  "$(wc -l <<<"$sbom_ids")" "$(wc -l <<<"$image_ids")"
note "An SBOM is a few hundred KB and needs no registry access, so you can rescan old releases daily."

step "VEX: record why $VEX_CVE does not affect this app, and let Trivy honour it"
purl="$($SUM purl "$OUT/1-deps.json" jinja2 "$VEX_CVE" || true)"
if [[ -z "$purl" ]]; then
  fail "$VEX_CVE not found for Jinja2 in the dependency scan"
else
  cat > "$OUT/notes.openvex.json" <<EOF
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/kbx/vex/notes-0001",
  "author": "KodeBox lab security team",
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "$VEX_CVE"},
      "products": [{"@id": "$purl"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "The notes API returns JSON only and renders no Jinja2 templates, so the xmlattr filter is never called."
    }
  ]
}
EOF
  note "statement: $VEX_CVE / $purl -> not_affected (vulnerable_code_not_in_execute_path)"
  trivy fs --quiet --scanners vuln --vex "$OUT/notes.openvex.json" --show-suppressed \
    --format json -o "$OUT/1-deps-vex.json" "$OUT/target"
  after="$($SUM count "$OUT/1-deps-vex.json" vulns)"
  expect_eq "findings after applying the VEX statement" "$after" "$((deps_vulns - 1))"
  jq -r '.Results[]?.ExperimentalModifiedFindings[]? | "    suppressed: \(.Finding.VulnerabilityID) \(.Status) (\(.Statement)) from \(.Source | split("/") | last)"' "$OUT/1-deps-vex.json"
  check "$VEX_CVE is reported as suppressed, with the reason attached" \
    jqt --arg id "$VEX_CVE" '[.Results[]?.ExperimentalModifiedFindings[]?
      | select(.Finding.VulnerabilityID == $id and .Status == "not_affected" and .Statement != null)] | length == 1' \
    "$OUT/1-deps-vex.json"
fi

step "Scoreboard"
printf '    %-28s %s\n' "target" "findings" \
  "1 dependencies (fs)" "$deps_vulns vulnerabilities" \
  "2 secrets (fs)" "$($SUM count "$OUT/2-secrets.json" secrets) secret" \
  "3 IaC (config)" "$($SUM count "$OUT/3-iac.json" misconfig) failed checks" \
  "4 image (image)" "$image_vulns vulnerabilities, $($SUM count "$OUT/4-image.json" licenses) licenses" \
  "5 SBOM (sbom)" "$(wc -l <<<"$sbom_ids") unique CVEs, no image needed"
note "finished in $(( $(date +%s) - start ))s; reports are in out/"

summary "Project 01 - Trivy"
