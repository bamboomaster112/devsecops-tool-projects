#!/usr/bin/env bash
# Project 72 - VEX: say "not affected" in a way scanners understand. Scan an image, triage the findings in an
# OpenVEX document written with vexctl, let Trivy and Grype apply it, then ship it with the image as a signed
# Cosign attestation that a consumer verifies before trusting.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker trivy grype vexctl cosign jq python3
OUT="$(out_dir "$HERE")"
REG="127.0.0.1:5072"; REPO="$REG/kbx72/status-report"
T0=$(date +%s)

cleanup() { docker rm -f kbx72-registry >/dev/null 2>&1; }
trap cleanup EXIT
r() { python3 "$HERE/vexreport.py" "$@"; }
tscan() {  # tscan <image> <out.json> [trivy flags]: library packages only (the app's and Python's own)
  local img="$1" out="$2"; shift 2
  trivy image --quiet --skip-db-update --skip-java-db-update --pkg-types library --format json -o "$out" "$@" "$img" 2>>"$OUT/trivy.err"
}
gscan() { local img="$1" out="$2"; shift 2; grype "$img" -q -o json --file "$out" "$@" 2>>"$OUT/grype.err"; }
purl() { local d="$1"; printf 'pkg:oci/status-report@%s?repository_url=%s' "${d/:/%3A}" "${REPO//\//%2F}"; }
build_push() {  # build_push <tag> <context>: build, push, print the digest
  docker build -q -t "$REPO:$1" "$2" >/dev/null && docker push -q "$REPO:$1" >/dev/null &&
    docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$REPO:$1" | grep -m1 "^$REPO@" | cut -d@ -f2
}

banner "Project 72 - VEX: say \"not affected\" in a way scanners understand" \
       "A triage written once as OpenVEX: Trivy and Grype apply it, and it travels with the image, signed."
fact "VEX (Vulnerability Exploitability eXchange) states, per product and per CVE: not_affected, affected, fixed or under_investigation."
fact "A not_affected statement must say why, from five fixed justifications, so it can be checked and argued with."

step "0. The image and a registry"
docker rm -f kbx72-registry >/dev/null 2>&1
docker run -d --name kbx72-registry -p "$REG:5000" registry:3 >/dev/null
for _ in $(seq 20); do curl -fs "http://$REG/v2/" >/dev/null && break; sleep 1; done
DIG=$(build_push 1.0 "$HERE/app")
note "status-report 1.0: python:3.13-alpine, Jinja2 3.1.2 and requests 2.31.0 pinned as they shipped. app/app.py says how it uses them."
note "Pushed to a lab registry on $REG: $REPO@${DIG:0:19}..."
note "Output: $(docker run --rm "$REPO:1.0" | tr '\n' ' ')"
check "the image is in the registry" test -n "$DIG"
BUILT=$(grype db status 2>/dev/null | awk '/^Built:/ {print $2}')
if [ -n "$BUILT" ] && [ $(( ($(date +%s) - $(date -d "$BUILT" +%s)) / 86400 )) -lt 4 ]; then export GRYPE_DB_AUTO_UPDATE=false; fi

step "1. What the scanners say"
tscan "$REPO@$DIG" "$OUT/trivy-1.json"; gscan "$REPO@$DIG" "$OUT/grype-1.json"
T1=$(r trivy "$OUT/trivy-1.json" --count); G1=$(r grype "$OUT/grype-1.json" --count --python)
note "Trivy $(trivy --version 2>/dev/null | awk 'NR==1 {print $2}'): $T1 findings in Python packages. Grype $(grype version 2>/dev/null | awk '/^Version:/ {print $2}'): $G1. By package (Trivy):"
r trivy "$OUT/trivy-1.json" --pkgs | sed 's/^/    /'
note "The app's own pins: Jinja2 and requests. urllib3, idna and certifi come with requests; the rest is the base image's pip."
expect_ge "findings in Jinja2 and requests" "$(r trivy "$OUT/trivy-1.json" | grep -cE ' (jinja2|requests) ')" 7

step "2. Triage, written as OpenVEX with vexctl"
P=$(purl "$DIG"); rm -f "$OUT/vex.json"
while IFS=$'\t' read -r cve ghsa pkg status why statement; do
  case "$cve" in ''|\#*) continue ;; esac
  args=(--product "$P" --subcomponents "$pkg" --vuln "$cve" --aliases "$ghsa" --status "$status")
  if [ "$status" = not_affected ]; then args+=(--justification "$why" --impact-statement "$statement"); else args+=(--action-statement "$why"); fi
  if [ -f "$OUT/vex.json" ]; then vexctl add --in-place "${args[@]}" "$OUT/vex.json" >/dev/null 2>&1
  else vexctl create --author "status-report security team" "${args[@]}" --file "$OUT/vex.json" >/dev/null 2>&1; fi
done < "$HERE/triage.tsv"
note "triage.tsv -> out/vex.json: $(jq '.statements | length' "$OUT/vex.json") statements for product $P"
jq -r '.statements[] | "    \(.vulnerability.name)  \(.status)  \(.justification // "")\(.action_statement // "" | .[0:100])"' "$OUT/vex.json"
note "Each statement also names the GHSA alias: Grype reports Python advisories by GHSA id, Trivy by CVE id."
expect_eq "not_affected statements" "$(jq '[.statements[] | select(.status == "not_affected")] | length' "$OUT/vex.json")" 6

step "3. The scanners apply it"
tscan "$REPO@$DIG" "$OUT/trivy-2.json" --vex "$OUT/vex.json" --show-suppressed
gscan "$REPO@$DIG" "$OUT/grype-2.json" --vex "$OUT/vex.json"
T2=$(r trivy "$OUT/trivy-2.json" --count); G2=$(r grype "$OUT/grype-2.json" --count --python)
note "Trivy: $T1 -> $T2 findings. Suppressed, with the reason it read from the VEX document:"
r trivy "$OUT/trivy-2.json" --suppressed | sed 's/^/    /'
note "Grype: $G1 -> $G2 findings; $(r grype "$OUT/grype-2.json" --count --ignored --python) moved to ignoredMatches with their VEX status."
note "CVE-2024-47081 is 'affected': it stays on the list, now with an action statement. VEX is not a mute button."
expect_eq "Trivy findings removed by the VEX document" "$(r trivy "$OUT/trivy-2.json" --suppressed --count)" 6
expect_eq "Grype findings removed by the VEX document" "$(r grype "$OUT/grype-2.json" --count --ignored --python)" 6
check "the affected requests CVE is still reported" bash -c "python3 '$HERE/vexreport.py' trivy '$OUT/trivy-2.json' | grep -q CVE-2024-47081"

step "4. Ship the triage with the image"
export COSIGN_PASSWORD; COSIGN_PASSWORD="$(rand_alnum 24)"
(cd "$OUT" && rm -f cosign.key cosign.pub && cosign generate-key-pair >/dev/null 2>&1)
cosign attest --yes --key "$OUT/cosign.key" --type openvex --predicate "$OUT/vex.json" \
  --use-signing-config=false --tlog-upload=false "$REPO@$DIG" > "$OUT/attest.log" 2>&1
note "cosign attest --type openvex: the VEX document, signed, stored in the same repository under the tag"
note "$(curl -fs "http://$REG/v2/kbx72/status-report/tags/list" | jq -r '.tags | map(select(startswith("sha256-"))) | .[0] | .[0:40]')... (the image's digest, so it follows the image, not a tag)."
note "A consumer pulls it, verifies the signature, and only then uses it:"
cosign verify-attestation --key "$OUT/cosign.pub" --type openvex --insecure-ignore-tlog "$REPO@$DIG" 2>/dev/null |
  jq -s '.[0].payload | @base64d | fromjson | .predicate' > "$OUT/vex-from-registry.json"
tscan "$REPO@$DIG" "$OUT/trivy-3.json" --vex "$OUT/vex-from-registry.json" --show-suppressed
note "VEX from the registry: $(jq '.statements | length' "$OUT/vex-from-registry.json") statements; Trivy suppresses $(r trivy "$OUT/trivy-3.json" --suppressed --count) with it."
(cd "$OUT" && mkdir -p other && cd other && rm -f cosign.* && cosign generate-key-pair >/dev/null 2>&1)
check "the attestation verifies with the team's key" bash -c "cosign verify-attestation --key '$OUT/cosign.pub' --type openvex --insecure-ignore-tlog '$REPO@$DIG' >/dev/null 2>&1"
check "and not with someone else's" bash -c "! cosign verify-attestation --key '$OUT/other/cosign.pub' --type openvex --insecure-ignore-tlog '$REPO@$DIG' >/dev/null 2>&1"
expect_eq "statements applied from the registry copy" "$(r trivy "$OUT/trivy-3.json" --suppressed --count)" 6

step "5. A statement is about one product"
rm -rf "$OUT/app-1.0.1"; cp -r "$HERE/app" "$OUT/app-1.0.1"
sed -i 's/^"""status-report:/"""status-report 1.0.1:/' "$OUT/app-1.0.1/app.py"
DIG2=$(build_push 1.0.1 "$OUT/app-1.0.1")
tscan "$REPO@$DIG2" "$OUT/trivy-4.json" --vex "$OUT/vex.json" --show-suppressed
note "1.0.1 has the same packages but a new digest (${DIG2:0:19}...). With the 1.0 VEX document: $(r trivy "$OUT/trivy-4.json" --suppressed --count) suppressed, $(r trivy "$OUT/trivy-4.json" --count) findings."
note "The statements name 1.0's digest, so they do not carry over by accident: each release is triaged (vexctl can copy statements forward)."
expect_eq "statements applied to a different image" "$(r trivy "$OUT/trivy-4.json" --suppressed --count)" 0

note "finished in $(( $(date +%s) - T0 ))s; the VEX document, scan results and the lab key pair are in out/"
summary "Project 72 - VEX with vexctl, Trivy and Grype"
