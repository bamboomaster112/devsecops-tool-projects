#!/usr/bin/env bash
# Project 03 - Syft: the Log4Shell drill.
# "Are we affected?" answered from SBOMs in milliseconds, compared with the way many teams
# answered it in December 2021: searching running systems for files named *log4j*.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need syft grype docker python3 jq
OUT="$(out_dir "$HERE")"
SBOMS="$OUT/sboms"; mkdir -p "$SBOMS"
LOG4SHELL='>=2.0.0,<2.15.0'   # log4j-core versions hit by CVE-2021-44228 (2.12.2 and 2.3.1 are backport fixes)
start=$(date +%s)

banner "Project 03 - Syft: the Log4Shell drill" \
  "Inventory every image once. When the next Log4Shell lands, the answer is a query, not a hunt."
fact "Log4Shell (CVE-2021-44228, CVSS 10.0) went public on 9 December 2021."
fact "A year later, organisations were still struggling to find where Log4j was used."

fleet() { grep -vE '^\s*(#|$)' "$HERE/fleet.txt"; }
safe() { tr '/:' '__' <<<"$1"; }

step "1. Build the fleet (decoy jars carry Maven metadata only, no code)"
while read -r kind image base where coords; do
  [[ "$kind" == build ]] || continue
  dir="$OUT/build/$(safe "$image")"; mkdir -p "$dir/jars"
  jars=()
  for c in $coords; do
    IFS=: read -r _ artifact version <<<"$c"
    python3 "$KBX_ROOT/lib/decoy_jar.py" "$dir/jars/$artifact-$version.jar" "$c"
    jars+=("$dir/jars/$artifact-$version.jar")
  done
  target="${where#*=}"
  if [[ "$where" == fat=* ]]; then
    nest=(); for j in "${jars[@]}"; do nest+=(--nest "$j"); done
    python3 "$KBX_ROOT/lib/decoy_jar.py" "$dir/app.jar" "${nest[@]}"
    printf 'FROM %s\nCOPY app.jar %s\n' "$base" "$target" > "$dir/Dockerfile"
  else
    printf 'FROM %s\nCOPY jars/ %s/\n' "$base" "$target" > "$dir/Dockerfile"
  fi
  if docker build -q -t "$image" "$dir" >/dev/null; then
    note "built $image ($where)"
  else
    fail "could not build $image"
  fi
done < <(fleet)

step "2. The December 2021 way: search each running image for files named *log4j*"
naive_hits=()
for image in kbx/orders:2.3 kbx/reports:1.0 kbx/payments:4.1 kbx/search:7.0; do
  found="$(docker run --rm --entrypoint sh "$image" -c 'find / -xdev -name "*log4j*" 2>/dev/null' | tr '\n' ' ')"
  printf '    %-18s %s\n' "$image" "${found:-(nothing found)}"
  [[ -n "$found" ]] && naive_hits+=("$image")
done
note "The file search flags reports (already patched), payments (Log4j 1.x, not this CVE) and search"
note "(log4j-api only), and misses orders, whose Log4j sits inside orders-service.jar."
check "the file search misses the one image that is really affected" \
  bash -c "! printf '%s\n' ${naive_hits[*]} | grep -qx 'kbx/orders:2.3'"
expect_eq "images the file search wrongly flags" "${#naive_hits[@]}" "3"

step "3. The SBOM way: one Syft SBOM per image, kept next to the image"
t0=$(date +%s)
while read -r kind image _; do
  syft scan -q "$image" -o syft-json="$SBOMS/$(safe "$image").syft.json"
  printf '    %-18s %4s packages\n' "$image" "$(jq '.artifacts | length' "$SBOMS/$(safe "$image").syft.json")"
done < <(fleet)
note "generated $(ls "$SBOMS" | wc -l) SBOMs in $(( $(date +%s) - t0 ))s (done once per build, in CI)"

step "4. The drill: which images ship log4j-core in the Log4Shell range?"
python3 "$HERE/whohas.py" "$SBOMS" log4j-core --affected "$LOG4SHELL"
affected="$(python3 "$HERE/whohas.py" "$SBOMS" log4j-core --affected "$LOG4SHELL" | grep -c AFFECTED)"
expect_eq "images affected by Log4Shell" "$affected" "1"
check "the affected one is kbx/orders:2.3, found inside the fat jar" \
  bash -c "python3 '$HERE/whohas.py' '$SBOMS' log4j-core --affected '$LOG4SHELL' | grep AFFECTED | grep -q 'kbx/orders:2.3.*orders-service.jar'"
note "Same SBOMs, other questions:"
python3 "$HERE/whohas.py" "$SBOMS" log4j
python3 "$HERE/whohas.py" "$SBOMS" openssl

step "5. Rescan an SBOM for vulnerabilities, without pulling the image again"
grype -q "sbom:$SBOMS/kbx_orders_2.3.syft.json" -o json --file "$OUT/orders-vulns.json"
check "Grype finds CVE-2021-44228 from the SBOM alone" \
  jqt '[.matches[] | select(([.vulnerability.id] + [.relatedVulnerabilities[]?.id]) | index("CVE-2021-44228"))] | length > 0' "$OUT/orders-vulns.json"
check "and marks it as known exploited (CISA KEV)" \
  jqt '[.matches[] | select(.vulnerability.knownExploited != null)] | length > 0' "$OUT/orders-vulns.json"

step "6. Drift: what changed between python:3.8-slim and python:3.13-slim?"
diff_out="$(python3 "$HERE/sbom_diff.py" "$SBOMS/python_3.8-slim.syft.json" "$SBOMS/python_3.13-slim.syft.json" --show 8)"
grep -v '^CHANGES' <<<"$diff_out"
read -r _ added removed changed < <(grep '^CHANGES' <<<"$diff_out")
expect_ge "packages added, removed or upgraded between the two bases" "$((added + removed + changed))" 20

step "7. One SBOM, every format: convert Syft JSON to SPDX and CycloneDX"
syft convert "$SBOMS/kbx_orders_2.3.syft.json" \
  -o spdx-json="$OUT/orders.spdx.json" -o cyclonedx-json="$OUT/orders.cdx.json" 2>/dev/null
n_syft=$(jq '.artifacts | length' "$SBOMS/kbx_orders_2.3.syft.json")
n_spdx=$(jq '[.packages[] | select(.SPDXID | test("DocumentRoot") | not)] | length' "$OUT/orders.spdx.json")
n_cdx=$(jq '[.components[] | select(.type != "file")] | length' "$OUT/orders.cdx.json")
note "packages: syft-json $n_syft, spdx-json $n_spdx, cyclonedx-json $n_cdx (plus file entries)"
check "SPDX and CycloneDX carry the same packages as the Syft SBOM" \
  test "$n_spdx" -ge "$n_syft" -a "$n_cdx" -ge "$n_syft"

note "finished in $(( $(date +%s) - start ))s; SBOMs are in out/sboms/"
summary "Project 03 - Syft"
