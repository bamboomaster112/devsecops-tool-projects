#!/usr/bin/env bash
# Project 80 - Threagile: risk rules over a YAML model. The checkout from project 79, described in YAML.
# Threagile applies 40+ risk rules and writes risks, a PDF report and diagrams. Then the reviewed model:
# changes that remove risks at their source, and a recorded decision for every risk that is left.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq
OUT="$(out_dir "$HERE")"
IMG="threagile/threagile:0.9.1"
T0=$(date +%s)

analyze() {  # analyze <model file> <out dir>: risks.json, stats.json, report.pdf and diagrams
  rm -rf "$2"; mkdir -p "$2"; chmod 777 "$2"; cp "$1" "$2/threagile.yaml"
  docker run --rm --network none -v "$2:/app/work" "$IMG" -model /app/work/threagile.yaml -output /app/work \
    -generate-risks-json -generate-stats-json -generate-data-flow-diagram -generate-data-asset-diagram \
    -generate-report-pdf -generate-risks-excel=false -generate-tags-excel=false > "$2/threagile.log" 2>&1
}
by() { jq -r ".[] | .$2" "$1/risks.json" | sort | uniq -c | sort -rn | awk '{printf "%s %s, ", $1, $2}' | sed 's/, $//'; }

banner "Project 80 - Threagile: risk rules over a YAML model" \
       "The project 79 checkout as YAML: risks, a PDF report and diagrams, then a reviewed model with every risk decided."
fact "Threagile (2020) models assets, data, links and trust boundaries in YAML and runs 40+ risk rules over them."
fact "Its risk_tracking section records a status for each risk (mitigated, accepted, false-positive...), so decisions live with the model."

step "0. The model"
docker image inspect "$IMG" >/dev/null 2>&1 || quiet docker pull "$IMG"
note "Threagile $(docker run --rm "$IMG" -version 2>&1 | grep -oE 'Version: [0-9.]+' | head -1 | cut -d' ' -f2) in a container with no network; model.yaml, $(wc -l < "$HERE/model.yaml") lines:"
note "  $(grep -c '^    id:' "$HERE/model.yaml") ids: 3 data assets (card number, order, session), 6 technical assets, 3 trust boundaries"
check "model.yaml is the input" test -s "$HERE/model.yaml"

step "1. Today's system"
analyze "$HERE/model.yaml" "$OUT/as-is"
N1=$(jq length "$OUT/as-is/risks.json")
note "$N1 risks. Severity: $(by "$OUT/as-is" severity). Status: $(by "$OUT/as-is" risk_status)."
note "By rule:"
jq -r '.[] | "\(.severity)\t\(.category)"' "$OUT/as-is/risks.json" | sort | uniq -c | sort -k2,2 -k1,1rn |
  awk -F'\t' '{split($1, a, " "); printf "    %3s  %-9s %s\n", a[1], a[2], $2}' | head -22
note "Written: risks.json, stats.json, report.pdf ($(du -h "$OUT/as-is/report.pdf" 2>/dev/null | cut -f1)), data-flow-diagram.png, data-asset-diagram.png"
check "the PDF report and the data flow diagram were written" test -s "$OUT/as-is/report.pdf" -a -s "$OUT/as-is/data-flow-diagram.png"

step "2. The review"
note "model-fixed.yaml changes the system where the risk starts (lines marked REVIEW):"
grep -n 'REVIEW' "$HERE/model-fixed.yaml" | grep -v '^[0-9]*:#' | sed 's/^\([0-9]*\):.*REVIEW: */      line \1: /; s/"$//' | cut -c1-110
note "and decides the rest in risk_tracking: $(grep -cE '^  [a-z-]+@' "$HERE/model-fixed.yaml") entries, each with status, justification, ticket, date and reviewer."

step "3. The reviewed system"
analyze "$HERE/model-fixed.yaml" "$OUT/fixed"
N2=$(jq length "$OUT/fixed/risks.json")
note "$N2 risks. Status: $(by "$OUT/fixed" risk_status)."
GONE=$(comm -23 <(jq -r '.[].category' "$OUT/as-is/risks.json" | sort -u) <(jq -r '.[].category' "$OUT/fixed/risks.json" | sort -u))
note "Rules that no longer fire, because the model changed:"
printf '%s\n' "$GONE" | sed 's/^/      /'
note "Still found, with the decision recorded for them (one per rule):"
jq -r '.[] | "\(.risk_status)\t\(.category)"' "$OUT/fixed/risks.json" | sort -u | awk -F'\t' '{printf "      %-15s %s\n", $1, $2}'
expect_eq "unchecked risks in today's model" "$(jq '[.[] | select(.risk_status == "unchecked")] | length' "$OUT/as-is/risks.json")" "$N1"
expect_eq "unchecked risks after the review" "$(jq '[.[] | select(.risk_status == "unchecked")] | length' "$OUT/fixed/risks.json")" 0
for rule in unencrypted-communication missing-authentication missing-vault; do
  check "$rule no longer fires" bash -c "printf '%s\n' \"\$1\" | grep -qx '$rule'" _ "$GONE"
done

note "finished in $(( $(date +%s) - T0 ))s; both reports, diagrams and risk lists are in out/as-is and out/fixed"
summary "Project 80 - Threagile"
