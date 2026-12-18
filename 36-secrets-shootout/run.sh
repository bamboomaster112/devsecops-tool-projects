#!/usr/bin/env bash
# Project 36 - Secrets scanner shootout: Gitleaks, TruffleHog, detect-secrets, Semgrep and Kingfisher
# on the same 21 cases, 13 real-looking secrets and 8 decoys. All values are generated at run time.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq python3 openssl trufflehog semgrep kingfisher
OUT="$(out_dir "$HERE")"
# The zoo lives outside the Git repository, so no scanner skips it because out/ is in .gitignore.
ZOO="$(mktemp -d /tmp/kbx-lab36.XXXXXX)"
trap 'rm -rf "$ZOO"' EXIT
GITLEAKS_IMAGE="zricethezav/gitleaks:v8.30.1"
DS_IMAGE="kbx-detect-secrets:1.5.0"
HITS="$OUT/hits.tsv"
T0=$(date +%s)

case_of() { sed -E "s#^($ZOO|/zoo)/##; s#^\./##; s#/.*##"; }   # a path -> its case id (c01, d07, ...)
timed() { local s; s=$(date +%s); "$@"; echo $(( $(date +%s) - s )) > "$OUT/.t"; }

banner "Project 36 - Secrets scanner shootout" \
       "Five scanners, one zoo of 13 real-looking secrets and 8 decoys: what each finds, misses and wrongly flags."
fact "Kingfisher is MongoDB's Rust scanner, open-sourced in June 2025. Gitleaks, TruffleHog and detect-secrets date from 2016 to 2018."
fact "Most secret scanners are a set of regexes plus an entropy check; the difference is in which formats they know and what they filter out."

step "0. The zoo"
python3 "$HERE/make_zoo.py" "$ZOO" | sed 's#/tmp/kbx-lab36\.[A-Za-z0-9]*#the zoo#; s/^/    /'
grep -v '^#' "$HERE/cases.tsv" | awk -F'\t' '{printf "    %s  %-5s %-24s %s\n", $1, $2, $3, $4}'
note "Each case is in its own folder, so a finding counts for a case when its file is in that folder."
docker image inspect "$DS_IMAGE" >/dev/null 2>&1 || \
  quiet docker build -t "$DS_IMAGE" -f "$HERE/../34-detect-secrets-baseline/detect-secrets.Dockerfile" "$HERE/../34-detect-secrets-baseline"
docker image inspect "$GITLEAKS_IMAGE" >/dev/null 2>&1 || quiet docker pull "$GITLEAKS_IMAGE"
expect_eq "cases in the zoo" "$(find "$ZOO" -type f | wc -l)" 21

step "1. Run the five scanners"
: > "$HITS"
timed docker run --rm -v "$ZOO:/zoo:ro" -v "$OUT:/out" -u "$(id -u):$(id -g)" "$GITLEAKS_IMAGE" \
  dir /zoo --no-banner --report-format json --report-path /out/gitleaks.json >/dev/null 2>&1
note "gitleaks dir                               $(jq length "$OUT/gitleaks.json") findings   $(cat "$OUT/.t")s"
jq -r '.[] | "\(.File) \(.RuleID)"' "$OUT/gitleaks.json" | while read -r f r; do echo "$(echo "$f" | case_of) gitleaks $r"; done >> "$HITS"

timed trufflehog filesystem "$ZOO" --no-verification --no-update --json 2>/dev/null > "$OUT/trufflehog.json"
note "trufflehog filesystem --no-verification    $(jq -s length "$OUT/trufflehog.json") findings   $(cat "$OUT/.t")s"
jq -r '"\(.SourceMetadata.Data.Filesystem.file) \(.DetectorName)"' "$OUT/trufflehog.json" | while read -r f r; do echo "$(echo "$f" | case_of) trufflehog $r"; done >> "$HITS"

timed docker run --rm -v "$ZOO:/zoo:ro" -w /zoo -u "$(id -u):$(id -g)" -e HOME=/tmp "$DS_IMAGE" \
  detect-secrets scan --all-files --no-verify . > "$OUT/detect-secrets.json" 2>/dev/null
note "detect-secrets scan --no-verify             $(jq '[.results[][]] | length' "$OUT/detect-secrets.json") findings   $(cat "$OUT/.t")s"
jq -r '.results | to_entries[] | .key as $f | .value[] | "\($f) \(.type | gsub(" "; "-"))"' "$OUT/detect-secrets.json" | while read -r f r; do echo "$(echo "$f" | case_of) detect-secrets $r"; done >> "$HITS"

(cd "$ZOO" && timed semgrep scan --config p/secrets --json --metrics off --disable-version-check --quiet . > "$OUT/semgrep.json" 2>/dev/null)
note "semgrep --config p/secrets                 $(jq '.results | length' "$OUT/semgrep.json") findings   $(cat "$OUT/.t")s  (rules from the Semgrep registry)"
jq -r '.results[] | "\(.path) \(.check_id | split(".") | last)"' "$OUT/semgrep.json" | while read -r f r; do echo "$(echo "$f" | case_of) semgrep $r"; done >> "$HITS"

timed kingfisher scan "$ZOO" --no-validate --no-update-check --format json -o "$OUT/kingfisher.json" >/dev/null 2>&1
note "kingfisher scan --no-validate              $(jq '.findings | length' "$OUT/kingfisher.json") findings   $(cat "$OUT/.t")s"
jq -r '.findings[] | "\(.finding.path) \(.rule.id)"' "$OUT/kingfisher.json" | while read -r f r; do echo "$(echo "$f" | case_of) kingfisher $r"; done >> "$HITS"
note "Validation is off for TruffleHog, Kingfisher and detect-secrets, so every tool is scored on detection alone."
check "all five scanners wrote results" bash -c "for t in gitleaks trufflehog detect-secrets semgrep kingfisher; do grep -q \" \$t \" '$HITS' || exit 1; done"

step "2. The scorecard"
python3 "$HERE/score.py" "$HERE/cases.tsv" "$HITS" "$OUT/score.json"
S="$OUT/score.json"
expect_eq "gitleaks: found, flagged" "$(jq -r '"\(.caught.gitleaks),\(.false.gitleaks)"' "$S")" "11,1"
expect_eq "trufflehog: found, flagged" "$(jq -r '"\(.caught.trufflehog),\(.false.trufflehog)"' "$S")" "10,1"
expect_eq "detect-secrets: found, flagged" "$(jq -r '"\(.caught["detect-secrets"]),\(.false["detect-secrets"])"' "$S")" "11,4"
expect_eq "kingfisher: found, flagged" "$(jq -r '"\(.caught.kingfisher),\(.false.kingfisher)"' "$S")" "11,1"
expect_ge "semgrep (registry rules can change): found" "$(jq '.caught.semgrep' "$S")" 4

step "3. How they found the hard ones"
for c in c07 c11 c12 c13; do
  note "$c  $(grep -P "^$c\t" "$HERE/cases.tsv" | cut -f4)"
  awk -v c="$c" '$1 == c {r[$2] = r[$2] (r[$2] ? ", " : "") $3} END {for (t in r) printf "        %-15s %s\n", t, r[t]}' "$HITS" | sort
done
note "c11: Gitleaks, TruffleHog and Kingfisher decode base64 and name the GitHub token inside; detect-secrets only sees entropy."
note "c13: only detect-secrets reports it, as an anonymous high-entropy string; nobody recognises it as a GitHub token."
note "d07: four scanners flag the made-up token in the test. Only a validation call (project 33) tells it is not live."
note "semgrep: p/secrets is the free registry ruleset, with few formats and no false alarms here. Semgrep Secrets is a paid product."
check "c13 is found by detect-secrets alone" jqt '.unique.c13 == "detect-secrets"' "$S"
check "the four pattern scanners all flag d07" jqt '[.false_cases[] | index("d07")] | map(select(. != null)) | length == 4' "$S"

step "4. Which pair to run"
jq -r '.best_pairs[] | "    \(.pair): \(.found) of 13 found, decoys flagged: \(.false)"' "$S"
note "No single scanner finds all 13. Together they find $(jq .union "$S") of 13."
note "A practical split: a fast pattern scanner (Gitleaks) at commit time, a verifying one (TruffleHog or Kingfisher) in CI,"
note "and an entropy scanner (detect-secrets) with a baseline for the formats nobody has a rule for."
check "no single scanner finds every real secret" jqt '[.caught[]] | max < 13' "$S"
expect_eq "real secrets found by at least one scanner" "$(jq .union "$S")" 13

note "finished in $(( $(date +%s) - T0 ))s; each scanner's JSON report, hits.tsv and score.json are in out/"
summary "Project 36 - Secrets scanner shootout"
