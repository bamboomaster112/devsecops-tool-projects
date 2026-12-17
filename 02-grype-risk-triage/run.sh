#!/usr/bin/env bash
# Project 02 - Grype: fix what attackers actually use.
# Scans a "legacy billing" image, ranks the findings by severity and by risk (EPSS + CISA KEV),
# gates on "known exploited and fixable", then proves the patched image passes the gate.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need grype docker python3 jq
OUT="$(out_dir "$HERE")"
TRIAGE="python3 $HERE/triage.py"
start=$(date +%s)

banner "Project 02 - Grype: fix what attackers actually use" \
  "Hundreds of findings, a handful that matter today. Rank by exploitation, not by severity alone."

fact "Only a small share of published CVEs (around 5 percent in the studies NIST cites) are ever seen exploited."
fact "CISA's KEV catalog (Nov 2021) lists the ones that are; EPSS estimates the odds for the rest."

build() {  # build <tag> <libs-file> <base-image>
  local tag="$1" libs="$2" base="$3" dir="$OUT/build-${1##*:}"
  mkdir -p "$dir/lib"
  grep -vE '^\s*(#|$)' "$libs" | awk '{print $1}' | while read -r coords; do
    IFS=: read -r _ artifact version <<<"$coords"
    python3 "$KBX_ROOT/lib/decoy_jar.py" "$dir/lib/$artifact-$version.jar" "$coords"
  done
  cp "$HERE/Dockerfile" "$dir/"
  docker build -q --build-arg BASE="$base" -t "$tag" "$dir" >/dev/null
}

step "Build the legacy image and the patched image"
note "kbx/billing:1.0 = python:3.8-slim + Log4j 2.14.1, Spring 5.3.17, Struts 2.5.10, Text 1.9, Jackson 2.9.8"
note "kbx/billing:1.1 = python:3.13-slim + the 2024 versions of the same libraries"
check "built kbx/billing:1.0" build kbx/billing:1.0 "$HERE/libs-1.0.txt" python:3.8-slim
check "built kbx/billing:1.1" build kbx/billing:1.1 "$HERE/libs-1.1.txt" python:3.13-slim
note "The jars are decoys: Maven metadata only, no code. Scanners identify libraries by that metadata."

step "Scan the legacy image (the first scan loads a ~1 GB database, give it a minute)"
grype kbx/billing:1.0 -q -o json --file "$OUT/billing-1.0.json"
export GRYPE_DB_AUTO_UPDATE=false   # the database is fresh now; skip the update check on later scans
$TRIAGE report "$OUT/billing-1.0.json" > "$OUT/report-1.0.txt"
sed "/Top 10 by Grype/,\$d" "$OUT/report-1.0.txt"   # severity view first
page                                                 # (guided mode: the list is long)
sed -n "/Top 10 by Grype/,\$p" "$OUT/report-1.0.txt"  # then the risk view
expect_ge "findings in the legacy image" "$($TRIAGE stat "$OUT/billing-1.0.json" matches)" 100
expect_ge "findings on the CISA KEV list" "$($TRIAGE stat "$OUT/billing-1.0.json" kev)" 3
check "Log4Shell (CVE-2021-44228) is found in the decoy jar" $TRIAGE has "$OUT/billing-1.0.json" CVE-2021-44228
check "the Equifax bug (CVE-2017-5638) is found too" $TRIAGE has "$OUT/billing-1.0.json" CVE-2017-5638
fact "Equifax: the Struts fix shipped on 7 March 2017; attackers got in through the unpatched portal in May."

step "Gate: block only what is known exploited AND fixable"
if $TRIAGE gate "$OUT/billing-1.0.json"; then
  fail "the legacy image should be blocked"
else
  pass "the legacy image is blocked, and the gate says exactly which upgrades unblock it"
fi

step "Scan the patched image"
grype kbx/billing:1.1 -q -o json --file "$OUT/billing-1.1.json"
$TRIAGE report "$OUT/billing-1.1.json" | head -3
before="$($TRIAGE stat "$OUT/billing-1.0.json" matches)"
after="$($TRIAGE stat "$OUT/billing-1.1.json" matches)"
expect_eq "known-exploited findings left after patching" "$($TRIAGE stat "$OUT/billing-1.1.json" kev)" "0"
if $TRIAGE gate "$OUT/billing-1.1.json" >/dev/null; then
  pass "the patched image passes the gate ($before -> $after findings)"
else
  fail "the patched image should pass the gate"
fi

step "Noise control: findings nobody can fix yet"
notfixed="$($TRIAGE stat "$OUT/billing-1.1.json" notfixed)"
note "$notfixed of $after findings in the patched image have no fix in the distribution yet."
note "Blocking on them stops every release and fixes nothing, so gate on fixable risk and track the rest."
grype kbx/billing:1.1 -q -o json -c "$HERE/grype-ignore.yaml" --file "$OUT/billing-1.1-ignored.json"
ignored=$(( after - $($TRIAGE stat "$OUT/billing-1.1-ignored.json" matches) ))
expect_ge "findings hidden by the 'wont-fix' ignore rule in grype-ignore.yaml" "$ignored" 1

note "finished in $(( $(date +%s) - start ))s; reports are in out/"
summary "Project 02 - Grype"
