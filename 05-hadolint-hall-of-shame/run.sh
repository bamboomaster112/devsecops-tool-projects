#!/usr/bin/env bash
# Project 05 - Hadolint: the Dockerfile hall of shame.
# Eleven tiny Dockerfiles, one real-world mistake each. Hadolint must catch every one,
# then one fixed Dockerfile must pass the team policy (hadolint.yaml) and build.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need hadolint docker jq
OUT="$(out_dir "$HERE")"
start=$(date +%s)

banner "Project 05 - Hadolint: the Dockerfile hall of shame" \
  "Eleven classic Dockerfile mistakes, why each one hurts, and the one-line fix."
fact "Hadolint is written in Haskell: it parses the Dockerfile into a syntax tree and runs"
fact "ShellCheck on the shell code inside every RUN instruction."

step "1. Lint every exhibit (each one must trigger the rule it was written for)"
total=0; caught=0
for f in "$HERE"/shame/*.Dockerfile; do
  name="$(basename "$f" .Dockerfile)"
  expect="$(sed -n 's/^# expect: //p' "$f")"
  why="$(sed -n '/^# why:/,/^[^#]/p' "$f" | grep '^#' | sed 's/^# why: //; s/^#      //' | tr '\n' ' ')"
  args=(--no-fail --format json)
  grep -q '^# needs-config' "$f" && args+=(--config "$HERE/hadolint.yaml")
  hadolint "${args[@]}" "$f" > "$OUT/$name.json"
  found="$(jq -r '[.[].code] | unique | join(",")' "$OUT/$name.json")"
  missing=""
  IFS=, read -ra want <<<"$expect"
  for code in "${want[@]}"; do
    total=$((total + 1))
    if grep -qw "$code" <<<"${found//,/ }"; then caught=$((caught + 1)); else missing+="$code "; fi
  done
  if [[ -z "$missing" ]]; then
    pass "$name -> $found"
  else
    fail "$name: expected $expect, got ${found:-nothing} (missing $missing)"
  fi
  printf '         %s%s%s\n' "$C_DIM" "$why" "$C_OFF"
  if [[ $name == 06-* ]]; then page; fi   # guided mode: split the eleven exhibits over two screens
done
expect_eq "rules caught across the hall of shame" "$caught/$total" "$total/$total"

step "2. Team policy as code: hadolint.yaml"
sed 's/^/    /' "$HERE/hadolint.yaml"

step "3. The fixed Dockerfile passes the policy"
if hadolint --config "$HERE/hadolint.yaml" --format tty "$HERE/fixed/Dockerfile" > "$OUT/fixed.txt"; then
  pass "fixed/Dockerfile: no findings at warning level or above"
else
  fail "fixed/Dockerfile still has findings:"; sed 's/^/      /' "$OUT/fixed.txt"
fi
[[ -s "$OUT/fixed.txt" ]] && { note "info and style notes (allowed by the policy):"; sed 's/^/      /' "$OUT/fixed.txt"; }

step "4. ...and it actually builds and runs as a non-root user"
if docker build -q -t kbx/hadolint-fixed:1.0 "$HERE/fixed" >/dev/null 2>"$OUT/build.log"; then
  pass "image builds"
  expect_eq "container user" "$(docker run --rm --entrypoint id kbx/hadolint-fixed:1.0 -un)" "app"
else
  fail "docker build failed (see out/build.log)"
fi

step "5. Reports for CI: SARIF for GitHub code scanning, checkstyle for Jenkins"
hadolint --no-fail --format sarif "$HERE"/shame/*.Dockerfile > "$OUT/hall-of-shame.sarif"
hadolint --no-fail --format checkstyle "$HERE"/shame/*.Dockerfile > "$OUT/hall-of-shame.checkstyle.xml"
results=$(jq '[.runs[].results[]] | length' "$OUT/hall-of-shame.sarif")
files=$(jq '[.runs[].results[].locations[0].physicalLocation.artifactLocation.uri] | unique | length' "$OUT/hall-of-shame.sarif")
note "$results findings across $files files (09 and 11 need hadolint.yaml, so they are linted without policy here)"
expect_ge "exhibits with at least one finding in the SARIF report" "$files" 9
note "upload out/hall-of-shame.sarif with github/codeql-action/upload-sarif to see them inline on PRs"

note "finished in $(( $(date +%s) - start ))s; reports are in out/"
summary "Project 05 - Hadolint"
