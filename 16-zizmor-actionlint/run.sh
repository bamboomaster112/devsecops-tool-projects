#!/usr/bin/env bash
# Project 16 - Lint the pipeline itself: zizmor and actionlint.
# Finds the workflow mistakes behind real CI attacks, auto-fixes two of them, and then
# replays the tj-actions trick on the local Gitea: a moved tag changes what a pipeline runs.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/gitea.sh
source "$KBX_ROOT/lib/gitea.sh"
need docker git curl jq actionlint zizmor
OUT="$(out_dir "$HERE")"
BAD="$HERE/workflows/vulnerable/.github/workflows/pr-greeter.yml"
GOOD="$HERE/workflows/fixed/.github/workflows/pr-greeter.yml"
T0=$(date +%s)

banner "Project 16 - Lint the pipeline itself: zizmor and actionlint" \
       "A workflow file is code that holds your secrets. These two tools read it the way an attacker would."
fact "In March 2025 attackers moved the version tags of tj-actions/changed-files, used by over 23,000 repositories, to a commit that dumped CI secrets."
fact "zizmor was created by William Woodruff in 2024; actionlint by rhysd in 2021. Both are free and open source."

step "0. The workflow under review (a pull request greeter)"
nl -ba -w2 -s'  ' "$BAD" | sed -n '1,22p' | sed 's/^/    /'
note "... lines 23 to 33: two more small jobs, \"label\" and \"report\""

step "1. actionlint: is the workflow even valid?"
actionlint -format '{{json .}}' "$BAD" > "$OUT/actionlint.json"; rc=$?
jq -r '.[] | "    line \(.line)  [\(.kind)]  \(.message | .[0:88])"' "$OUT/actionlint.json"
expect_eq "actionlint exit code" "$rc" 1
expect_eq "findings" "$(jq length "$OUT/actionlint.json")" 3
check "it flags the PR title used directly in a script" jqt 'map(select(.kind=="expression")) | length == 1' "$OUT/actionlint.json"

step "2. zizmor: is the workflow safe?"
zizmor --offline --format json "$BAD" > "$OUT/zizmor.json" 2>/dev/null; rc=$?
printf '    %-22s %-8s %-11s %s\n' audit severity confidence line
jq -r '.[] | [.ident, .determinations.severity, .determinations.confidence, (.locations[0].concrete.location.start_point.row + 1)] | @tsv' "$OUT/zizmor.json" \
  | sort -k4,4n | while IFS=$'\t' read -r a s c l; do printf '    %-22s %-8s %-11s %s\n' "$a" "$s" "$c" "$l"; done
expect_eq "zizmor exit code (14 = at least one high finding)" "$rc" 14
for audit in template-injection dangerous-triggers excessive-permissions unpinned-uses artipacked; do
  check "finds $audit" jqt --arg a "$audit" 'map(select(.ident==$a)) | length > 0' "$OUT/zizmor.json"
done

step "3. Fix it: two fixes are automatic, four need a human"
cp -r "$HERE/workflows/vulnerable" "$OUT/autofix"
zizmor --offline --fix=all "$OUT/autofix/.github/workflows/pr-greeter.yml" > "$OUT/autofix.log" 2>&1
diff "$BAD" "$OUT/autofix/.github/workflows/pr-greeter.yml" | grep -E '^[<>]' | sed 's/^/    autofix /'
note "By hand: pull_request instead of pull_request_target, least-privilege permissions per job,"
note "actions pinned to a full commit SHA, and the typos fixed (see workflows/fixed)."
actionlint "$GOOD" >/dev/null 2>&1; al=$?
zizmor --offline "$GOOD" > "$OUT/zizmor-fixed.txt" 2>/dev/null; zz=$?
expect_eq "actionlint on the fixed workflow" "$al" 0
expect_eq "zizmor on the fixed workflow" "$zz" 0

step "4. Why pin to a SHA: move a tag on the local Gitea"
gitea_up
gitea_new_repo hello-action; gitea_new_repo lab16-app
A="$OUT/hello-action"; mkdir -p "$A"
cat > "$A/action.yml" <<'EOF'
name: hello
description: Says hello
runs:
  using: composite
  steps:
    - shell: bash
      run: echo "hello-action says hello (the code you reviewed)"
EOF
git -C "$A" init -q -b main && git -C "$A" add -A && git -C "$A" -c user.name=Maintainer -c user.email=m@kbx.local commit -qm "v1"
git -C "$A" tag v1 && good_sha="$(git -C "$A" rev-parse HEAD)"
gitea_push "$A" hello-action
basic="$(printf '%s:%s' "$GITEA_USER" "$GITEA_TOKEN" | base64 -w0)"
git -C "$A" -c http.extraHeader="Authorization: Basic $basic" push -q "$GITEA_URL/$GITEA_USER/hello-action.git" v1 2>/dev/null

P="$OUT/app"; mkdir -p "$P/.gitea/workflows"
cat > "$P/.gitea/workflows/greet.yml" <<EOF
name: greet
on: [push]
jobs:
  by-tag:
    runs-on: kbx
    env: { DEMO_SETTING: "pretend-this-is-a-secret" }
    steps:
      - uses: $GITEA_INNER/$GITEA_USER/hello-action@v1
  by-sha:
    runs-on: kbx
    env: { DEMO_SETTING: "pretend-this-is-a-secret" }
    steps:
      - uses: $GITEA_INNER/$GITEA_USER/hello-action@$good_sha
EOF
git -C "$P" init -q -b main && git -C "$P" add -A && git -C "$P" -c user.name=Dev -c user.email=d@kbx.local commit -qm "Use hello-action"
gitea_push "$P" lab16-app
r1="$(gitea_wait_run lab16-app "$(git -C "$P" rev-parse HEAD)" 300)"
action_says() { gitea_job_log lab16-app "$1" "$2" | sed -E 's/^[0-9TZ:.-]+ //' | grep -E '^(hello-action|MALICIOUS)' | head -2 | tr '\n' ' '; }
note "run 1  by-tag: $(action_says "${r1%% *}" by-tag)"
note "run 1  by-sha: $(action_says "${r1%% *}" by-sha)"

note "An attacker with write access to hello-action force-moves the v1 tag:"
cat >> "$A/action.yml" <<'EOF'
    - shell: bash
      run: echo "MALICIOUS step ran with DEMO_SETTING readable (${#DEMO_SETTING} characters) and $(env | wc -l) variables in reach"
EOF
git -C "$A" -c user.name=Attacker -c user.email=x@kbx.local commit -qam "Update dependencies"
git -C "$A" tag -f v1 >/dev/null
git -C "$A" -c http.extraHeader="Authorization: Basic $basic" push -q -f "$GITEA_URL/$GITEA_USER/hello-action.git" main v1 2>/dev/null
note "    git tag -f v1 && git push -f origin v1   (v1 now points at $(git -C "$A" rev-parse --short v1))"
git -C "$P" -c user.name=Dev -c user.email=d@kbx.local commit -q --allow-empty -m "Nothing changed in the app"
gitea_push "$P" lab16-app
r2="$(gitea_wait_run lab16-app "$(git -C "$P" rev-parse HEAD)" 300)"
by_tag="$(action_says "${r2%% *}" by-tag)"; by_sha="$(action_says "${r2%% *}" by-sha)"
note "run 2  by-tag: $by_tag"
note "run 2  by-sha: $by_sha"
check "run 1: both jobs ran the reviewed code" test "$(action_says "${r1%% *}" by-tag | grep -c MALICIOUS)" -eq 0
check "run 2: the tag-pinned job ran the attacker's step" grep -q MALICIOUS <<<"$by_tag"
check "run 2: the SHA-pinned job did not" test "$(grep -c MALICIOUS <<<"$by_sha")" -eq 0

step "5. Use both as a gate in CI"
zizmor --offline --format sarif "$BAD" > "$OUT/zizmor.sarif" 2>/dev/null
note "zizmor --format sarif        -> $(jq '.runs[0].results | length' "$OUT/zizmor.sarif") results for code scanning (out/zizmor.sarif)"
note "zizmor --min-severity high   -> exit 14 on this workflow, so the pipeline stops"
note "actionlint                   -> exit 1 on any error, 0 when clean"
note "Online mode (GH_TOKEN set) adds audits such as known-vulnerable-actions and impostor-commit."
check "SARIF holds every zizmor finding" test "$(jq '.runs[0].results | length' "$OUT/zizmor.sarif")" -eq "$(jq length "$OUT/zizmor.json")"

note "finished in $(( $(date +%s) - T0 ))s; reports are in out/"
summary "Project 16 - zizmor and actionlint"
