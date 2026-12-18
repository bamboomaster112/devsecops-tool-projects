#!/usr/bin/env bash
# Project 13 - Gitea Actions: your own GitHub on the box.
# Starts Gitea and a Gitea Actions runner, pushes a small app with a two-job pipeline,
# then shows the pipeline blocking a leaked token, and why deleting the file is not a fix.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/gitea.sh
source "$KBX_ROOT/lib/gitea.sh"
need docker git curl jq python3
OUT="$(out_dir "$HERE")"
REPO=lab13-demo
WORK="$OUT/work"
T0=$(date +%s)

banner "Project 13 - Gitea Actions: your own GitHub on the box" \
       "A Git server and a CI runner in two containers, and a pipeline that stops a leaked token."
fact "Gitea began in 2016 as a community fork of Gogs. Version 28.0 (September 2026) dropped the old \"1.\" prefix."
fact "Gitea Actions arrived in 1.19 (March 2023): GitHub-style workflows, run by act_runner, built on a fork of act."

commit() { git -C "$WORK" -c user.name="Asha Dev" -c user.email=asha@kbx.local commit -qm "$1"; }
declare -a RUNS=()
N=0
push_and_wait() {  # push_and_wait <label>  -> sets RUN_ID and RUN_RESULT, records a row for step 6
  local sha line t
  sha="$(git -C "$WORK" rev-parse HEAD)"; t=$(date +%s)
  gitea_push "$WORK" "$REPO"
  line="$(gitea_wait_run "$REPO" "$sha" 300)"
  RUN_ID="${line%% *}"; RUN_RESULT="${line##* }"
  local jobs; jobs="$(gitea_jobs "$REPO" "$RUN_ID" 2>/dev/null)"
  SCAN="$(awk '$1=="secret-scan"{print $2}' <<<"$jobs")"
  TEST="$(awk '$1=="test"{print $2}' <<<"$jobs")"
  note "run $((N + 1)) for $(git -C "$WORK" log -1 --format=%h) \"$1\": secret-scan=$SCAN, test=$TEST -> $RUN_RESULT ($(( $(date +%s) - t ))s)"
  N=$((N + 1)); RUNS+=("$N|$1|$SCAN|$TEST|$RUN_RESULT")
}

step "0. Start Gitea and its runner (both stay on this box)"
gitea_up
version="$(curl -s "$GITEA_URL/api/v1/version" | jq -r .version)"
runner="$(gitea_api /admin/actions/runners | jq -r '.runners[] | select(.status=="online") | "\(.name) is \(.status), label \([.labels[].name] | join(","))"' | head -1)"
note "Gitea $version at $GITEA_URL (bound to 127.0.0.1, not reachable from outside)"
note "Runner: ${runner:-none} (act_runner ${RUNNER_IMAGE##*:}, jobs run in the $KBX_CI_IMAGE image)"
check "Gitea health check passes" quiet curl -sf "$GITEA_URL/api/healthz"
check "the runner is online" test -n "$runner"
check "the API token works" quiet gitea_api /user

step "1. The pipeline: a secret scan of every commit, then the tests"
sed 's/^/    /' "$HERE/app/.gitea/workflows/ci.yml"
note "actions/checkout is pinned to a full commit SHA: a moved tag cannot change what runs (project 16)."

step "2. First push: both jobs pass"
gitea_new_repo "$REPO"
mkdir -p "$WORK" && cp -r "$HERE/app/." "$WORK/"
git -C "$WORK" init -q -b main && git -C "$WORK" add -A && commit "Add greeting app and CI"
push_and_wait "Add greeting app and CI"
expect_eq "run result" "$RUN_RESULT" success

step "3. A deploy token gets committed"
mkdir -p "$WORK/config"
printf 'DEPLOY_HOST=deploy.kbx.local\nGITHUB_TOKEN=ghp_%s\n' "$(rand_alnum 36)" > "$WORK/config/deploy.env"
git -C "$WORK" add -A && commit "Add deploy settings"
push_and_wait "Add deploy settings"
gitea_job_log "$REPO" "$RUN_ID" secret-scan > "$OUT/secret-scan-run$RUN_ID.log"
sed -E 's/^[0-9TZ:.-]+ //; s/\x1b\[[0-9;]*m//g' "$OUT/secret-scan-run$RUN_ID.log" \
  | grep -E '^(Secret|RuleID|File|Line|Commit|Fingerprint):' | sed 's/^/    /'
expect_eq "run result" "$RUN_RESULT" failure
expect_eq "secret-scan job" "$SCAN" failure
expect_eq "test job never ran" "$TEST" skipped

step "4. Delete the file and push again"
git -C "$WORK" rm -q config/deploy.env && commit "Remove deploy settings"
push_and_wait "Remove deploy settings"
leak_commit="$(git -C "$WORK" log --diff-filter=A --format=%h -1 -- config/deploy.env)"
note "The file is gone from main, but commit $leak_commit still holds the token for anyone who clones."
expect_eq "run result is still" "$RUN_RESULT" failure

step "5. The real fix: revoke the token, then record the finding"
note "Revoke first. (This token was fake, so there was nothing to revoke here.)"
fingerprints="$(sed -E 's/^[0-9TZ:.-]+ //; s/\x1b\[[0-9;]*m//g' "$OUT"/secret-scan-run*.log | awk '/^Fingerprint:/{print $2}' | sort -u)"
{
  echo "# Revoked on $(date +%F). Ticket SEC-201. The token in config/deploy.env no longer works."
  printf '%s\n' "$fingerprints"
} > "$WORK/.gitleaksignore"
sed 's/^/    /' "$WORK/.gitleaksignore"
git -C "$WORK" add .gitleaksignore && commit "Record revoked token (SEC-201)"
push_and_wait "Record revoked token (SEC-201)"
expect_eq "run result" "$RUN_RESULT" success
expect_eq "test job ran again" "$TEST" success

step "6. The four runs"
printf '    %-4s %-32s %-12s %-9s %s\n' run commit secret-scan test result
for row in "${RUNS[@]}"; do
  IFS='|' read -r id msg s t r <<<"$row"
  printf '    %-4s %-32s %-12s %-9s %s\n' "$id" "$msg" "$s" "$t" "$r"
done
note "Gitea and the runner keep running for the next labs. Stop them with: docker rm -f kbx-runner kbx-gitea"
note "finished in $(( $(date +%s) - T0 ))s; job logs are in out/"
summary "Project 13 - Gitea Actions"
