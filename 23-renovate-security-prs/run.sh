#!/usr/bin/env bash
# Project 23 - Renovate on Gitea: from a vulnerable dependency to a merged, tested pull request.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/gitea.sh
source "$KBX_ROOT/lib/gitea.sh"
need docker git curl jq
OUT="$(out_dir "$HERE")"
REPO=lab23-notify
WORK="$OUT/work"
RENOVATE_IMAGE="kbx-renovate:45.41.3"   # renovate/renovate:45.41.3 plus npm, see renovate.Dockerfile
T0=$(date +%s)

commit() { git -C "$WORK" -c user.name="Asha Dev" -c user.email=asha@kbx.local commit -qm "$1"; }
# renovate <n>: one Renovate run against the repository; JSON log in out/renovate-<n>.log
renovate() {
  local net=(--network "$KBX_NET") endpoint="$GITEA_INNER/api/v1"
  # If KBX_DOCKER_EXTRA puts containers on the host network, reach Gitea through its published port
  [[ " ${KBX_DOCKER_EXTRA_ARGS[*]} " == *" --network "* ]] && net=(--add-host kbx-gitea:127.0.0.1)
  RENOVATE_TOKEN="$GITEA_TOKEN" docker run --rm "${net[@]}" "${KBX_DOCKER_EXTRA_ARGS[@]}" \
    -e RENOVATE_TOKEN -e RENOVATE_PLATFORM=gitea -e RENOVATE_ENDPOINT="$endpoint" \
    -e RENOVATE_REPOSITORIES="$GITEA_USER/$REPO" -e RENOVATE_GIT_AUTHOR="Renovate Bot <renovate@kbx.local>" \
    -e RENOVATE_ONBOARDING=false -e RENOVATE_REQUIRE_CONFIG=required -e LOG_LEVEL=info -e LOG_FORMAT=json \
    "$RENOVATE_IMAGE" > "$OUT/renovate-$1.log" 2>&1
}
open_prs() { gitea_api "/repos/$GITEA_USER/$REPO/pulls?state=open&limit=50" | jq -c '[.[] | {n: .number, title, branch: .head.ref, sha: .head.sha, labels: [.labels[].name], mergeable}]'; }
show_prs() { open_prs | jq -r '.[] | "    #\(.n)  \(.title)\n         branch \(.branch), labels: \(.labels | join(",") // "-")"'; }
ci_of() {  # ci_of <sha> -> "<run id> <conclusion>"
  gitea_wait_run "$REPO" "$1" 420
}

banner "Project 23 - Renovate on Gitea: from vulnerable dependency to merged pull request" \
       "A bot finds the vulnerable dependency, opens the fix, and the pipeline proves it before anyone merges."
fact "Renovate was started by Rhys Arkins in 2017 and runs on GitHub, GitLab, Bitbucket, Azure DevOps, Gitea and Forgejo."
fact "Its preset security:only-security-updates turns off routine updates and keeps only fixes for known vulnerabilities (OSV data)."

step "0. A service with two vulnerable dependencies, and a pipeline that says so"
gitea_up
gitea_new_repo "$REPO"
gitea_api "/repos/$GITEA_USER/$REPO/labels" -X POST -d '{"name":"security","color":"#d93f0b"}' >/dev/null
mkdir -p "$WORK" && cp -r "$HERE/app/." "$WORK/"
git -C "$WORK" init -q -b main && git -C "$WORK" add -A && commit "Notification service with CI and Renovate config"
note "package.json: $(jq -r '.dependencies | to_entries | map("\(.key) \(.value)") | join(", ")' "$WORK/package.json")"
note "pipeline (.gitea/workflows/ci.yml): npm ci -> npm audit --audit-level=high -> npm test"
gitea_push "$WORK" "$REPO"
read -r run res < <(ci_of "$(git -C "$WORK" rev-parse HEAD)")
gitea_job_log "$REPO" "$run" audit-and-test 2>/dev/null | grep -E 'Severity|^.{0,40}[0-9]+ high severity|fix available' | sed -E 's/^[^ ]+ //' | head -6 | sed 's/^/    | /'
note "main: pipeline run $run -> $res"
expect_eq "pipeline on main before the fix" "$res" failure

step "1. Tell Renovate what to do: security fixes only"
jq . "$WORK/renovate.json" | sed 's/^/    /'
note "Renovate runs as a container with an API token for the kbx user; nothing is installed on the box."
docker image inspect "$RENOVATE_IMAGE" >/dev/null 2>&1 || { note "building $RENOVATE_IMAGE (pulls about 2 GB, once)"; quiet docker build -t "$RENOVATE_IMAGE" -f "$HERE/renovate.Dockerfile" "$HERE"; }
note "$RENOVATE_IMAGE = renovate/renovate:45.41.3 plus npm, so it can update package-lock.json without a GitHub token"
check "renovate.json is valid JSON and extends the security preset" jqt '.extends | index("security:only-security-updates")' "$WORK/renovate.json"

step "2. Run Renovate: it reads OSV data and opens pull requests"
t=$(date +%s); renovate 1; rc=$?
note "Renovate run 1: exit $rc, $(( $(date +%s) - t ))s"
jq -r 'select(.msg == "Vulnerability fixes" or (.msg // "" | test("vulnerab"; "i"))) | .msg' "$OUT/renovate-1.log" 2>/dev/null | sort | uniq -c | head -3 | sed 's/^/    log: /'
show_prs
prs=$(open_prs | jq length)
expect_eq "Renovate exit code" "$rc" 0
expect_eq "security pull requests opened" "$prs" 2
expect_eq "every pull request is labelled security and marked [SECURITY]" "$(open_prs | jq '(length > 0) and all(.[]; (.labels | index("security")) and (.title | test("SECURITY")))')" true

step "3. The pipeline runs on each Renovate branch"
: > "$OUT/pr-results.txt"
open_prs | jq -r '.[] | "\(.n) \(.sha) \(.title)"' | while read -r n sha title; do
  read -r run res < <(ci_of "$sha")
  printf '    #%s %-52s pipeline %s -> %s\n' "$n" "$(cut -c1-52 <<<"$title")" "$run" "$res"
  echo "$res" >> "$OUT/pr-results.txt"
done
first=$(open_prs | jq '.[0].n')
note "#$first changes: $(gitea_api "/repos/$GITEA_USER/$REPO/pulls/$first/files" | jq -r '[.[] | "\(.filename) (+\(.additions) -\(.deletions))"] | join(", ")')"
note "Each branch fixes one package, but npm audit checks the whole tree, so the other package still fails it."
note "The gate is right: neither pull request alone makes main safe."
expect_eq "pipelines that pass on a single-package branch" "$(grep -c '^success$' "$OUT/pr-results.txt")" 0
files=$(gitea_api "/repos/$GITEA_USER/$REPO/pulls/$first/files" | jq -r '[.[].filename] | join(" ")')
check "Renovate updated package-lock.json, not just package.json" grep -qw package-lock.json <<<"$files"

step "4. Group the security fixes into one pull request"
jq '.vulnerabilityAlerts.groupName = "security fixes"' "$HERE/app/renovate.json" > "$WORK/renovate.json"
git -C "$WORK" add renovate.json && commit "Renovate: group security fixes"
gitea_push "$WORK" "$REPO"
note 'renovate.json: "vulnerabilityAlerts": { "labels": ["security"], "groupName": "security fixes" }'
t=$(date +%s); renovate 2; rc=$?
note "Renovate run 2: exit $rc, $(( $(date +%s) - t ))s"
note "closed by Renovate: $(gitea_api "/repos/$GITEA_USER/$REPO/pulls?state=closed&limit=50" | jq -r '[.[] | "#\(.number)"] | join(", ")') (replaced by the group)"
show_prs
sha=$(open_prs | jq -r '.[0].sha')
read -r run res < <(ci_of "$sha")
note "pipeline on the grouped branch: run $run -> $res"
expect_eq "open pull requests after grouping" "$(open_prs | jq length)" 1
expect_eq "pipeline on the grouped pull request" "$res" success

step "5. Merge, and let main prove it"
n=$(open_prs | jq '.[0].n')
gitea_api "/repos/$GITEA_USER/$REPO/pulls/$n/merge" -X POST -d '{"Do":"merge","delete_branch_after_merge":true}' >/dev/null; mrc=$?
main_sha=$(gitea_api "/repos/$GITEA_USER/$REPO/branches/main" | jq -r .commit.id)
read -r run res < <(ci_of "$main_sha")
note "merged #$n; main now has $(gitea_api "/repos/$GITEA_USER/$REPO/raw/package.json" | jq -r '.dependencies | to_entries | map("\(.key) \(.value)") | join(", ")')"
note "main: pipeline run $run -> $res"
renovate 3; rc=$?
note "Renovate run 3: exit $rc, open pull requests: $(open_prs | jq length), nothing left to fix"
expect_eq "merge" "$mrc" 0
expect_eq "pipeline on main after the merge" "$res" success
expect_eq "open pull requests after the last run" "$(open_prs | jq length)" 0

note "Gitea keeps running at $GITEA_URL (user $GITEA_USER, password in ~/.kbx/gitea.env)."
note "finished in $(( $(date +%s) - T0 ))s; Renovate logs are in out/"
summary "Project 23 - Renovate"
