#!/usr/bin/env bash
# Project 14 - act: run GitHub Actions workflows on the box.
# Runs one workflow file for the push and pull_request events without pushing anything,
# fixes a failing job in a fast local loop, and shows two act defaults worth changing.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker git act jq
OUT="$(out_dir "$HERE")"
WORK="$OUT/work"
T0=$(date +%s)
ensure_ci_image

# -P maps the workflow's runs-on label to our small job image (lib/ci-image) instead of a
# multi-gigabyte runner image; --pull=false because that image exists only on this box.
# --container-daemon-socket - stops act from mounting the Docker socket into every job (step 5).
ACT=(act -P ubuntu-latest="$KBX_CI_IMAGE" --pull=false --container-daemon-socket -)

banner "Project 14 - act: run GitHub Actions workflows on the box" \
       "The same workflow file, run locally for push and pull_request, with no commit or push needed."
fact "act was created by Casey Lee (nektos) in 2019 and has over 70,000 stars on GitHub."
fact "Gitea's act_runner (project 13) is built on a fork of act, so both read the same workflow files."

# act_jobs <log>: one line per finished job, "<job> succeeded|failed"
act_jobs() {
  sed -E 's/\x1b\[[0-9;]*m//g' "$1" | grep -E 'Job (succeeded|failed)' \
    | sed -E 's/^\[[^/]+\/([^ ]+) *\].*Job (succeeded|failed).*/\1 \2/' | sort
}
job_state() { awk -v j="$2" '$1==j{print $2}' <<<"$1"; }

mkdir -p "$WORK" && cp -r "$HERE/app/." "$WORK/"
git -C "$WORK" init -q -b main && git -C "$WORK" add -A
git -C "$WORK" -c user.name="Asha Dev" -c user.email=asha@kbx.local commit -qm "Health service and pipeline"
cd "$WORK" || exit 2

step "0. act reads the workflow and plans the jobs"
note "$(act --version)"
act -l 2>/dev/null | sed 's/^/    /'
check "act lists the four jobs" test "$(act -l 2>/dev/null | tail -n +2 | wc -l)" -eq 4

step "1. Run the push pipeline, exactly as GitHub would"
"${ACT[@]}" push > "$OUT/run1-push.log" 2>&1; rc=$?
sed -E 's/\x1b\[[0-9;]*m//g' "$OUT/run1-push.log" | grep -oE 'Dockerfile:[0-9]+ DL[0-9]+ .*' | sed 's/^/    /'
jobs="$(act_jobs "$OUT/run1-push.log")"
sed 's/^/    job: /' <<<"$jobs"
check "act exits non-zero, like a red pipeline" test "$rc" -ne 0
expect_eq "lint-dockerfile" "$(job_state "$jobs" lint-dockerfile)" failed
expect_eq "secrets" "$(job_state "$jobs" secrets)" succeeded
check "smoke and deploy never started" test -z "$(job_state "$jobs" smoke)$(job_state "$jobs" deploy)"

step "2. Fix the Dockerfile and rerun only the failing job"
cp Dockerfile.fixed Dockerfile && git -c user.name="Asha Dev" -c user.email=asha@kbx.local commit -qam "Fix Dockerfile"
sed 's/^/    /' Dockerfile
t=$(date +%s)
"${ACT[@]}" push -j lint-dockerfile > "$OUT/run2-lint.log" 2>&1; rc=$?
note "act -j lint-dockerfile: exit $rc in $(( $(date +%s) - t ))s, no commit pushed, no runner queue"
expect_eq "lint-dockerfile" "$(job_state "$(act_jobs "$OUT/run2-lint.log")" lint-dockerfile)" succeeded

step "3. The whole push pipeline, with a secret"
API_KEY="kbx_test_$(rand_hex 16)"; export API_KEY
"${ACT[@]}" push -s API_KEY > "$OUT/run3-push.log" 2>&1; rc=$?
sed -E 's/\x1b\[[0-9;]*m//g' "$OUT/run3-push.log" | grep -E '\| (Using key|Deploying)' | sed -E 's/^\[[^]]*\] *\| /    output: /'
jobs="$(act_jobs "$OUT/run3-push.log")"
sed 's/^/    job: /' <<<"$jobs"
expect_eq "jobs that succeeded" "$(grep -c succeeded <<<"$jobs")" 4
expect_eq "times the real key appears in the log" "$(grep -c "$API_KEY" "$OUT/run3-push.log")" 0

step "4. Same file, pull_request event: deploy is skipped"
"${ACT[@]}" pull_request -s API_KEY > "$OUT/run4-pr.log" 2>&1; rc=$?
jobs="$(act_jobs "$OUT/run4-pr.log")"
sed 's/^/    job: /' <<<"$jobs"
note "deploy has: if: github.event_name == 'push' && github.ref == 'refs/heads/main'"
expect_eq "act exit code" "$rc" 0
check "deploy did not run for a pull request" test -z "$(job_state "$jobs" deploy)"

step "5. Two act defaults worth changing"
probe() { "$@" workflow_dispatch -W .github/workflows/probe.yml 2>&1 | sed -E 's/\x1b\[[0-9;]*m//g' | grep -oE '\| (docker socket present|no docker socket)' | head -1 | cut -c3-; }
cat > .github/workflows/probe.yml <<'EOF'
name: probe
on: workflow_dispatch
jobs:
  docker-socket:
    runs-on: ubuntu-latest
    steps:
      - run: if [ -S /var/run/docker.sock ]; then echo "docker socket present"; else echo "no docker socket"; fi
EOF
default="$(probe act -P ubuntu-latest="$KBX_CI_IMAGE" --pull=false)"
hardened="$(probe "${ACT[@]}")"
network="$(sed -nE 's/.*docker create .*network="([^"]+)".*/\1/p' "$OUT/run1-push.log" | head -1)"
note "default flags:                       $default"
note "with --container-daemon-socket -:    $hardened"
note "job containers also run with network \"$network\": they share the box's network stack"
expect_eq "by default, a job can reach the host's Docker" "$default" "docker socket present"
expect_eq "with the flag, it cannot" "$hardened" "no docker socket"

note "finished in $(( $(date +%s) - T0 ))s; act logs are in out/"
summary "Project 14 - act"
