#!/usr/bin/env bash
# Project 81 - An enterprise pipeline on Gitea Actions. One workflow runs six gates (secrets, SAST, SCA, IaC,
# image, DAST) with tools from the earlier projects, then merges every report into one backlog (project 78).
# Version 1.0 of a service fails it; 1.1, fixed where the gates pointed, passes.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/gitea.sh
source "$KBX_ROOT/lib/gitea.sh"
need docker git curl jq python3 trivy osv-scanner nuclei gitleaks
OUT="$(out_dir "$HERE")"
REPO=lab81-billing-api; WORK="$OUT/work"; JOB_IMAGE="kbx-ci-sec:1"
T0=$(date +%s)

cleanup() { docker rm -f kbx81-trivy kbx81-app >/dev/null 2>&1; }
trap cleanup EXIT
commit() { git -C "$WORK" -c user.name="Asha Dev" -c user.email=asha@kbx.local -c commit.gpgsign=false commit -qm "$1"; }
push_and_wait() {  # push_and_wait <label>: RUN_ID, RUN_RESULT, and the job log in out/run-<id>.log
  local sha t; sha="$(git -C "$WORK" rev-parse HEAD)"; t=$(date +%s)
  gitea_push "$WORK" "$REPO"
  read -r RUN_ID RUN_RESULT < <(gitea_wait_run "$REPO" "$sha" 1200)
  gitea_job_log "$REPO" "$RUN_ID" pipeline | sed -E 's/^[0-9TZ:.-]+ //; s/\x1b\[[0-9;]*m//g' > "$OUT/run-$RUN_ID.log"
  note "run $RUN_ID for $(git -C "$WORK" log -1 --format=%h) \"$1\": $RUN_RESULT in $(( $(date +%s) - t ))s"
}
gates() { grep -E '^GATE ' "$OUT/run-$1.log" | sed 's/^GATE /    /'; }
gate() { awk -v g="$2" '$1=="GATE-RESULT" && $2==g {print $3}' "$OUT/run-$1.log"; }

banner "Project 81 - An enterprise pipeline on Gitea Actions" \
       "Secrets, SAST, SCA, IaC, image and DAST gates in one workflow, and one backlog at the end."
fact "A pipeline gate is a policy decision written as code: which findings stop a release, and which only get tracked."
fact "Every tool here writes SARIF, so the gates and the backlog read one format whatever the scanner."

step "0. Gitea, the runner, a job image with the tools, and a Trivy server"
gitea_up
CTX="$OUT/job-image"; rm -rf "$CTX"; mkdir -p "$CTX/bin"; cp "$HERE/job-image/Dockerfile" "$CTX/"
cp "$(command -v trivy)" "$(command -v osv-scanner)" "$(command -v nuclei)" "$CTX/bin/"
docker image inspect "$JOB_IMAGE" >/dev/null 2>&1 || { note "building $JOB_IMAGE (first run only: Semgrep is the big part)"; docker build -q -t "$JOB_IMAGE" "$CTX" >/dev/null; }
docker rm -f kbx81-trivy >/dev/null 2>&1
mkdir -p "$HOME/.cache/trivy"
docker run -d --name kbx81-trivy --network kbx-ci -u "$(id -u):$(id -g)" -v "$HOME/.cache/trivy:/cache" "$JOB_IMAGE" \
  trivy server --listen 0.0.0.0:4954 --cache-dir /cache --skip-db-update >/dev/null
note "Gitea $(curl -s "$GITEA_URL/api/v1/version" | jq -r .version) on 127.0.0.1:3000; jobs run in $JOB_IMAGE:"
docker run --rm "$JOB_IMAGE" sh -c 'echo "gitleaks $(gitleaks version) | hadolint $(hadolint --version | grep -oE "[0-9]+\.[0-9]+\.[0-9]+" | head -1) | semgrep $(semgrep --version --disable-version-check) | bandit $(bandit --version | head -1 | cut -d" " -f2) | osv-scanner $(osv-scanner --version | grep -oE "[0-9]+\.[0-9]+\.[0-9]+" | head -1) | trivy $(trivy --version | head -1 | cut -d" " -f2) | nuclei $(nuclei -version 2>&1 | grep -oE "v[0-9.]+" | head -1) | docker $(docker --version | cut -d" " -f3 | tr -d ,)"' | sed 's/^/    /'
note "Trivy server kbx81-trivy uses this box's vulnerability database, so no job downloads it."
check "the runner is online" bash -c "curl -fsS -H 'Authorization: token $GITEA_TOKEN' '$GITEA_URL/api/v1/admin/actions/runners' | jq -e '.runners[] | select(.status==\"online\")' >/dev/null"

step "1. The pipeline"
note ".gitea/workflows/security.yml, one job, one step per tool, then the gates and the backlog:"
grep -E '^      - (name|uses):' "$HERE/ci/security.yml" | sed 's/^      - /    /'
note "ci/gates.py, the policy:"
grep -E '^    \("' "$HERE/ci/gates.py" | sed -E 's/^    \("([a-z]+)", "([a-z-]+)\.sarif", "([^"]+)".*/      \1: fail on \3 (\2)/'

step "2. billing-api 1.0"
gitea_new_repo "$REPO"
rm -rf "$WORK"; mkdir -p "$WORK/.gitea/workflows" "$WORK/.ci"
cp -r "$HERE/app-v1/." "$WORK/"; cp "$HERE/ci/security.yml" "$WORK/.gitea/workflows/"
cp -r "$HERE/ci/dast" "$HERE/ci/gates.py" "$WORK/.ci/"
cp "$KBX_ROOT/78-one-backlog-sarif-epss-kev/backlog.py" "$KBX_ROOT/78-one-backlog-sarif-epss-kev/semgrep-rules.yml" "$WORK/.ci/"
printf 'STRIPE_API_KEY=sk_live_%s\n' "$(rand_alnum 24)" > "$WORK/.env"
note "app-v1: SQL built from a string, shell=True, yaml.load, debug=True; Flask 2.2.2 and Werkzeug 2.2.2;"
note "a Dockerfile with ADD and root, a privileged Deployment, and a .env with a fake Stripe key made for this run."
git -C "$WORK" init -q -b main && git -C "$WORK" add -A && commit "billing-api 1.0"
push_and_wait "billing-api 1.0"; RUN1=$RUN_ID
gates "$RUN1"
expect_eq "run 1" "$RUN_RESULT" failure
for g in secrets sast sca iac dast; do expect_eq "gate $g on 1.0" "$(gate "$RUN1" "$g")" FAIL; done

step "3. billing-api 1.1: fixed where the gates pointed"
git -C "$WORK" rm -q .env
cp -r "$HERE/app-v2/." "$WORK/"
gitleaks git "$WORK" --no-banner --report-format json --report-path "$OUT/leaks.json" >/dev/null 2>&1
{ echo "# Stripe key from 1.0: revoked on $(date +%F), ticket SEC-301. It stays in history; this records the decision."
  jq -r '.[].Fingerprint' "$OUT/leaks.json"; } > "$WORK/.gitleaksignore"
note "Parameterized SQL, an argument list instead of a shell, yaml.safe_load, no debug; current Flask, Werkzeug,"
note "Jinja2, PyYAML and requests; python:3.13-slim with COPY and a non-root user; a restricted Deployment;"
note "the key revoked and its fingerprint in .gitleaksignore (deleting .env does not remove it from history)."
git -C "$WORK" add -A && commit "billing-api 1.1: fixes from the security pipeline"
push_and_wait "billing-api 1.1"; RUN2=$RUN_ID
gates "$RUN2"
expect_eq "run 2" "$RUN_RESULT" success

step "4. The two runs, and the backlog"
printf '    %-8s %-8s %-8s\n' gate "run $RUN1" "run $RUN2"
for g in secrets sast sca iac image dast; do printf '    %-8s %-8s %-8s\n' "$g" "$(gate "$RUN1" "$g")" "$(gate "$RUN2" "$g")"; done
for r in "$RUN1" "$RUN2"; do
  note "run $r backlog: $(grep -oE '^BACKLOG .*' "$OUT/run-$r.log" | sed 's/^BACKLOG //' | jq -r '"\(.raw) results -> \(.findings) findings; priority \(.priority | to_entries | map("\(.key) \(.value)") | join(", "))"' 2>/dev/null)"
done
note "What 1.1 still has goes to the backlog, not to the gate: low findings and anything a gate does not block."

note "finished in $(( $(date +%s) - T0 ))s; job logs are in out/. Gitea and its runner keep running (docker rm -f kbx-runner kbx-gitea)"
summary "Project 81 - An enterprise pipeline on Gitea Actions"
