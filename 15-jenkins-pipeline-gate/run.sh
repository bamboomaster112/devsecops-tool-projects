#!/usr/bin/env bash
# Project 15 - Jenkins: pipeline as code with a security gate.
# Jenkins is configured entirely as code, reads its Jenkinsfile from the app repository on Gitea,
# stops the Deploy stage when a scan fails, masks the deploy token, and sandboxes the Jenkinsfile.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
# shellcheck source=../lib/gitea.sh
source "$KBX_ROOT/lib/gitea.sh"
need docker git curl jq python3
OUT="$(out_dir "$HERE")"
WORK="$OUT/work"
REPO=lab15-app
JOB=lab15-app
JENKINS_URL="http://127.0.0.1:8080"
JENKINS_IMAGE="kbx-jenkins:1"
T0=$(date +%s)

banner "Project 15 - Jenkins: pipeline as code with a security gate" \
       "Configuration as code, a Jenkinsfile in Git, a gate before Deploy, masked credentials and the Groovy sandbox."
fact "Jenkins began in 2004 as Hudson, written by Kohsuke Kawaguchi at Sun; it was renamed Jenkins in 2011."
fact "Jenkins 2.0 (2016) made Pipeline, the Jenkinsfile in the repository, the standard way to define a build."

jcurl() { curl -fsS -u "admin:$ADMIN_PASSWORD" -b "$OUT/.cookies" -c "$OUT/.cookies" "$@"; }
crumb() { jcurl "$JENKINS_URL/crumbIssuer/api/json" | jq -r '.crumbRequestField + ": " + .crumb'; }
commit() { git -C "$WORK" -c user.name="Asha Dev" -c user.email=asha@kbx.local commit -qam "$1"; }

declare -a BUILDS=()
build() {  # build <label>  -> runs the job, waits, sets B (number) and RESULT
  local before n i
  before="$(jcurl "$JENKINS_URL/job/$JOB/api/json" | jq -r '.lastBuild.number // 0')"
  jcurl -X POST -H "$(crumb)" "$JENKINS_URL/job/$JOB/build" -o /dev/null
  for i in $(seq 120); do
    n="$(jcurl "$JENKINS_URL/job/$JOB/api/json" | jq -r '.lastBuild.number // 0')"
    if (( n > before )) && [[ "$(jcurl "$JENKINS_URL/job/$JOB/$n/api/json" | jq -r .building)" == false ]]; then break; fi
    sleep 2
  done
  B="$n"; RESULT="$(jcurl "$JENKINS_URL/job/$JOB/$B/api/json" | jq -r .result)"
  jcurl "$JENKINS_URL/job/$JOB/$B/consoleText" > "$OUT/build-$B.log"
  # Declarative Pipeline reports stages after a failure as failed too; the console says "skipped".
  STAGES="$(jcurl "$JENKINS_URL/job/$JOB/$B/wfapi/describe" | jq -r '.stages[] | "\(.name)|\(.status)"' \
    | grep -v '^Declarative:' | while IFS='|' read -r name status; do
        if grep -q "Stage \"$name\" skipped due to earlier failure" "$OUT/build-$B.log"; then status=SKIPPED; fi
        printf '%s|%s\n' "$name" "$status"
      done)"
  note "build #$B \"$1\" -> $RESULT"
  while IFS='|' read -r name status; do printf '      %-16s %s\n' "$name" "$status"; done <<<"$STAGES"
  BUILDS+=("$B|$1|$RESULT")
}
stage_status() { awk -F'|' -v s="$1" '$1==s{print $2}' <<<"$STAGES"; }

step "0. Start Jenkins, configured entirely as code"
gitea_up
docker build -q -t "$JENKINS_IMAGE" "$HERE/jenkins" >/dev/null
ADMIN_PASSWORD="$(rand_alnum 24)"; DEPLOY_TOKEN="dtk_$(rand_hex 20)"
export ADMIN_PASSWORD DEPLOY_TOKEN
docker rm -f kbx-jenkins >/dev/null 2>&1
docker run -d --name kbx-jenkins --network "$KBX_NET" -p 127.0.0.1:8080:8080 \
  -e ADMIN_PASSWORD -e DEPLOY_TOKEN "$JENKINS_IMAGE" >/dev/null
for i in $(seq 90); do
  code="$(curl -s -o /dev/null -w '%{http_code}' -u "admin:$ADMIN_PASSWORD" "$JENKINS_URL/api/json")"
  [[ "$code" == 200 ]] && break; sleep 2
done
version="$(curl -sI -u "admin:$ADMIN_PASSWORD" "$JENKINS_URL/api/json" | awk -F': ' 'tolower($1)=="x-jenkins"{print $2}' | tr -d '\r')"
plugins="$(jcurl "$JENKINS_URL/pluginManager/api/json?depth=1" | jq '.plugins | length')"
anon="$(curl -s -o /dev/null -w '%{http_code}' "$JENKINS_URL/api/json")"
note "Jenkins $version at $JENKINS_URL (127.0.0.1 only), $plugins plugins, setup wizard off"
note "admin password and deploy token: random for this run, passed in by environment, never printed"
check "Jenkins answers as admin" test "$code" = 200
expect_eq "anonymous request" "$anon" 403
check "the deploy-token credential exists" quiet jcurl "$JENKINS_URL/credentials/store/system/domain/_/credential/deploy-token/api/json"

step "1. The Jenkinsfile lives in the app repository"
sed 's/^/    /' "$HERE/app/Jenkinsfile"
gitea_new_repo "$REPO"
mkdir -p "$WORK" && cp "$HERE"/app/{Jenkinsfile,server.py,test_server.py} "$WORK/"
cp "$HERE/app/Dockerfile.bad" "$WORK/Dockerfile"
git -C "$WORK" init -q -b main && git -C "$WORK" add -A
git -C "$WORK" -c user.name="Asha Dev" -c user.email=asha@kbx.local commit -qm "Health service, Dockerfile and Jenkinsfile"
gitea_push "$WORK" "$REPO"
jcurl -X POST -H "$(crumb)" -H 'Content-Type: application/xml' --data-binary @"$HERE/jenkins/job.xml" \
  "$JENKINS_URL/createItem?name=$JOB" -o /dev/null
check "job $JOB reads its pipeline from Gitea" quiet jcurl "$JENKINS_URL/job/$JOB/api/json"

step "2. Build 1: the Dockerfile lint fails, so Deploy never runs"
build "first version"
sed -E 's/\x1b\[[0-9;]*m//g' "$OUT/build-$B.log" | grep -oE 'Dockerfile:[0-9]+ DL[0-9]+ [a-z]+: .*' | cut -c1-100 | sed 's/^/    /'
expect_eq "build result" "$RESULT" FAILURE
expect_eq "Lint Dockerfile stage" "$(stage_status 'Lint Dockerfile')" FAILED
expect_eq "Deploy stage" "$(stage_status Deploy)" SKIPPED

step "3. Build 2: fix the Dockerfile, every stage runs, the token stays masked"
cp "$HERE/app/Dockerfile.good" "$WORK/Dockerfile" && commit "Fix Dockerfile: COPY, non-root user, JSON CMD"
gitea_push "$WORK" "$REPO"
build "Dockerfile fixed"
grep -E '^Deploying with token' "$OUT/build-$B.log" | sed 's/^/    console: /'
expect_eq "build result" "$RESULT" SUCCESS
expect_eq "Deploy stage" "$(stage_status Deploy)" SUCCESS
expect_eq "times the real token appears in the console" "$(grep -c "$DEPLOY_TOKEN" "$OUT/build-$B.log")" 0

step "4. Build 3: a 'debug' stage tries to read a file on the controller"
python3 - "$WORK/Jenkinsfile" <<'EOF'
import sys
p = sys.argv[1]
s = open(p).read()
debug = """    stage('Debug') {
      steps {
        script { echo new File('/etc/passwd').text }
      }
    }
"""
s = s.replace("    stage('Lint Dockerfile') {", debug + "    stage('Lint Dockerfile') {", 1)
open(p, "w").write(s)
EOF
sed -n '/Debug/,/^    }/p' "$WORK/Jenkinsfile" | sed 's/^/    /'
commit "Add a debug stage"
gitea_push "$WORK" "$REPO"
build "debug stage added"
grep -oE 'Scripts not permitted to use [^ ]+ [^ ]+( [^ ]+)?' "$OUT/build-$B.log" | head -1 | sed 's/^/    sandbox: /'
expect_eq "build result" "$RESULT" FAILURE
check "the Groovy sandbox blocked the file read" grep -q 'Scripts not permitted' "$OUT/build-$B.log"

step "5. Revert, and look at where builds run"
git -C "$WORK" -c user.name="Asha Dev" -c user.email=asha@kbx.local revert --no-edit HEAD >/dev/null
gitea_push "$WORK" "$REPO"
build "debug stage reverted"
expect_eq "build result" "$RESULT" SUCCESS
executors="$(jcurl "$JENKINS_URL/computer/api/json" | jq -r '.computer[] | "\(.displayName): \(.numExecutors) executor(s)"')"
note "$executors. Production Jenkins sets this to 0 and builds on agents, so a"
note "pipeline cannot touch the controller's files, credentials or configuration."
printf '\n    %-6s %-24s %s\n' build change result
for row in "${BUILDS[@]}"; do IFS='|' read -r n label r <<<"$row"; printf '    #%-5s %-24s %s\n' "$n" "$label" "$r"; done

note "Jenkins keeps running at $JENKINS_URL. Stop it with: docker rm -f kbx-jenkins"
note "finished in $(( $(date +%s) - T0 ))s; console logs are in out/"
summary "Project 15 - Jenkins"
