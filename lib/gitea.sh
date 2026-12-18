# Local Git server and CI for the Series 2 labs: Gitea plus a Gitea Actions runner.
# Source it after common.sh:   source "$KBX_ROOT/lib/gitea.sh"
#
#   gitea_up                  start (or reuse) Gitea and the runner; sets GITEA_USER and GITEA_TOKEN
#   gitea_api <path> [curl…]  call the Gitea API as that user
#   gitea_new_repo <name>     delete and recreate an empty repository
#   gitea_push <dir> <repo>   push the current branch of a local Git repo
#   gitea_wait_run <repo> <sha> [timeout]   wait for the workflow run of a commit; prints "<id> <conclusion>"
#   gitea_jobs <repo> <run>   prints "<job> <conclusion>" per job
#   gitea_job_log <repo> <run> <job-name>   prints the log of one job
#   gitea_down                stop and remove both containers (the data volume is kept)
#
# Gitea listens on 127.0.0.1:3000 only. Containers on the kbx-ci network reach it as kbx-gitea:3000.
# shellcheck shell=bash

GITEA_IMAGE="${GITEA_IMAGE:-gitea/gitea:28.5.0}"
RUNNER_IMAGE="${RUNNER_IMAGE:-gitea/act_runner:0.6.1}"
KBX_NET="kbx-ci"
GITEA_URL="http://127.0.0.1:3000"
GITEA_INNER="http://kbx-gitea:3000"
GITEA_USER="kbx"
GITEA_STATE="$HOME/.kbx/gitea.env"

_gitea_exec() { docker exec -u git kbx-gitea gitea "$@"; }

gitea_up() {
  docker network inspect "$KBX_NET" >/dev/null 2>&1 || docker network create "$KBX_NET" >/dev/null
  if ! docker container inspect kbx-gitea >/dev/null 2>&1; then
    docker run -d --name kbx-gitea --network "$KBX_NET" -p 127.0.0.1:3000:3000 \
      -e GITEA__security__INSTALL_LOCK=true \
      -e GITEA__database__DB_TYPE=sqlite3 \
      -e GITEA__server__ROOT_URL="$GITEA_INNER/" \
      -e GITEA__server__DOMAIN=kbx-gitea \
      -e GITEA__service__DISABLE_REGISTRATION=true \
      -e GITEA__actions__ENABLED=true \
      -e GITEA__log__LEVEL=Warn \
      -v kbx-gitea-data:/data "$GITEA_IMAGE" >/dev/null
  fi
  docker start kbx-gitea >/dev/null
  local i
  for i in $(seq 60); do curl -sf "$GITEA_URL/api/healthz" >/dev/null && break; sleep 1; done

  # Admin user: created once, password kept in ~/.kbx/gitea.env (mode 600), never printed.
  mkdir -p "$HOME/.kbx"
  if [[ ! -s "$GITEA_STATE" ]] || ! _gitea_exec admin user list 2>/dev/null | grep -qw "$GITEA_USER"; then
    local pw; pw="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    _gitea_exec admin user create --admin --username "$GITEA_USER" --password "$pw" \
      --email "$GITEA_USER@kbx.local" --must-change-password=false >/dev/null 2>&1 || true
    (umask 077; printf 'GITEA_PASSWORD=%s\n' "$pw" > "$GITEA_STATE")
  fi
  # A fresh API token for this run (Gitea shows a token only once).
  GITEA_TOKEN="$(_gitea_exec admin user generate-access-token --username "$GITEA_USER" \
    --token-name "lab-$(date +%s)-$RANDOM" --scopes all --raw 2>/dev/null | tail -1)"
  export GITEA_TOKEN

  # The job image every pipeline step runs in.
  ensure_ci_image

  if ! docker container inspect kbx-runner >/dev/null 2>&1; then
    local token ca_args=()
    token="$(_gitea_exec actions generate-runner-token 2>/dev/null | tail -1)"
    # Only for networks with a TLS-inspecting proxy: KBX_RUNNER_CA=/path/to/ca-bundle.crt
    if [[ -n "${KBX_RUNNER_CA:-}" && -s "$KBX_RUNNER_CA" ]]; then
      ca_args=(-v "$KBX_RUNNER_CA:/etc/ssl/certs/ca-certificates.crt:ro" -e SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt)
    fi
    docker run -d --name kbx-runner --network "$KBX_NET" \
      -e GITEA_INSTANCE_URL="$GITEA_INNER" \
      -e GITEA_RUNNER_REGISTRATION_TOKEN="$token" \
      -e GITEA_RUNNER_NAME=kbx-runner \
      -e GITEA_RUNNER_LABELS="kbx:docker://$KBX_CI_IMAGE" \
      -e CONFIG_FILE=/config.yaml \
      -v "${KBX_RUNNER_CONFIG:-$KBX_ROOT/lib/gitea-runner.yaml}:/config.yaml:ro" \
      -v /var/run/docker.sock:/var/run/docker.sock \
      "${ca_args[@]}" "$RUNNER_IMAGE" >/dev/null
  fi
  docker start kbx-runner >/dev/null
  for i in $(seq 30); do
    gitea_api /admin/actions/runners 2>/dev/null | jq -e '.runners[]? | select(.status=="online")' >/dev/null && break
    sleep 1
  done
}

gitea_api() {  # gitea_api <path> [extra curl args]
  local path="$1"; shift
  curl -fsS -H "Authorization: token $GITEA_TOKEN" -H 'Content-Type: application/json' "$@" "$GITEA_URL/api/v1$path"
}

gitea_new_repo() {  # gitea_new_repo <name>
  gitea_api "/repos/$GITEA_USER/$1" -X DELETE >/dev/null 2>&1 || true
  gitea_api /user/repos -X POST -d "{\"name\":\"$1\",\"private\":false}" >/dev/null
}

gitea_push() {  # gitea_push <dir> <repo>   (the token goes in a header, never in the URL)
  local basic; basic="$(printf '%s:%s' "$GITEA_USER" "$GITEA_TOKEN" | base64 -w0)"
  git -C "$1" -c push.negotiate=false -c http.extraHeader="Authorization: Basic $basic" \
    push -q "$GITEA_URL/$GITEA_USER/$2.git" HEAD 2>&1 | grep -v '^remote:' || true
}

gitea_wait_run() {  # gitea_wait_run <repo> <sha> [timeout seconds]
  local repo="$1" sha="$2" limit="${3:-300}" start line
  start=$(date +%s)
  while (( $(date +%s) - start < limit )); do
    line="$(gitea_api "/repos/$GITEA_USER/$repo/actions/runs?limit=50" 2>/dev/null \
      | jq -r --arg s "$sha" '[.workflow_runs[]? | select(.head_sha==$s)][0] // empty | "\(.id) \(.status) \(.conclusion)"')"
    if [[ "$line" == *" completed "* ]]; then printf '%s %s\n' "${line%% *}" "${line##* }"; return 0; fi
    sleep 3
  done
  printf 'none timeout\n'
  return 1
}

gitea_jobs() {  # gitea_jobs <repo> <run id>
  gitea_api "/repos/$GITEA_USER/$1/actions/runs/$2/jobs" | jq -r '.jobs[] | "\(.name) \(.conclusion)"'
}

gitea_job_log() {  # gitea_job_log <repo> <run id> <job name>
  local id
  id="$(gitea_api "/repos/$GITEA_USER/$1/actions/runs/$2/jobs" | jq -r --arg n "$3" '.jobs[] | select(.name==$n) | .id')"
  gitea_api "/repos/$GITEA_USER/$1/actions/jobs/$id/logs"
}

gitea_down() { docker rm -f kbx-runner kbx-gitea >/dev/null 2>&1 || true; }
