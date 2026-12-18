#!/usr/bin/env bash
# Project 51 - CIS Docker Benchmark as code, with waivers: the DevSec CIS Docker profile checks how three
# containers run, a waiver file records two accepted gaps with expiry dates, and both waivers teach something.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker git python3
OUT="$(out_dir "$HERE")"
AUDITOR_IMAGE="kbx-cinc-docker:7.3.4"; NGINX_IMAGE="nginx:1.28-alpine"
PROFILE_TAG="2.1.3"; PROFILE_COMMIT="396d680908baf9af1ed4422d355a07e409915cf6"
CONTROLS=(docker-5.4 docker-5.10 docker-5.11 docker-5.12 docker-5.21 docker-5.25 docker-5.26 docker-5.28 docker-5.31)
HARDEN=(--read-only --tmpfs /tmp --tmpfs /var/cache/nginx --tmpfs /var/run --security-opt no-new-privileges
        --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add NET_BIND_SERVICE
        --cpu-shares 512 --health-cmd 'wget -qO- http://127.0.0.1/ >/dev/null' --health-interval 2s)
T0=$(date +%s)

cleanup() { docker rm -f kbx51-legacy kbx51-hardened >/dev/null 2>&1; }
trap cleanup EXIT
wait_healthy() {
  for _ in $(seq 30); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ] && return 0; sleep 1
  done; return 1
}
audit() {  # audit <report> [auditor options]: the CIS profile, nine controls, JSON report in out/
  # The auditor runs hardened too: as your user (plus the socket's group), read-only, no capabilities, limits.
  # It still needs the Docker socket, which is why docker-5.31 finds it.
  docker run --rm --name kbx51-auditor --user "$(id -u):$(id -g)" --group-add "$(stat -c %g /var/run/docker.sock)" \
    -e HOME=/tmp --read-only --tmpfs /tmp --memory 512m --cpu-shares 512 \
    --security-opt no-new-privileges --cap-drop ALL -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$OUT/profile:/profile" -v "$HERE/waivers.yml:/waivers.yml:ro" -v "$OUT:/out" "$AUDITOR_IMAGE" \
    exec /profile --controls "${CONTROLS[@]}" --reporter "json:/out/$1.json" --no-color "${@:2}" >/dev/null 2>&1
  local rc=$?
  note "cinc-auditor exit code: $rc"
}
m() { python3 "$HERE/cis_matrix.py" "$OUT/$1.json" "${@:2}"; }
seccomp() { docker exec "$1" awk '/^Seccomp:/ {print $2}' /proc/1/status; }

banner "Project 51 - CIS Docker Benchmark as code, with waivers" \
       "The DevSec CIS Docker profile checks how containers run; a waiver file turns known gaps into dated exceptions."
fact "The CIS Docker Benchmark has over 100 recommendations, from the host and the daemon to images and the container runtime."
fact "An InSpec waiver names a control, a justification and an expiration_date; after that date the control is evaluated again."

step "0. Two app containers, the profile and the auditor"
docker image inspect "$AUDITOR_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$AUDITOR_IMAGE" -f "$HERE/auditor.Dockerfile" "$HERE"
docker image inspect "$NGINX_IMAGE" >/dev/null 2>&1 || quiet docker pull "$NGINX_IMAGE"
git clone -q --depth 1 -b "$PROFILE_TAG" https://github.com/dev-sec/cis-docker-benchmark "$OUT/profile" 2>/dev/null
cleanup
docker run -d --name kbx51-legacy --privileged "$NGINX_IMAGE" >/dev/null
docker run -d --name kbx51-hardened "${HARDEN[@]}" --memory 128m --pids-limit 64 "$NGINX_IMAGE" >/dev/null
wait_healthy kbx51-hardened
note "kbx51-legacy:   --privileged, no limits, no health check (the orders app as deployed in 2021)."
note "kbx51-hardened: read-only root, no-new-privileges, cap-drop ALL, memory, CPU and PID limits, a health check."
note "kbx51-auditor:  Cinc Auditor $(docker run --rm "$AUDITOR_IMAGE" version 2>/dev/null | head -1) with the Docker socket, so it is audited too."
note "The DevSec profile $PROFILE_TAG has 31 container runtime controls (docker-5.x); this lab runs nine of them."
check "the profile is at the expected commit" test "$(git -C "$OUT/profile" rev-parse HEAD)" = "$PROFILE_COMMIT"

step "1. Audit the running containers"
audit scan-1
m scan-1
note "kbx51-legacy fails $(m scan-1 --fails kbx51-legacy) controls; kbx51-hardened fails: $(m scan-1 --failing kbx51-hardened)."
note "The auditor fails $(m scan-1 --failing kbx51-auditor): it is a short job with no health check, and it holds the Docker socket."
expect_ge "controls the legacy container fails" "$(m scan-1 --fails kbx51-legacy)" 7
check "the hardened container fails only docker-5.21 (seccomp)" test "$(m scan-1 --failing kbx51-hardened)" = "docker-5.21"

step "2. Is docker-5.21 a real gap?"
note "docker-5.21 passes only when --security-opt seccomp=... is written out. What the daemon and the kernel say:"
note "  docker info:            $(docker info --format '{{join .SecurityOptions " "}}' 2>/dev/null)"
note "  kbx51-hardened PID 1:   Seccomp: $(seccomp kbx51-hardened)   (2 = a filter is active: Docker's built-in profile)"
note "  kbx51-legacy PID 1:     Seccomp: $(seccomp kbx51-legacy)   (0 = no filter: --privileged turns seccomp off)"
note "For the hardened container it is a false positive. For the privileged one it is real."
expect_eq "seccomp mode of the hardened container" "$(seccomp kbx51-hardened)" 2
expect_eq "seccomp mode of the privileged container" "$(seccomp kbx51-legacy)" 0

step "3. Add the waiver file"
grep -E '^docker-|expiration_date' "$HERE/waivers.yml" | paste - - | awk '{printf "      %-12s expires %s\n", $1, $3}'
note "Today is $(date +%F): the seccomp waiver is valid, the health check waiver expired on 2026-12-01."
audit scan-2 --waiver-file /waivers.yml
m scan-2
check "docker-5.21 is waived for the hardened container" test "$(m scan-2 --cell docker-5.21 kbx51-hardened)" = waived
check "the expired waiver no longer hides docker-5.26" test "$(m scan-2 --cell docker-5.26 kbx51-legacy)" = "FAIL (expired waiver)"
check "the seccomp waiver also covers the privileged container" test "$(m scan-2 --cell docker-5.21 kbx51-legacy)" = waived
note "A waiver is per control, not per container: the one written for a false positive now hides a container with no seccomp at all."

step "4. Redeploy the legacy container"
docker rm -f kbx51-legacy >/dev/null
docker run -d --name kbx51-legacy "${HARDEN[@]}" --memory 256m --pids-limit 128 "$NGINX_IMAGE" >/dev/null
wait_healthy kbx51-legacy
note "kbx51-legacy now runs like kbx51-hardened, with a health check. PID 1: Seccomp: $(seccomp kbx51-legacy)"
audit scan-3 --waiver-file /waivers.yml
m scan-3
expect_eq "seccomp mode of the redeployed container" "$(seccomp kbx51-legacy)" 2
expect_eq "controls the legacy container fails" "$(m scan-3 --fails kbx51-legacy)" 0
expect_eq "controls the hardened container fails" "$(m scan-3 --fails kbx51-hardened)" 0
check "the auditor fails only the health check control" test "$(m scan-3 --failing kbx51-auditor)" = "docker-5.26"
note "docker-5.31 still finds one socket mount: the auditor's own. Run it as a scheduled job, never as a long-lived service."

note "finished in $(( $(date +%s) - T0 ))s; the three JSON reports are in out/"
summary "Project 51 - CIS Docker Benchmark with waivers"
