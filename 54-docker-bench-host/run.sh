#!/usr/bin/env bash
# Project 54 - Docker Bench for Security: run the CIS Docker Benchmark checks against this host's own Docker
# daemon, read-only, then try a hardened daemon.json on a throwaway daemon before anyone touches the real one.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker git python3
OUT="$(out_dir "$HERE")"
BENCH_IMAGE="kbx-docker-bench:1.6.1"; DIND_IMAGE="docker:29.10.2-dind"
BENCH_TAG="v1.6.1"; BENCH_COMMIT="ba0b402ea56aafbb9a56f09cc13ee629160c58b6"
T0=$(date +%s)

cleanup() {
  docker rm -f kbx54-default kbx54-hardened >/dev/null 2>&1
  docker volume rm kbx54-default-run kbx54-hardened-run >/dev/null 2>&1
}
trap cleanup EXIT
host_mounts() {  # the host paths the checks read, bound read-only, and only those that exist (nothing is created)
  local p
  for p in /etc/audit /etc/containerd /etc/default/docker /etc/docker /etc/environment /etc/group /etc/subgid \
           /etc/subuid /etc/sysconfig/docker /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system \
           /usr/bin/containerd /usr/bin/containerd-shim-runc-v2 /usr/bin/dockerd /usr/bin/runc /run/containerd \
           /var/lib/docker /var/run/docker.sock; do
    [ -e "$p" ] && printf -- '--mount\ntype=bind,src=%s,dst=%s,readonly\n' "$p" "$p"
  done
}
bench() {  # bench <log name> [docker run options] -- [bench options]
  local name="$1"; shift; local opts=(); while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do opts+=("$1"); shift; done; shift
  docker run --rm --label docker_bench_security "${opts[@]}" -v "$OUT/docker-bench:/opt/docker-bench:ro" \
    -w /opt/docker-bench -v "$OUT:/out" "$BENCH_IMAGE" -b -l "/out/$name.log" "$@" > "$OUT/$name.txt" 2>&1
}
dind() {  # dind <name> [daemon.json]: a throwaway Docker daemon, so the host daemon is never changed
  local cfg=(); [ -n "${2:-}" ] && cfg=(-v "$2:/etc/docker/daemon.json:ro")
  docker run -d --privileged --name "$1" -v "$1-run:/var/run" "${cfg[@]}" "$DIND_IMAGE" \
    dockerd --host=unix:///var/run/docker.sock >/dev/null
  for _ in $(seq 60); do docker exec "$1" docker info >/dev/null 2>&1 && return 0; sleep 1; done; return 1
}
bench_dind() {  # bench_dind <dind name> <log name> [daemon.json]: section 2 inside the throwaway daemon's namespaces
  local cfg=(); [ -n "${3:-}" ] && cfg=(--mount "type=bind,src=$3,dst=/etc/docker/daemon.json,readonly")
  bench "$2" --pid "container:$1" --net "container:$1" -v "$1-run:/var/run" "${cfg[@]}" -- -c docker_daemon_configuration
}
rep() { python3 "$HERE/bench_report.py" "$OUT/$1.log.json" "${@:2}"; }
host_state() { docker info --format '{{.SecurityOptions}} {{.LoggingDriver}} {{.LiveRestoreEnabled}}'; }

banner "Project 54 - Docker Bench for Security" \
       "The CIS Docker Benchmark checks on this host's own daemon, read-only; then a hardened daemon.json, tried safely."
fact "Docker Bench for Security is a shell script from Docker, Inc. that checks a host against the CIS Docker Benchmark 1.6.0."
fact "Its score is the number of scored checks that pass minus the number that warn; INFO and NOTE do not count."

step "0. The bench, pinned"
git clone -q --depth 1 -b "$BENCH_TAG" https://github.com/docker/docker-bench-security "$OUT/docker-bench" 2>/dev/null
docker image inspect "$BENCH_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$BENCH_IMAGE" -f "$HERE/bench.Dockerfile" "$HERE"
docker image inspect "$DIND_IMAGE" >/dev/null 2>&1 || quiet docker pull "$DIND_IMAGE"
mapfile -t MOUNTS < <(host_mounts)
note "docker-bench-security $BENCH_TAG ($(git -C "$OUT/docker-bench" rev-parse --short HEAD)), run from Alpine with docker-cli, jq and iproute2."
note "$(( ${#MOUNTS[@]} / 2 )) host paths are bound read-only: daemon config, unit files, binaries, /var/lib/docker and the socket."
note "Paths that do not exist on this host are skipped, so the run creates nothing on the host."
check "the bench is at the pinned commit" test "$(git -C "$OUT/docker-bench" rev-parse HEAD)" = "$BENCH_COMMIT"
BEFORE="$(host_state)"

step "1. Bench this host's Docker daemon (all seven sections)"
bench host --net host --pid host --userns host --cap-add audit_control "${MOUNTS[@]}" --
rep host
note "Section 2, the daemon's own settings, warns on:"
rep host --warn 2
note "Docker $(docker version --format '{{.Server.Version}}'), $(docker info --format '{{.Containers}}') containers and $(docker info --format '{{.Images}}') images were checked. Nothing on the host was changed."
check "the report covers all seven sections" test "$(python3 -c "import json; print(len(json.load(open('$OUT/host.log.json'))['tests']))")" = 7
expect_ge "checks run on this host" "$(python3 -c "import json; print(json.load(open('$OUT/host.log.json'))['checks'])")" 80

step "2. A throwaway daemon with the default settings"
dind kbx54-default
bench_dind kbx54-default default
rep default --warn 2
note "Section 2 score: $(rep default --score). These are Docker's defaults: nothing here is a mistake someone made."
expect_eq "section 2 warnings with the defaults" "$(rep default --count WARN)" 7

step "3. The same daemon with daemon.hardened.json"
sed 's/^/      /' "$HERE/daemon.hardened.json"
dind kbx54-hardened "$HERE/daemon.hardened.json"
bench_dind kbx54-hardened hardened "$HERE/daemon.hardened.json"
python3 "$HERE/bench_report.py" "$OUT/default.log.json" "$OUT/hardened.log.json" --diff
note "Section 2 score: $(rep default --score) -> $(rep hardened --score). Still warning:"
rep hardened --warn 2
note "2.12 needs an authorization plugin (for example OPA's docker authz plugin): a policy decision, not one line of JSON."
note "docker info on the hardened daemon: $(docker exec kbx54-hardened docker info --format '{{join .SecurityOptions " "}}, logging {{.LoggingDriver}}, live restore {{.LiveRestoreEnabled}}')"
expect_eq "section 2 warnings with the hardened config" "$(rep hardened --count WARN)" 1
check "user namespaces and no-new-privileges are active" bash -c "docker exec kbx54-hardened docker info --format '{{.SecurityOptions}}' | grep -q userns && docker exec kbx54-hardened docker info --format '{{.SecurityOptions}}' | grep -q no-new-privileges"

step "4. What would change on this host"
if [ -f /etc/docker/daemon.json ]; then
  note "This host's /etc/docker/daemon.json sets: $(python3 -c "import json; print(', '.join(json.load(open('/etc/docker/daemon.json'))) or 'nothing')" 2>/dev/null || echo "(not readable)")"
else
  note "This host has no /etc/docker/daemon.json: every setting is Docker's default, as in step 2."
fi
note "Before copying daemon.hardened.json to a real host, know the two that change behaviour:"
note "  userns-remap moves storage to /var/lib/docker/<uid>.<gid>: existing images and containers seem to vanish."
note "  icc=false stops containers on the default bridge talking to each other; user-defined networks are not affected."
note "This lab does not change the host. On a host you own: back up, copy the file, restart Docker in a change window."
expect_eq "the host daemon is unchanged" "$(host_state)" "$BEFORE"

note "finished in $(( $(date +%s) - T0 ))s; the logs and JSON are in out/"
summary "Project 54 - Docker Bench for Security"
