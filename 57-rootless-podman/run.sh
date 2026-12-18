#!/usr/bin/env bash
# Project 57 - Rootless Podman: root in a container is not root on the host. The same container under Docker
# (a root daemon) and under rootless Podman, seen from inside and from the host: processes, files and a secret.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker podman python3
# Files written by a container user other than root land on the host as subordinate uids (100000 and up),
# which only "podman unshare" can remove. Clear the last run's before out_dir deletes the folder.
[ -d "$HERE/out/shared" ] && podman unshare rm -rf "$HERE/out/shared" 2>/dev/null
OUT="$(out_dir "$HERE")"
IMAGE="docker.io/library/alpine:3.22"
T0=$(date +%s)

cleanup() {
  docker rm -f kbx57-docker >/dev/null 2>&1; podman rm -f kbx57-podman >/dev/null 2>&1
  [ -d "$OUT/shared" ] && podman unshare chown -R 0:0 "$OUT/shared" 2>/dev/null
}
trap cleanup EXIT
pd() { podman "$@" 2> >(grep -v 'is not a shared mount' >&2); }   # podman, without its warning about / on some hosts
host_user() { ps -o user=,uid= -p "$1" | awk '{print $1 " (uid " $2 ")"}'; }
owner() { stat -c '%U (uid %u)' "$1"; }
contains() { grep -q "$2" <<< "$1"; }

banner "Project 57 - Rootless Podman" \
       "The same root process under Docker and under rootless Podman: seen from inside, and from the host."
fact "Rootless Podman runs containers as your own user: there is no daemon, and nothing in the chain runs as root."
fact "A user namespace maps uid 0 inside the container to your uid outside, and uids 1 and up to a range from /etc/subuid."

step "0. The two engines"
docker image inspect "$IMAGE" >/dev/null 2>&1 || quiet docker pull "$IMAGE"
pd image exists "$IMAGE" || quiet pd pull "$IMAGE"
mkdir -p "$OUT/shared"
note "You are $(id -un) (uid $(id -u)). /etc/subuid gives you: $(grep "^$(id -un):" /etc/subuid)"
note "Docker $(docker version --format '{{.Server.Version}}'): the daemon runs as $(ps -o user= -C dockerd | head -1)."
note "Podman $(podman --version | awk '{print $3}'): rootless=$(pd info --format '{{.Host.Security.Rootless}}'), no daemon; each container is a child of your own processes."
check "podman runs rootless" test "$(pd info --format '{{.Host.Security.Rootless}}')" = true

step "1. Inside, both are root"
note "docker: $(docker run --rm --network none "$IMAGE" id | cut -d' ' -f1-2)"
note "podman: $(pd run --rm --network none "$IMAGE" id | cut -d' ' -f1-2)"
note "Podman's user namespace (inside uid, outside uid, count):"
pd run --rm --network none "$IMAGE" cat /proc/self/uid_map | sed 's/^/      /'
check "root inside the podman container maps to your uid" bash -c "podman run --rm --network none $IMAGE cat /proc/self/uid_map 2>/dev/null | awk '\$1 == 0 {print \$2}' | grep -qx $(id -u)"

step "2. From the host, only one is root"
docker run -d --name kbx57-docker --network none "$IMAGE" sleep 600 >/dev/null
pd run -d --name kbx57-podman --network none "$IMAGE" sleep 600 >/dev/null
DPID=$(docker inspect -f '{{.State.Pid}}' kbx57-docker); PPID_=$(pd inspect -f '{{.State.Pid}}' kbx57-podman)
note "sleep 600 in the docker container: host PID $DPID, owned by $(host_user "$DPID")"
note "sleep 600 in the podman container: host PID $PPID_, owned by $(host_user "$PPID_")"
pd top kbx57-podman user huser pid hpid args | sed 's/^/      /'
note "If that process escaped its container, it would be root on this host under Docker, and $(id -un) under Podman."
expect_eq "host uid of the docker container's root" "$(ps -o uid= -p "$DPID" | tr -d ' ')" 0
expect_eq "host uid of the podman container's root" "$(ps -o uid= -p "$PPID_" | tr -d ' ')" "$(id -u)"

step "3. Files: who owns what the container writes"
docker run --rm --network none -v "$OUT/shared:/shared" "$IMAGE" sh -c 'echo "db password: kbx57-$RANDOM" > /shared/root-secret.txt && chmod 600 /shared/root-secret.txt'
pd run --rm --network none -v "$OUT/shared:/shared" "$IMAGE" sh -c 'touch /shared/podman-root.txt'
pd run --rm --network none -v "$OUT/shared:/shared" "$IMAGE" sh -c 'mkdir /shared/app && chown 1000:1000 /shared/app'
pd run --rm --network none --user 1000:1000 -v "$OUT/shared:/shared" "$IMAGE" sh -c 'touch /shared/app/podman-uid1000.txt'
note "Written by root in the docker container:            root-secret.txt  -> $(owner "$OUT/shared/root-secret.txt"), mode 600"
note "Written by root in the podman container:            podman-root.txt  -> $(owner "$OUT/shared/podman-root.txt")"
note "Written by uid 1000 in the podman container:        app/podman-uid1000.txt -> $(owner "$OUT/shared/app/podman-uid1000.txt")"
note "uid 1000 inside is 100000 + 1000 - 1 = $((100000 + 999)) outside: a uid with no account behind it."
expect_eq "owner of the file podman's root wrote" "$(stat -c %u "$OUT/shared/podman-root.txt")" "$(id -u)"
expect_eq "owner of the file podman's uid 1000 wrote" "$(stat -c %u "$OUT/shared/app/podman-uid1000.txt")" "$(( $(grep "^$(id -un):" /etc/subuid | cut -d: -f2) + 999 ))"

step "4. A root-only file, mounted into both"
note "root-secret.txt belongs to root with mode 600: $(id -un) cannot read it ($(cat "$OUT/shared/root-secret.txt" 2>&1 | sed 's/.*: //'))."
D=$(docker run --rm --network none -v "$OUT/shared:/shared:ro" "$IMAGE" cat /shared/root-secret.txt 2>&1)
P=$(pd run --rm --network none -v "$OUT/shared:/shared:ro" "$IMAGE" cat /shared/root-secret.txt 2>&1)
note "root in the docker container: $D"
note "root in the podman container: $P"
note "Podman's root is $(id -un) on the host, so it gets exactly $(id -un)'s access: none. Inside it the file shows as $(pd run --rm --network none -v "$OUT/shared:/shared:ro" "$IMAGE" stat -c '%U:%G' /shared/root-secret.txt): an outside uid with no mapping."
check "docker's root reads the root-only file" contains "$D" "db password"
check "podman's root is refused" contains "$P" "Permission denied"

step "5. Cleaning up subordinate uids"
pd run --rm --network none --user 1000:1000 -v "$OUT/shared:/shared" "$IMAGE" sh -c 'mkdir /shared/app/cache && touch /shared/app/cache/data'
note "uid 1000 in the container made shared/app/cache/ (owner on the host: $(owner "$OUT/shared/app/cache"))."
RM=$(rm -rf "$OUT/shared/app" 2>&1 | head -1)
note "rm -rf shared/app as $(id -un): ${RM:-removed}"
note "podman unshare runs a command inside the user namespace, where those uids map back to ones $(id -un) controls:"
pd unshare rm -rf "$OUT/shared/app"
note "podman unshare rm -rf shared/app: $([ -e "$OUT/shared/app" ] && echo "still there" || echo removed)"
check "a plain rm cannot remove the container user's folder" contains "$RM" "Permission denied"
check "podman unshare removes it" test ! -e "$OUT/shared/app"

note "finished in $(( $(date +%s) - T0 ))s"
summary "Project 57 - Rootless Podman"
