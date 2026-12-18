#!/usr/bin/env bash
# Project 55 - Seccomp and AppArmor: deny the syscall. What Docker's default seccomp and AppArmor profiles
# block, then a seccomp profile built from a trace of the app, which allows only the calls the app makes.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker python3
OUT="$(out_dir "$HERE")"
APP_IMAGE="kbx55-app:1"; BASE="alpine:3.22"; NET="kbx55-net"
MOBY_PROFILES="4b8214fc4971e06172938a1f1554ccff6647ee80"   # moby/profiles seccomp/v0.3.0
T0=$(date +%s)

cleanup() { docker rm -f kbx55-trace kbx55-tight kbx55-broken >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
in_box() { docker run --rm "$@" 2>&1 | head -1; }   # in_box [docker options] image command: first line of output
fetch_page() { docker run --rm --network "$NET" "$BASE" wget -qO- -T 3 "http://$1:8080/${2:-}" 2>&1 | head -1; }
wait_page() { for _ in $(seq 40); do fetch_page "$1" | grep -q 'status page' && return 0; sleep 0.5; done; return 1; }
has_eperm() { grep -q 'Operation not permitted' <<< "$1"; }
says_mounted() { grep -q mounted <<< "$1"; }
not() { ! "$@"; }
attempt() {  # attempt <container> <command>: run it in the container, print the first line and keep it in $GOT
  GOT="$(timeout 5 docker exec "$1" sh -c "$2" 2>&1 | head -1)"; [ -n "$GOT" ] || GOT="(still running after 5 s)"
  printf '      %-30s %s\n' "$2" "$GOT"
}

banner "Project 55 - Seccomp and AppArmor: deny the syscall" \
       "What the default profiles block, then a seccomp profile built from a trace that allows only what the app does."
fact "Seccomp filters system calls in the kernel: a blocked call never runs, it just returns an error to the program."
fact "--privileged turns both seccomp and AppArmor off for a container, along with every other default protection."

step "0. The app and the host"
docker image inspect "$APP_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$APP_IMAGE" -f "$HERE/app.Dockerfile" "$HERE"
docker image inspect "$BASE" >/dev/null 2>&1 || quiet docker pull "$BASE"
docker network rm "$NET" >/dev/null 2>&1; docker network create "$NET" >/dev/null
APPARMOR=no; docker info --format '{{.SecurityOptions}}' | grep -q apparmor && APPARMOR=yes
note "kbx55-app: BusyBox httpd serving one status page, on Alpine 3.22."
note "This host: kernel $(uname -r), Docker $(docker version --format '{{.Server.Version}}'), security options: $(docker info --format '{{join .SecurityOptions " "}}')"
check "the app image is ready" quiet docker image inspect "$APP_IMAGE"

step "1. Docker's default seccomp profile"
note "Seccomp mode of PID 1 (2 = filter on, 0 = off):"
note "  default:                       $(in_box "$BASE" grep Seccomp: /proc/1/status)"
note "  --security-opt seccomp=unconfined: $(in_box --security-opt seccomp=unconfined "$BASE" grep Seccomp: /proc/1/status)"
note "unshare creates new namespaces, the first step of many container escapes:"
U1="$(in_box "$BASE" unshare -U id)"; U2="$(in_box "$BASE" unshare -m true)"
note "  default, unshare -U (user namespace):  $U1"
note "  default, unshare -m (mount namespace): $U2"
note "  unconfined, unshare -U:                $(in_box --security-opt seccomp=unconfined "$BASE" unshare -U id | cut -c1-60)"
check "the default profile blocks unshare -U" has_eperm "$U1"
check "the default profile blocks unshare -m" has_eperm "$U2"

step "2. AppArmor: the docker-default profile"
if [ "$APPARMOR" = yes ]; then
  note "Profile of PID 1: $(in_box "$BASE" sh -c 'cat /proc/1/attr/apparmor/current 2>/dev/null || cat /proc/1/attr/current')"
  M1="$(in_box --cap-add SYS_ADMIN "$BASE" sh -c 'mount -t tmpfs none /mnt && echo mounted')"
  M2="$(in_box --cap-add SYS_ADMIN --security-opt apparmor=unconfined "$BASE" sh -c 'mount -t tmpfs none /mnt && echo mounted')"
  note "mount with CAP_SYS_ADMIN added:                $M1"
  note "the same with --security-opt apparmor=unconfined: $M2"
  note "Seccomp allows mount once the container has CAP_SYS_ADMIN; docker-default still denies it."
  check "docker-default denies mount even with CAP_SYS_ADMIN" not says_mounted "$M1"
  check "without AppArmor the same container can mount" says_mounted "$M2"
else
  M0="$(in_box "$BASE" sh -c 'mount -t tmpfs none /mnt && echo mounted')"
  M1="$(in_box --cap-add SYS_ADMIN "$BASE" sh -c 'mount -t tmpfs none /mnt && echo mounted')"
  note "This host has no AppArmor, so only capabilities stand between a container and mount:"
  note "  default:               $M0"
  note "  with CAP_SYS_ADMIN:    $M1"
  note "On Ubuntu with AppArmor, docker-default denies the second one too."
  check "without CAP_SYS_ADMIN mount is denied" not says_mounted "$M0"
  check "with CAP_SYS_ADMIN and no AppArmor, mount works" says_mounted "$M1"
fi

step "3. Trace the app's system calls"
docker run -d --name kbx55-trace --network "$NET" --cap-add SYS_PTRACE -v "$OUT:/out" "$APP_IMAGE" \
  strace -f -qq -o /out/trace.txt httpd -f -p 8080 -h /www >/dev/null
wait_page kbx55-trace
for _ in 1 2 3; do fetch_page kbx55-trace >/dev/null; fetch_page kbx55-trace missing >/dev/null; done
# Stop the server, not strace: strace then exits on its own and writes out the whole trace.
docker exec kbx55-trace pkill -x httpd; docker wait kbx55-trace >/dev/null; docker rm kbx55-trace >/dev/null
python3 "$HERE/make_profile.py" "$OUT/trace.txt" --names > "$OUT/syscalls.txt"
note "strace -f under CAP_SYS_PTRACE while serving 3 pages and 3 not-found errors: $(wc -l < "$OUT/syscalls.txt") distinct system calls."
note "  $(paste -sd' ' "$OUT/syscalls.txt")"
check "the server accepts connections and forks a child for each" bash -c "grep -qx accept '$OUT/syscalls.txt' && grep -qx fork '$OUT/syscalls.txt'"
check "the server never opens an outbound connection" bash -c "! grep -qx connect '$OUT/syscalls.txt'"

step "4. A profile from the trace"
python3 "$HERE/make_profile.py" "$OUT/trace.txt" "$HERE/runc-start.txt" > "$OUT/tight.json"
TIGHT=$(python3 -c "import json; print(len(json.load(open('$OUT/tight.json'))['syscalls'][0]['names']))")
DEFAULT=$(curl -fsSL "https://raw.githubusercontent.com/moby/profiles/$MOBY_PROFILES/seccomp/default.json" 2>/dev/null |
  python3 -c "import json, sys; print(len({n for s in json.load(sys.stdin)['syscalls'] if s['action'] == 'SCMP_ACT_ALLOW' for n in s['names']}))" 2>/dev/null || echo "?")
note "tight.json allows $TIGHT system calls: the traced ones plus $(grep -cv '^#' "$HERE/runc-start.txt") that runc needs to start the app."
note "Docker's default profile (moby/profiles seccomp/v0.3.0) names $DEFAULT allowed calls across architectures and capabilities."
note "Everything else returns EPERM: defaultAction SCMP_ACT_ERRNO, defaultErrnoRet 1."
expect_ge "system calls in the tight profile" "$TIGHT" 30

step "5. The app under the tight profile"
timeout 60 docker run -d --name kbx55-tight --network "$NET" --security-opt "seccomp=$OUT/tight.json" "$APP_IMAGE" >/dev/null
wait_page kbx55-tight
note "GET /: $(fetch_page kbx55-tight)"
note "Commands an attacker with a shell in the container would try:"
attempt kbx55-tight "wget -qO- -T 3 http://1.1.1.1/"; OUTBOUND="$GOT"
attempt kbx55-tight "chmod 777 /www"; CHMOD="$GOT"
attempt kbx55-tight "touch /tmp/x"
attempt kbx55-tight "unshare -U id"; UNSHARE="$GOT"
attempt kbx55-tight "ls -l /www"
attempt kbx55-tight "cat /www/index.html"
attempt kbx55-tight "nc -l -p 9000"
note "A reverse shell needs connect(), which the server never calls, so it fails. A bind shell on a new port would"
note "still work: the server listens, so listen() is allowed. A profile allows what the app does, and nothing else."
check "the app still serves its page" bash -c "docker run --rm --network $NET $BASE wget -qO- -T 3 http://kbx55-tight:8080/ 2>&1 | grep -q 'status page'"
check "outbound connections are blocked" has_eperm "$OUTBOUND"
check "chmod is blocked" has_eperm "$CHMOD"
check "unshare is blocked" has_eperm "$UNSHARE"

step "6. Too tight: trace the real workload"
python3 "$HERE/make_profile.py" "$OUT/trace.txt" "$HERE/runc-start.txt" --without accept > "$OUT/broken.json"
timeout 60 docker run -d --name kbx55-broken --network "$NET" --security-opt "seccomp=$OUT/broken.json" "$APP_IMAGE" >/dev/null; sleep 2
note "The same profile without accept: the container is $(docker inspect -f '{{.State.Status}}' kbx55-broken), and GET / gives: $(fetch_page kbx55-broken)"
note "A trace that misses a code path (an error page, a reload, a health check) breaks the app in production. Trace the"
note "real traffic, including errors, or run the profile with SCMP_ACT_LOG first and read the kernel log before enforcing."
check "without accept the page cannot be served" bash -c "! docker run --rm --network $NET $BASE wget -qO- -T 3 http://kbx55-broken:8080/ 2>/dev/null | grep -q 'status page'"

note "finished in $(( $(date +%s) - T0 ))s; trace.txt, tight.json and broken.json are in out/"
summary "Project 55 - Seccomp and AppArmor: deny the syscall"
