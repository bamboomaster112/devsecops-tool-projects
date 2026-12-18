#!/usr/bin/env bash
# Project 44 - Ansible hardening, measured: Lynis scores an Ubuntu server, the DevSec os_hardening role
# hardens it over SSH, and Lynis scores it again. A second run of the role changes nothing.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq
OUT="$(out_dir "$HERE")"
NET="kbx-lab44"; APP="kbx44-app"
TARGET_IMAGE="kbx-lab44-target:1"; ANSIBLE_IMAGE="kbx-lab44-ansible:15.1.0"
T0=$(date +%s)

cleanup() { docker rm -f "$APP" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
on_app() { docker exec "$APP" sh -c "$1"; }
lynis() {  # lynis <name>: a Lynis audit on the server; the text and the report data go to out/
  on_app 'cd /opt/lynis && ./lynis audit system --quick --no-colors 2>/dev/null' > "$OUT/lynis-$1.txt"
  docker cp "$APP:/var/log/lynis-report.dat" "$OUT/lynis-$1.dat" >/dev/null
  note "hardening index $(index "$1"), $(grep -c '^warning\[\]=' "$OUT/lynis-$1.dat") warnings, $(grep -c '^suggestion\[\]=' "$OUT/lynis-$1.dat") suggestions, $(grep -o 'Tests performed : [0-9]*' "$OUT/lynis-$1.txt" | grep -o '[0-9]*$') tests"
}
index() { grep '^hardening_index=' "$OUT/lynis-$1.dat" | cut -d= -f2; }
playbook() {  # playbook <name>
  docker run --rm --network "$NET" -v "$OUT/keys:/keys:ro" -v "$HERE:/work:ro" \
    -e ANSIBLE_HOST_KEY_CHECKING=False -e ANSIBLE_PYTHON_INTERPRETER=auto_silent -e ANSIBLE_NOCOLOR=1 \
    "$ANSIBLE_IMAGE" ansible-playbook -i inventory.ini playbook.yml > "$OUT/ansible-$1.txt" 2>&1
}
recap() { grep -A1 '^PLAY RECAP' "$OUT/ansible-$1.txt" | tail -1 | sed -E 's/ +/ /g; s/^/    /'; }
changed() { grep -A1 '^PLAY RECAP' "$OUT/ansible-$1.txt" | tail -1 | grep -o 'changed=[0-9]*' | cut -d= -f2; }

banner "Project 44 - Ansible hardening, measured" \
       "Score a server with Lynis, harden it with the DevSec os_hardening role, and score it again."
fact "The DevSec project publishes hardening roles for Linux, SSH, nginx, MySQL and Windows, with InSpec profiles to test them."
fact "Lynis has audited Unix systems since 2007. Its hardening index is a score out of 100 for the controls it found in place."

step "0. An Ubuntu 24.04 server and an Ansible controller"
for i in "$TARGET_IMAGE:target" "$ANSIBLE_IMAGE:controller"; do
  img="${i%:*}"; df="${i##*:}"
  docker image inspect "$img" >/dev/null 2>&1 || quiet docker build -t "$img" -f "$HERE/$df.Dockerfile" "$HERE"
done
docker network create "$NET" >/dev/null 2>&1
mkdir -p "$OUT/keys"
# ssh-keygen needs a user entry for its uid, so it runs as root and hands the files back to you.
docker run --rm -v "$OUT/keys:/keys" "$ANSIBLE_IMAGE" sh -c "ssh-keygen -q -t ed25519 -N '' -C ansible@kbx -f /keys/id_ed25519 && chown $(id -u):$(id -g) /keys/id_ed25519 /keys/id_ed25519.pub"
docker run -d --name "$APP" --hostname app --network "$NET" "$TARGET_IMAGE" >/dev/null
docker exec -i "$APP" sh -c 'cat > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys' < "$OUT/keys/id_ed25519.pub"
note "kbx44-app: Ubuntu 24.04 with OpenSSH and Lynis 3.1.7. The controller logs in with a key made for this run."
note "Controller: Ansible 15.1.0 (ansible-core $(docker run --rm "$ANSIBLE_IMAGE" sh -c 'ansible --version 2>/dev/null' | head -1 | grep -o '[0-9.]*\]' | tr -d ']')) and devsec.hardening from its 11.0.0 tag."
check "Ansible reaches the server over SSH" bash -c "docker run --rm --network $NET -v '$OUT/keys:/keys:ro' -v '$HERE:/work:ro' -e ANSIBLE_HOST_KEY_CHECKING=False -e ANSIBLE_PYTHON_INTERPRETER=auto_silent $ANSIBLE_IMAGE ansible -i inventory.ini app -m ping 2>/dev/null | grep -q SUCCESS"

step "1. Lynis, before"
lynis before
note "A few of the things it noticed:"
grep -E '^\s+\* (Configure|Disable|Install|Harden|Consider)' "$OUT/lynis-before.txt" | head -5 | cut -c1-110 | sed 's/^ */      /'
SUID_BEFORE=$(on_app 'find / -xdev -perm -4000 -type f 2>/dev/null | wc -l')
check "Lynis wrote a hardening index" test -n "$(index before)"

step "2. The DevSec os_hardening role"
sed -n '/vars:/,/roles:/p' "$HERE/playbook.yml" | grep -E '^\s+os_' | sed 's/^ */      /'
note "auditd and the mount options stay off: a container cannot run auditd or remount /proc, /dev and /tmp."
playbook first
recap first
note "Some of the changes:"
grep -B1 '^changed:' "$OUT/ansible-first.txt" | grep '^TASK' | sed -E 's/^TASK \[devsec.hardening.os_hardening : (.*)\] \**$/      \1/' | head -10 | cut -c1-110
expect_eq "failed tasks" "$(grep -A1 '^PLAY RECAP' "$OUT/ansible-first.txt" | tail -1 | grep -o 'failed=[0-9]*' | cut -d= -f2)" 0

step "3. What is different on the server"
note "/etc/login.defs:     $(on_app "grep -E '^(PASS_MAX_DAYS|UMASK)' /etc/login.defs | tr -s ' \t' ' ' | paste -sd',' | sed 's/,/, /'")"
note "core dumps:          $(on_app "grep -h core /etc/security/limits.d/10.hardcore.conf | head -1 | tr -s ' \t' ' ' | cut -d'#' -f1") (/etc/security/limits.d/10.hardcore.conf)"
note "kernel modules:      $(on_app "grep -c '^install' /etc/modprobe.d/dev-sec.conf") filesystems and protocols set to /bin/true in /etc/modprobe.d/dev-sec.conf"
note "SUID binaries:       $SUID_BEFORE before, $(on_app 'find / -xdev -perm -4000 -type f 2>/dev/null | wc -l') after"
check "core dumps are disabled" bash -c "docker exec $APP grep -Eq 'hard[[:space:]]+core[[:space:]]+0' /etc/security/limits.d/10.hardcore.conf"

step "4. Lynis, after"
lynis after
note "Suggestions resolved by the role:"
comm -23 <(grep '^suggestion\[\]=' "$OUT/lynis-before.dat" | cut -d'|' -f1 | sort -u) \
         <(grep '^suggestion\[\]=' "$OUT/lynis-after.dat" | cut -d'|' -f1 | sort -u) | sed 's/suggestion\[\]=//' | paste -sd' ' | fold -w 104 -s | sed 's/^/      /'
check "the hardening index went up" test "$(index after)" -gt "$(index before)"

step "5. Run the role again"
playbook second
recap second
note "Nothing left to change: the role describes a state, and the server is in it. Run it on a schedule to catch drift."
expect_eq "changed tasks on the second run" "$(changed second)" 0

note "finished in $(( $(date +%s) - T0 ))s; Lynis reports and Ansible output are in out/"
summary "Project 44 - Ansible hardening and Lynis"
