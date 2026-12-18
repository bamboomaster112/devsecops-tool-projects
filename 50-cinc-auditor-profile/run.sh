#!/usr/bin/env bash
# Project 50 - CinC Auditor: your first compliance profile. Six controls for SSH settings, accounts, file
# permissions and packages, each with an impact score, run against a server container; then fix and re-run.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq
OUT="$(out_dir "$HERE")"
SERVER="kbx50-server"
AUDITOR_IMAGE="cincproject/auditor:7.3.4"; TARGET_IMAGE="kbx-lab50-target:1"
T0=$(date +%s)

cleanup() { docker rm -f "$SERVER" >/dev/null 2>&1; }
trap cleanup EXIT
auditor() {  # the auditor reaches the server through the Docker socket (the train-docker transport)
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$OUT/profile:/profile" "$AUDITOR_IMAGE" "$@"
}
audit() {  # audit <name>: JSON report in out/, exit code returned (0 all passed, 100 failures, 101 skipped only)
  auditor exec /profile -t "docker://$SERVER" --reporter json --no-color > "$OUT/$1.json" 2>"$OUT/$1.err"
}
table() {
  jq -r '.profiles[0].controls[] | [.id, (.impact | tostring), (if ([.results[].status] | index("failed")) then "FAIL" else "pass" end), .title] | @tsv' "$OUT/$1.json" |
    sort | awk -F'\t' '{printf "    %-13s %-4s %-5s %s\n", $1, $2, $3, $4}'
}
score() {  # impact-weighted share of controls that pass
  jq -r '[.profiles[0].controls[] | {i: .impact, ok: ([.results[].status] | index("failed") | not)}] |
    ((map(select(.ok) | .i) | add // 0) / (map(.i) | add) * 100 | floor)' "$OUT/$1.json"
}

banner "Project 50 - CinC Auditor: your first compliance profile" \
       "Write a baseline as code: six controls with impact scores, run against a server, fixed, and run again."
fact "CinC Auditor is the community build of Chef InSpec, from the same source code, under the Apache 2.0 licence."
fact "A control's impact runs from 0.0 to 1.0: 0.7 and above is high, 0.4 to 0.69 medium, below 0.4 low."

step "0. The profile and the server"
docker image inspect "$AUDITOR_IMAGE" >/dev/null 2>&1 || quiet docker pull "$AUDITOR_IMAGE"
docker image inspect "$TARGET_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$TARGET_IMAGE" -f "$HERE/target.Dockerfile" "$HERE"
cp -r "$HERE/kbx-baseline" "$OUT/profile"   # the auditor writes inspec.lock into the profile folder
docker run -d --name "$SERVER" "$TARGET_IMAGE" >/dev/null
note "kbx-baseline/inspec.yml names the profile; controls/ssh.rb and controls/accounts.rb hold six controls."
note "kbx50-server: Ubuntu 24.04 with SSH, as a busy admin left it."
auditor check /profile --no-color > "$OUT/check.txt" 2>&1
check "cinc-auditor check: the profile is valid" grep -q 'Valid.*true' "$OUT/check.txt"

step "1. Audit the server"
audit before; rc=$?
table before
note "Exit code $rc (100 means at least one control failed). Impact-weighted score: $(score before)%."
expect_eq "exit code" "$rc" 100
expect_eq "failed controls" "$(jq '[.profiles[0].controls[] | select([.results[].status] | index("failed"))] | length' "$OUT/before.json")" 6

step "2. What each failure says"
jq -r '.profiles[0].controls[] | .id as $id | .results[] | select(.status == "failed") | "    \($id): \(.code_desc | .[0:70])"' "$OUT/before.json" | sort -u | head -8
note "Every control also carries tags (here NIST 800-53 and CIS references), so a report maps to the standard."

step "3. Fix the server and audit again"
docker exec "$SERVER" sed -i 's/^PermitRootLogin .*/PermitRootLogin no/; s/^PasswordAuthentication .*/PasswordAuthentication no/; s/^X11Forwarding .*/X11Forwarding no/' /etc/ssh/sshd_config
docker exec "$SERVER" sh -c "sed -i '/^svc-backup:/d' /etc/passwd /etc/shadow && chown root:shadow /etc/shadow && chmod 0640 /etc/shadow"
docker exec "$SERVER" sh -c "dpkg --purge telnet >/dev/null 2>&1"
note "/etc/ssh/sshd_config set to no for all three; the second UID 0 account removed; /etc/shadow 0640 root:shadow; telnet purged."
audit after; rc=$?
table after
note "Exit code $rc. Impact-weighted score: $(score after)%."
expect_eq "exit code" "$rc" 0
expect_eq "score after the fix" "$(score after)" 100

note "finished in $(( $(date +%s) - T0 ))s; both JSON reports are in out/"
summary "Project 50 - CinC Auditor profile"
