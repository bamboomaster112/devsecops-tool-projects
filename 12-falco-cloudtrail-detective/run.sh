#!/usr/bin/env bash
# Project 12 - Falco: the CloudTrail detective.
# Falco is best known for watching system calls. With its plugin system it can read other
# event streams too. Here it reads a day of AWS CloudTrail logs and finds a night-time intrusion,
# with no kernel driver, no privileges and no AWS account.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need docker jq python3
OUT="$(out_dir "$HERE")"
FALCO_IMAGE="${FALCO_IMAGE:-falcosecurity/falco:0.45.2}"
PLUGINS="$HOME/.kbx/falco-plugins"
start=$(date +%s)

banner "Project 12 - Falco: the CloudTrail detective" \
  "Falco reads AWS audit logs and reconstructs a 5-minute intrusion from 13 events."
fact "Falco was created by Sysdig in 2016 and became a CNCF graduated project on 29 February 2024."
fact "Plugins (2021) let the same rule engine read cloud audit logs, not just Linux system calls."

step "0. Prerequisites"
for so in libcloudtrail.so libjson.so; do
  check "plugin $so is installed (setup/install-extras.sh)" test -s "$PLUGINS/$so"
done
docker image inspect "$FALCO_IMAGE" >/dev/null 2>&1 || docker pull -q "$FALCO_IMAGE" >/dev/null
note "This Falco runs with engine.kind=nodriver: no kernel access, no --privileged, so it cannot"
note "touch the platform's own Falco service. It reads files and exits."

step "1. Write the logs: a normal day, then a busy night"
python3 "$HERE/make_trail.py" "$OUT/logs"

step "2. Run Falco over them"
# HOST_ROOT=/ points Falco's process table at the container's own /proc (it never sees the
# host's), and --disable-source syscall turns the system-call source off completely.
docker run --rm --network none -e HOST_ROOT=/ \
  -v "$HERE/falco.yaml:/kbx/falco.yaml:ro" \
  -v "$HERE/rules:/kbx/rules:ro" \
  -v "$PLUGINS:/kbx/plugins:ro" \
  -v "$OUT/logs:/kbx/logs:ro" \
  --entrypoint /usr/bin/falco "$FALCO_IMAGE" -c /kbx/falco.yaml --disable-source syscall \
  > "$OUT/alerts.jsonl" 2> "$OUT/falco.log"
rc=$?
grep -E 'Loading plugin|Loading rules|Events detected|Rule counts|Triggered rules' "$OUT/falco.log" | sed 's/^/    /' | head -8
grep '^{' "$OUT/alerts.jsonl" > "$OUT/alerts.clean.jsonl" || true
expect_eq "falco exit code" "$rc" "0"

step "3. The timeline Falco reconstructed"
jq -r '"    \(.output_fields["ct.time"] // .time | .[11:19])  \(.priority | .[0:8])  \(.rule | sub("^KBX "; ""))"' \
  "$OUT/alerts.clean.jsonl" 2>/dev/null
echo
jq -r '"    \(.output)"' "$OUT/alerts.clean.jsonl" 2>/dev/null | cut -c1-150

step "4. Checks"
for rule in "KBX Root Console Login Without MFA" "KBX Access Key Created" "KBX Secret Read From Outside The Office" \
            "KBX S3 Bucket Made Public" "KBX Security Group Opened To The Internet" "KBX CloudTrail Logging Stopped"; do
  expect_eq "$rule" "$(jq -s --arg r "$rule" '[.[] | select(.rule == $r)] | length' "$OUT/alerts.clean.jsonl")" "1"
done
expect_eq "alerts raised by the 6 normal daytime events" \
  "$(jq -s '[.[] | select(.output_fields["ct.srcip"] == "198.51.100.10")] | length' "$OUT/alerts.clean.jsonl")" "0"
expect_eq "alerts in total (one per attacker step, nothing else)" "$(wc -l < "$OUT/alerts.clean.jsonl" | tr -d ' ')" "6"
note "The attacker's DescribeInstances call raised nothing: reading is normal. Rules target what"
note "changes access, exposure and evidence. That is what keeps alerts few and worth waking up for."

note "finished in $(( $(date +%s) - start ))s; alerts are in out/alerts.clean.jsonl"
summary "Project 12 - Falco"
