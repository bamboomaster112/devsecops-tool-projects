#!/usr/bin/env bash
# Project 40 - ZAP baseline on Juice Shop, with a rules file: a passive scan as a CI gate, where the
# team's rules file decides which alerts fail the build, which only warn, and which are ignored.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq python3
OUT="$(out_dir "$HERE")"
NET="kbx-lab40"
ZAP_IMAGE="kbx-zap:2.17.1"; JUICE_IMAGE="bkimminich/juice-shop:v20.5.0"; NGINX_IMAGE="nginx:1.28-alpine"
T0=$(date +%s)

cleanup() { docker rm -f juice-shop shop >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
zap() {  # zap <target url> <report name>: the Automation Framework plan, passive only
  cp "$HERE/plan.yaml" "$OUT/plan.yaml"
  docker run --rm --network "$NET" -u "$(id -u):$(id -g)" -e HOME=/tmp -e TARGET="$1" -e REPORT="$2.json" \
    -v "$OUT:/zap/wrk" "$ZAP_IMAGE" zap.sh -cmd -dir /tmp/zap-home -autorun /zap/wrk/plan.yaml > "$OUT/$2.log" 2>&1
  note "$(grep -o 'spider found [0-9]* URLs' "$OUT/$2.log"), then the passive scan; report out/$2.json"
}
gate() { python3 "$HERE/zap_gate.py" "$HERE/rules.conf" "$OUT/$1.json"; }
proxy() {  # proxy <config>: nginx in front of Juice Shop on port 8080
  docker rm -f shop >/dev/null 2>&1
  docker run -d --name shop --network "$NET" -v "$HERE/$1:/etc/nginx/conf.d/default.conf:ro" "$NGINX_IMAGE" >/dev/null && sleep 1
}

banner "Project 40 - ZAP baseline on Juice Shop, with a rules file" \
       "A passive scan in CI, and a rules file that marks each kind of alert as FAIL, WARN or IGNORE."
fact "OWASP Juice Shop has over 100 hacking challenges; it is built to be insecure, which makes it a good target for scanners."
fact "A baseline scan only spiders and watches the traffic: it sends no attacks, so it is safe to run against production."

step "0. Juice Shop, ZAP and the rules file"
docker image inspect "$ZAP_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$ZAP_IMAGE" -f "$HERE/zap.Dockerfile" "$HERE"
for img in "$JUICE_IMAGE" "$NGINX_IMAGE"; do docker image inspect "$img" >/dev/null 2>&1 || quiet docker pull "$img"; done
docker network create "$NET" >/dev/null 2>&1
docker run -d --name juice-shop --network "$NET" "$JUICE_IMAGE" >/dev/null
for _ in $(seq 60); do docker run --rm --network "$NET" "$NGINX_IMAGE" wget -qO- http://juice-shop:3000/ >/dev/null 2>&1 && break; sleep 2; done
note "Juice Shop 20.5.0 at http://juice-shop:3000; ZAP 2.17.1 (bare image plus the beta passive rules)."
note "rules.conf, the team's rules file (the format zap-baseline.py reads with -c):"
grep -v '^#' "$HERE/rules.conf" | awk -F'\t' '{printf "      %s  %-6s %s\n", $1, $2, $3}' | cut -c1-118
check "Juice Shop is up" bash -c "docker run --rm --network $NET $NGINX_IMAGE wget -qO- http://juice-shop:3000/ | grep -qi 'juice'"

step "1. Baseline scan of Juice Shop as it is"
zap http://juice-shop:3000 scan-1
gate scan-1; rc1=$?
note "gate exit code $rc1 (1 = a FAIL rule has alerts, 2 = WARN only, 0 = clean), as zap-baseline.py would exit."
expect_eq "gate exit code" "$rc1" 1
check "CSP missing and the CORS wildcard are FAIL" bash -c "python3 '$HERE/zap_gate.py' '$HERE/rules.conf' '$OUT/scan-1.json' | grep -E 'FAIL-NEW +10038' >/dev/null && python3 '$HERE/zap_gate.py' '$HERE/rules.conf' '$OUT/scan-1.json' | grep -qE 'FAIL-NEW +10098'"

step "2. First fix: a reverse proxy adds the headers"
proxy proxy-v1.conf
grep -E 'add_header|hide_header' "$HERE/proxy-v1.conf" | sed -E 's/^ +/      /' | cut -c1-118
zap http://shop:8080 scan-2
gate scan-2; rc2=$?
note "The two FAIL alerts are gone, but the proxy brought its own: nginx shows its version, and the new CSP"
note "has gaps (no form-action). Alerts from a rule the file does not list are WARN, so they show without failing."
expect_eq "gate exit code" "$rc2" 1
check "the proxy's version banner is FAIL" bash -c "python3 '$HERE/zap_gate.py' '$HERE/rules.conf' '$OUT/scan-2.json' | grep -qE 'FAIL-NEW +10036'"

step "3. Second fix: no banner, a fuller policy"
proxy proxy-v2.conf
grep -E 'server_tokens|Content-Security' "$HERE/proxy-v2.conf" | sed -E 's/^ +/      /' | cut -c1-118
zap http://shop:8080 scan-3
gate scan-3; rc3=$?
note "No FAIL alerts. The remaining WARN alerts are accepted risks: 'unsafe-inline' styles for Angular Material"
note "(SEC-311), and cross-origin isolation headers that are not in the rules file yet."
note "The nginx known-vulnerabilities alert is gone because ZAP can no longer see the version: keep nginx patched anyway."
expect_eq "gate exit code (WARN only)" "$rc3" 2
check "no FAIL alerts" bash -c "! python3 '$HERE/zap_gate.py' '$HERE/rules.conf' '$OUT/scan-3.json' | grep -q '^ *FAIL-NEW '"

note "finished in $(( $(date +%s) - T0 ))s; ZAP's JSON reports and logs are in out/"
summary "Project 40 - ZAP baseline with a rules file"
