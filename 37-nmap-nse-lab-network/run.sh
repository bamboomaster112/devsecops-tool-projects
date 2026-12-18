#!/usr/bin/env bash
# Project 37 - Nmap and NSE: map a small network that this lab builds itself, find what each host
# exposes, fix it and scan again. Only containers on the lab's own Docker network are scanned.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker python3 jq
OUT="$(out_dir "$HERE")"
NET="kbx-lab37"; SUBNET="192.168.237.0/24"; SCANNER_IP="192.168.237.99"
NMAP_IMAGE="kbx-lab37-nmap:1"; TARGET_IMAGE="kbx-lab37-target:1"
HOSTS=(web files cache bastion); IPS=(192.168.237.10 192.168.237.20 192.168.237.30 192.168.237.40)
SCRIPTS="ftp-anon,ssh-auth-methods,redis-info,http-title,http-server-header"
T0=$(date +%s)

cleanup() { for h in "${HOSTS[@]}"; do docker rm -f "kbx37-$h" >/dev/null 2>&1; done; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
nmap() { docker run --rm --network "$NET" --ip "$SCANNER_IP" "$NMAP_IMAGE" "$@"; }
report() { python3 "$HERE/nmap_report.py" "$@"; }
j() { jq -r "$1" "$2"; }   # j <filter> <json>

write_configs() {  # the four hosts' configs, as found (vulnerable) and as fixed
  mkdir -p "$OUT/conf" "$OUT/srv/www" "$OUT/srv/debug" "$OUT/srv/ftp/pub"
  echo '<h1>Orders</h1>' > "$OUT/srv/www/index.html"
  printf -- '-- orders database dump, 2026-12-01\nINSERT INTO customers VALUES (1, %s);\n' "'demo@example.com'" > "$OUT/srv/debug/backup.sql"
  echo 'id,name,salary' > "$OUT/srv/ftp/pub/payroll-2026.csv"
  for v in vuln fixed; do
    tokens=on; [[ $v == fixed ]] && tokens=off
    printf 'events {}\nhttp {\n  server_tokens %s;\n  server { listen 80; root /srv/www; }\n}\n' "$tokens" > "$OUT/conf/nginx-$v.conf"
    anon=YES; local_ok=NO; [[ $v == fixed ]] && { anon=NO; local_ok=YES; }
    printf 'listen=YES\nbackground=NO\nseccomp_sandbox=NO\nanonymous_enable=%s\nanon_root=/srv/ftp\nlocal_enable=%s\nwrite_enable=NO\npasv_min_port=30000\npasv_max_port=30009\n' \
      "$anon" "$local_ok" > "$OUT/conf/vsftpd-$v.conf"
    pw=yes; root=yes; [[ $v == fixed ]] && { pw=no; root=no; }
    printf 'Port 22\nPermitRootLogin %s\nPasswordAuthentication %s\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n' \
      "$root" "$pw" > "$OUT/conf/sshd-$v.conf"
  done
}

up() {  # up vuln|fixed: (re)start the four hosts with that variant
  local v="$1" web redis
  for h in "${HOSTS[@]}"; do docker rm -f "kbx37-$h" >/dev/null 2>&1; done
  web="nginx -c /conf/nginx-$v.conf && exec python3 -m http.server 8000 --directory /srv/debug"
  [[ $v == fixed ]] && web="exec nginx -c /conf/nginx-$v.conf -g 'daemon off;'"
  redis="exec redis-server --bind 0.0.0.0 --protected-mode no"
  [[ $v == fixed ]] && redis="exec redis-server --bind 0.0.0.0 --requirepass $(rand_alnum 24)"
  run_host() { docker run -d --name "kbx37-$1" --hostname "$1" --network "$NET" --ip "$2" \
    -v "$OUT/conf:/conf:ro" -v "$OUT/srv:/srv:ro" "$TARGET_IMAGE" sh -c "$3" >/dev/null; }
  run_host web 192.168.237.10 "$web"
  # vsftpd refuses a config file that root does not own, so it gets a root-owned copy. On some kernels
  # vsftpd 3.0.5 crashes on Nmap's version probes; a loop restarts it, as a service manager would.
  run_host files 192.168.237.20 "mkdir -p /var/empty && install -o root -m 600 /conf/vsftpd-$v.conf /etc/vsftpd/lab.conf && while :; do vsftpd /etc/vsftpd/lab.conf; echo \"vsftpd exited with code \$?\" >&2; sleep 0.2; done"
  run_host cache 192.168.237.30 "$redis"
  run_host bastion 192.168.237.40 "exec /usr/sbin/sshd -D -e -f /conf/sshd-$v.conf"
  sleep 3
}

banner "Project 37 - Nmap and NSE: map your own lab network" \
       "Find the hosts, the open ports and what each service gives away; fix it and scan again."
fact "Nmap was first released in 1997 by Gordon Lyon (Fyodor). Its Scripting Engine (NSE) runs Lua scripts against each service it finds."
fact "Scan only networks you own or are allowed to test: this lab builds its own network of four containers and scans nothing else."

step "0. A small network of four hosts"
docker image inspect "$NMAP_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$NMAP_IMAGE" -f "$HERE/nmap.Dockerfile" "$HERE"
docker image inspect "$TARGET_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$TARGET_IMAGE" -f "$HERE/target.Dockerfile" "$HERE"
cleanup; docker network create --subnet "$SUBNET" "$NET" >/dev/null
write_configs; up vuln
note "Docker network $NET ($SUBNET); the scanner joins it as $SCANNER_IP."
for i in "${!HOSTS[@]}"; do note "$(printf '%-8s %s' "${HOSTS[$i]}" "${IPS[$i]}")"; done
note "Nmap $(nmap --version | awk 'NR==1 {print $3}') with $(docker run --rm --entrypoint sh "$NMAP_IMAGE" -c 'ls /usr/share/nmap/scripts/*.nse | wc -l') NSE scripts."
check "all four hosts are running" bash -c "test \$(docker ps --filter name=kbx37- -q | wc -l) -eq 4"

step "1. Which hosts are up?"
nmap -sn -n "$SUBNET" --exclude "192.168.237.1,$SCANNER_IP" -oX - > "$OUT/discovery.xml" 2>/dev/null
python3 -c 'import sys,xml.etree.ElementTree as E; [print("    up  " + h.find("address").get("addr")) for h in E.parse(sys.argv[1]).getroot().findall("host") if h.find("status").get("state") == "up"]' "$OUT/discovery.xml"
note "nmap -sn sends no port probes: on a local network it asks with ARP, which every host must answer."
expect_eq "hosts up" "$(grep -c '<status state="up"' "$OUT/discovery.xml")" 4

step "2. Every port, and what is listening"
nmap -n -sS -sV -p- --open -T4 "${IPS[@]}" -oX - > "$OUT/ports-before.xml" 2>/dev/null
report "$OUT/ports-before.xml" --json "$OUT/ports-before.json"
note "-p- checks all 65,535 TCP ports; -sV talks to each open one to name the product and version."
crashes=$(docker logs kbx37-files 2>&1 | grep -c 'vsftpd exited' || true)
[[ "$crashes" -gt 0 ]] && note "vsftpd crashed $crashes time(s) during the version scan and was restarted: probes can knock over a fragile service."
expect_eq "open ports" "$(jq length "$OUT/ports-before.json")" 5
check "the debug web server on port 8000 is found" jqt '."192.168.237.10:8000"' "$OUT/ports-before.json"

step "3. What the services give away (NSE)"
nmap --script-help "$SCRIPTS" 2>/dev/null | awk '/^[a-z-]+$/ {s=$1} /^Categories:/ {sub(/^Categories: /,""); printf "    %-20s %s\n", s, $0}'
nmap -n -sV -p 21,22,80,6379,8000 --script "$SCRIPTS" "${IPS[@]}" -oX - > "$OUT/nse-before.xml" 2>/dev/null
report "$OUT/nse-before.xml" --json "$OUT/nse-before.json"
B="$OUT/nse-before.json"
check "files: anonymous FTP login allowed" bash -c "jq -r '.\"192.168.237.20:21\".scripts[\"ftp-anon\"] // \"\"' '$B' | grep -q 'Anonymous FTP login allowed'"
check "cache: redis answers INFO without a password" bash -c "jq -r '.\"192.168.237.30:6379\".scripts[\"redis-info\"] // \"\"' '$B' | grep -q 'Version'"
check "bastion: password login is offered" bash -c "jq -r '.\"192.168.237.40:22\".scripts[\"ssh-auth-methods\"] // \"\"' '$B' | grep -q 'password'"
check "web: the debug server lists its directory" bash -c "jq -r '.\"192.168.237.10:8000\".scripts[\"http-title\"] // \"\"' '$B' | grep -q 'Directory listing'"
check "web: nginx shows its version" bash -c "jq -r '.\"192.168.237.10:80\".scripts[\"http-server-header\"] // \"\"' '$B' | grep -q 'nginx/'"

step "4. Fix the hosts and scan again"
note "web: no debug server, server_tokens off.  files: no anonymous login.  cache: a password (requirepass)."
note "bastion: keys only, no root login."
up fixed
nmap -n -sS -sV -p- --open -T4 "${IPS[@]}" -oX - > "$OUT/ports-after.xml" 2>/dev/null
nmap -n -sV -p 21,22,80,6379,8000 --open --script "$SCRIPTS" "${IPS[@]}" -oX - > "$OUT/nse-after.xml" 2>/dev/null
report "$OUT/ports-after.xml" --json "$OUT/ports-after.json" >/dev/null
report "$OUT/nse-after.xml" --json "$OUT/nse-after.json"
A="$OUT/nse-after.json"
note "Before and after, port by port:"
jq -rn --slurpfile b "$OUT/ports-before.json" --slurpfile a "$OUT/ports-after.json" \
  '$b[0] | keys[] as $k | "    \($k)  \(if $a[0][$k] then "still open" else "closed" end)"'
expect_eq "open ports after the fix" "$(jq length "$OUT/ports-after.json")" 4
check "files: no anonymous FTP" bash -c "! jq -r '.\"192.168.237.20:21\".scripts[\"ftp-anon\"] // \"\"' '$A' | grep -q 'allowed'"
check "cache: redis gives nothing without the password" bash -c "! jq -r '.\"192.168.237.30:6379\".scripts[\"redis-info\"] // \"\"' '$A' | grep -q 'Version'"
check "bastion: public keys only" bash -c "jq -r '.\"192.168.237.40:22\".scripts[\"ssh-auth-methods\"] // \"\"' '$A' | grep -q publickey && ! jq -r '.\"192.168.237.40:22\".scripts[\"ssh-auth-methods\"] // \"\"' '$A' | grep -q password"
check "web: nginx no longer shows its version" bash -c "! jq -r '.\"192.168.237.10:80\".scripts[\"http-server-header\"] // \"\"' '$A' | grep -q 'nginx/'"
note "-sV still names nginx and OpenSSH from how they answer: hiding the banner slows an attacker, it does not hide the product."

note "finished in $(( $(date +%s) - T0 ))s; the XML reports and their JSON summaries are in out/"
summary "Project 37 - Nmap and NSE"
