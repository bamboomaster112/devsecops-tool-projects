#!/usr/bin/env bash
# Project 27 - njsscan: Node.js and Express pitfalls, each one proven against the running app.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq curl
OUT="$(out_dir "$HERE")"
IMAGE="kbx-njsscan:1.0.2"
PORT=3027
URL="http://127.0.0.1:$PORT"
T0=$(date +%s)
ensure_ci_image
trap 'docker rm -f kbx-lab27 >/dev/null 2>&1' EXIT

# njsscan <dir> <args...>: njsscan in its container, on that app folder
njsscan() { local d="$1"; shift
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$d:/w" -w /w "$IMAGE" "$@" .
}
table() {  # table <njsscan.json>: one line per rule; the session cookie rules are folded into one line
  jq -r '.nodejs | to_entries | map({rule: .key, sev: .value.metadata.severity,
           loc: ([.value.files[]? | "\(.file_path):\(.match_lines[0])"] | first // "(missing)")}) |
         (map(select(.rule | startswith("cookie_session") | not)) | sort_by(.sev)[] | [.rule, .sev, .loc] | @tsv),
         (map(select(.rule | startswith("cookie_session"))) | select(length > 0) |
          ["cookie_session_* (\(length) rules)", ([.[].sev] | unique | join("/")), .[0].loc] | @tsv)' "$1" |
    while IFS=$'\t' read -r r s l; do printf '    %-32s %-14s %s\n' "$r" "$s" "$l"; done
}
start_app() {  # start_app <dir>: run the app in the job image, published on 127.0.0.1 only
  docker rm -f kbx-lab27 >/dev/null 2>&1
  docker run -d --name kbx-lab27 --user "$(id -u):$(id -g)" -e HOME=/tmp -p "127.0.0.1:$PORT:3000" \
    -v "$1:/w" -w /w "$KBX_CI_IMAGE" node server.js >/dev/null
  for _ in $(seq 1 30); do curl -fs -o /dev/null "$URL/hello?name=x" && return 0; sleep 0.5; done; return 1
}
proofs() {  # proofs <label>: five attacks against the running app, one line each
  local r
  r=$(curl -s "$URL/hello?name=%3Cscript%3Ealert(1)%3C/script%3E")
  verdict xss "[[ '$r' == *'<script>alert(1)</script>'* ]]" "the reply contains <script>alert(1)</script>" "the name comes back escaped"
  r=$(curl -s --get --data-urlencode "url=x; id" "$URL/repo-check")
  verdict command-injection "grep -q 'uid=' <<<'$r'" "url=\"x; id\" ran id: $(grep -o 'uid=[^ ]*' <<<"$r")" "$(head -c 40 <<<"$r")"
  r=$(curl -s "$URL/reports/..%2Fserver.js")
  verdict path-traversal "grep -q 'jwt.sign' <<<'$r'" "/reports/..%2Fserver.js returned the source, JWT secret included" "$(head -c 40 <<<"$r")"
  r=$(curl -s --get --data-urlencode "expr=require('child_process').execSync('id').toString()" "$URL/calc")
  verdict code-injection "grep -q 'uid=' <<<'$r'" "expr=require('child_process')... ran id: $(grep -o 'uid=[^ ]*' <<<"$r")" "$(head -c 40 <<<"$r")"
  r=$(curl -s -o /dev/null -w '%{redirect_url}' "$URL/login/done?next=https://evil.example/login")
  verdict open-redirect "[[ '$r' == https://evil.example* ]]" "next=https://evil.example/login sends the user there" "redirects to ${r#$URL}"
}
verdict() {  # verdict <name> <test> <exploited text> <blocked text>
  if eval "$2" 2>/dev/null; then printf '    %-18s %-10s %s\n' "$1" EXPLOITED "$3"; echo EXPLOITED >> "$OUT/proofs-$LABEL.txt"
  else printf '    %-18s %-10s %s\n' "$1" BLOCKED "$4"; echo BLOCKED >> "$OUT/proofs-$LABEL.txt"; fi
}

banner "Project 27 - njsscan: Node.js and Express pitfalls" \
       "A Node-specific scanner, then the same five bugs exploited against the running app, then fixed."
fact "njsscan is by Ajin Abraham, the author of MobSF. Its rules run on Semgrep and libsast, written for Node.js and Express."
fact "eval() and child_process.exec() hand a string to a JavaScript engine or a shell: in a web handler, that string is the attacker's."

step "0. A small CI dashboard with six handlers"
cp -r "$HERE/app" "$HERE/app-fixed" "$OUT/"
grep -nE '^app\.(get|post)|^function' "$OUT/app/server.js" | sed -E 's/^([0-9]+):/    server.js:\1  /; s/, \(req, res\) => \{$//'
docker image inspect "$IMAGE" >/dev/null 2>&1 || quiet docker build -t "$IMAGE" -f "$HERE/njsscan.Dockerfile" "$HERE"
(cd "$OUT/app" && in_node npm ci --no-audit --silent) > "$OUT/npm-ci.log" 2>&1; rc1=$?
(cd "$OUT/app-fixed" && in_node npm ci --no-audit --silent) >> "$OUT/npm-ci.log" 2>&1; rc2=$?
expect_eq "npm ci for both versions of the app" "$rc1$rc2" 00

step "1. njsscan with its default rules"
njsscan "$OUT/app" --json -o /w/njsscan.json >/dev/null 2>&1; rc=$?
mv "$OUT/app/njsscan.json" "$OUT/njsscan-default.json"
table "$OUT/njsscan-default.json"
note "$(jq '.nodejs | length' "$OUT/njsscan-default.json") rules matched, $(jq '[.nodejs[] | select(.metadata.severity == "ERROR")] | length' "$OUT/njsscan-default.json") of them errors; njsscan exit code $rc"
expect_eq "njsscan exit code" "$rc" 1
expect_eq "ERROR findings" "$(jq '[.nodejs[] | select(.metadata.severity == "ERROR")] | length' "$OUT/njsscan-default.json")" 5

step "2. Proof: the same bugs, exploited against the running app"
start_app "$OUT/app"; up=$?
note "app running in a container on $URL (127.0.0.1 only)"
LABEL=vulnerable proofs
expect_eq "the app started" "$up" 0
expect_eq "attacks that worked" "$(grep -c EXPLOITED "$OUT/proofs-vulnerable.txt")" 5

step "3. What is not there: --missing-controls"
njsscan "$OUT/app" --missing-controls --json -o /w/njsscan.json >/dev/null 2>&1
mv "$OUT/app/njsscan.json" "$OUT/njsscan-controls.json"
note "rules added by --missing-controls:"
jq -r --slurpfile d "$OUT/njsscan-default.json" '($d[0].nodejs | keys) as $k | .nodejs | keys - $k | join(", ")' "$OUT/njsscan-controls.json" | fold -s -w 100 | sed 's/^/      /'
note "No Helmet means no security headers, and the X-Powered-By header announces Express."
note "No rate limit means /token and /repo-check can be hammered. No CSRF protection on a cookie session."
check "Helmet, rate limiting and CSRF are reported as missing" jqt '.nodejs | has("helmet_header_x_powered_by") and has("rate_limit_control") and has("anti_csrf_control")' "$OUT/njsscan-controls.json"

step "4. The fixes, and a .njsscan file that records decisions"
printf '    %-18s %s\n' xss "text/plain reply, HTML-escaped name" \
  command-injection "execFile(\"git\", [..., url]) after an https URL check: no shell" \
  path-traversal "res.sendFile(name, { root: files }): send refuses .. outside the root" \
  code-injection "no eval: /calc?a=6&op=*&b=7 with a table of four operators" \
  open-redirect "only paths that start with a single / are followed" \
  "secrets, md5" "JWT and session secrets from the environment; scrypt with a salt"
note "plus helmet(), express-rate-limit, and a session cookie that is secure, httpOnly and SameSite=strict."
note ".njsscan: ignore node_modules, report WARNING and ERROR only, and one rule left out on purpose:"
grep -E '^# anti_csrf|^# so a' "$OUT/app-fixed/.njsscan" | sed 's/^# /      /'
note "server.js keeps one inline suppression with its reason:"
grep -h 'njsscan-ignore' "$OUT/app-fixed/server.js" | sed 's/^ */      /'
njsscan "$OUT/app-fixed" --missing-controls -c /w/.njsscan --json -o /w/njsscan.json >/dev/null 2>&1; rc=$?
mv "$OUT/app-fixed/njsscan.json" "$OUT/njsscan-fixed.json"
note "njsscan --missing-controls -c .njsscan on the fixed app: $(jq '.nodejs | length' "$OUT/njsscan-fixed.json") findings, exit code $rc"
expect_eq "findings in the fixed app" "$(jq '.nodejs | length' "$OUT/njsscan-fixed.json")" 0
expect_eq "njsscan exit code on the fixed app" "$rc" 0

step "5. Proof again, against the fixed app"
start_app "$OUT/app-fixed"; up=$?
LABEL=fixed proofs
expect_eq "attacks that were blocked" "$(grep -c BLOCKED "$OUT/proofs-fixed.txt")" 5
njsscan "$OUT/app-fixed" --missing-controls -c /w/.njsscan --sarif -o /w/njsscan.sarif >/dev/null 2>&1; mv "$OUT/app-fixed/njsscan.sarif" "$OUT/"
note "SARIF for code-scanning dashboards: out/njsscan.sarif ($(jq '.runs[0].results | length' "$OUT/njsscan.sarif") results)"

note "finished in $(( $(date +%s) - T0 ))s; njsscan JSON and SARIF are in out/"
summary "Project 27 - njsscan"
