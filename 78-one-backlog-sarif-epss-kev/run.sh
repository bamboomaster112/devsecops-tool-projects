#!/usr/bin/env bash
# Project 78 - One backlog without a server. Six scanners write SARIF for one small service; backlog.py merges
# them into one list (duplicates joined, false positives closed with a reason), then ranks what is left by
# CISA KEV and EPSS. Output: a Markdown backlog and one SARIF file with suppressions.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
VENV="$HOME/.venvs/devsecops/bin"
need trivy grype gitleaks osv-scanner python3 curl jq
OUT="$(out_dir "$HERE")"
S="$OUT/sarif"; A="$OUT/app"
T0=$(date +%s)
b() { python3 "$HERE/backlog.py" "$@"; }
results() { jq '[.runs[].results[]] | length' "$1" 2>/dev/null || echo 0; }

banner "Project 78 - One backlog without a server" \
       "SARIF from six tools merged into one list, false positives closed with reasons, ranked by CISA KEV and EPSS."
fact "SARIF 2.1.0 is the OASIS standard for static analysis results: GitHub code scanning, Azure DevOps and most scanners read it."
fact "EPSS gives each CVE the probability of exploitation in the next 30 days; CISA KEV lists CVEs already exploited in the wild."

step "0. The service and six scanners"
rm -rf "$A" "$S"; mkdir -p "$S"; cp -r "$HERE/app" "$A"
printf 'AWS_ACCESS_KEY_ID=AKIA%s\nAWS_SECRET_ACCESS_KEY=%s\n' "$(rand_alnum 16 | tr 'a-z01' 'A-Z23')" "$(rand_alnum 40)" > "$A/.env.production"
note "billing-api (app/): a Flask service, 7 pinned dependencies, a test file, a Dockerfile; plus a .env.production with a"
note "fake AWS key made for this run (gitleaks needs something to find; the repository never holds one)."
check "semgrep and bandit are in the Series 1 venv" test -x "$VENV/semgrep" -a -x "$VENV/bandit"

step "1. Each tool, its own SARIF"
(cd "$A" && "$VENV/semgrep" scan --config "$HERE/semgrep-rules.yml" --sarif -o "$S/semgrep.sarif" --no-git-ignore --metrics off --disable-version-check -q . >/dev/null 2>&1)
(cd "$A" && "$VENV/bandit" -r . -f sarif -o "$S/bandit.sarif" -q >/dev/null 2>&1)
(cd "$A" && trivy fs --quiet --skip-db-update --scanners vuln --format sarif -o "$S/trivy.sarif" . 2>/dev/null)
BUILT=$(grype db status 2>/dev/null | awk '/^Built:/ {print $2}')
if [ -n "$BUILT" ] && [ $(( ($(date +%s) - $(date -d "$BUILT" +%s)) / 86400 )) -lt 4 ]; then export GRYPE_DB_AUTO_UPDATE=false; fi
(cd "$A" && grype dir:. -q -o sarif --file "$S/grype.sarif" 2>/dev/null)
(cd "$A" && gitleaks dir . --no-banner --report-format sarif --report-path "$S/gitleaks.sarif" >/dev/null 2>&1)
(cd "$A" && osv-scanner scan source -r --no-ignore . --format sarif > "$S/osv.sarif" 2>/dev/null)
RAW=0
for t in semgrep bandit trivy grype gitleaks osv; do
  n=$(results "$S/$t.sarif"); RAW=$((RAW + n))
  printf '    %-9s %4s results  (the file says: %s)\n' "$t" "$n" "$(jq -r '.runs[0].tool.driver.name + " " + (.runs[0].tool.driver.version // .runs[0].tool.driver.semanticVersion // "with no version")' "$S/$t.sarif" 2>/dev/null)"
done
note "The tool names and versions are the ones inside each file. gitleaks writes v8.0.0 whatever its real version"
note "($(gitleaks version 2>/dev/null) here), and Bandit's formatter writes none: take versions from the tools, not their reports."
note "$RAW results in six files: one standard, six dialects. The same CVE from three tools, the same bug from two."
note "(out/ is git-ignored, so Semgrep and OSV-Scanner are told to scan it anyway: --no-git-ignore, --no-ignore.)"
expect_ge "SARIF files written" "$(ls "$S"/*.sarif | wc -l)" 6

step "2. CISA KEV and EPSS"
mkdir -p "$HOME/.kbx/cache"; KEV="$HOME/.kbx/cache/kev.json"
if [ ! -s "$KEV" ] || [ $(( $(date +%s) - $(stat -c %Y "$KEV") )) -gt 86400 ]; then
  curl -fsSL -o "$KEV" https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
fi
CVES=$(b --sarif "$S"/*.sarif --cves-only)
curl -fsS "https://api.first.org/data/v1/epss?cve=$(printf '%s' "$CVES" | paste -sd, -)&limit=500" | jq '.data' > "$OUT/epss.json"
note "KEV catalog $(jq -r .catalogVersion "$KEV"): $(jq .count "$KEV") CVEs known to be exploited. EPSS scores for the $(printf '%s\n' "$CVES" | grep -c .) CVEs found ($(jq -r '.[0].date' "$OUT/epss.json"))."
check "EPSS answered for every CVE" test "$(jq length "$OUT/epss.json")" -eq "$(printf '%s\n' "$CVES" | grep -c .)"

step "3. Merge, triage, rank"
b --sarif "$S"/*.sarif --triage "$HERE/triage.json" --kev "$KEV" --epss "$OUT/epss.json" \
  --out-md "$OUT/backlog.md" --out-sarif "$OUT/backlog.sarif" > "$OUT/summary.json"
F=$(jq .findings "$OUT/summary.json"); M=$(jq .multi_tool "$OUT/summary.json"); C=$(jq .closed "$OUT/summary.json")
note "$RAW results -> $F findings ($M found by more than one tool) -> $((F - C)) open, $C closed by triage.json with a reason."
note "By priority: $(jq -r '.priority | to_entries | map("\(.key) \(.value)") | join(", ")' "$OUT/summary.json")"
note "  P1 in CISA KEV  P2 EPSS >= 0.1, a secret, or a high code finding two tools agree on  P3 critical/high  P4 the rest"
note "The top of out/backlog.md:"
printf '    %-3s %-44s %-24s %-6s %-4s %s\n' "" "finding" "found by" "EPSS" "KEV" "fix"
sed -n '7,19p' "$OUT/backlog.md" | cut -d'|' -f2-9 | sed 's/ | /|/g' |
  awk -F'|' '{printf "    %-3s %-44s %-24s %-6s %-4s %s\n", $1, substr($2,1,44), substr($4,1,24), $6, substr($7,1,3), substr($8,1,40)}'
note "Closed, with the reasons from triage.json:"
grep '^| closed' "$OUT/backlog.md" | cut -d'|' -f3,4,9 | sed 's/^ //; s/ | /  /g' | cut -c1-150 | sed 's/^/    /'

step "4. Checks"
expect_ge "duplicates merged (results per finding, x10)" "$(( RAW * 10 / F ))" 20
check "the SQL injection is one finding from Semgrep and Bandit" bash -c "grep -E '^\| P2 \| CWE-89 ' '$OUT/backlog.md' | grep -q 'bandit, semgrep'"
check "CVE-2025-3248 (Langflow) is P1: in KEV" bash -c "grep -q '^| P1 | CVE-2025-3248 ' '$OUT/backlog.md'"
check "CVE-2023-4863 (libwebp in Pillow) is P1: in KEV" bash -c "grep -q '^| P1 | CVE-2023-4863 ' '$OUT/backlog.md'"
expect_eq "findings closed by triage" "$C" 7
expect_eq "suppressions in the merged SARIF" "$(jq '[.runs[0].results[] | select(.suppressions)] | length' "$OUT/backlog.sarif")" 7
check "the merged SARIF is version 2.1.0 with one run" bash -c "jq -e '.version == \"2.1.0\" and (.runs | length) == 1' '$OUT/backlog.sarif' >/dev/null"

note "finished in $(( $(date +%s) - T0 ))s; the six SARIF files, backlog.md and backlog.sarif are in out/"
summary "Project 78 - One backlog without a server"
