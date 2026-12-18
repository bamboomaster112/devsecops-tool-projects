#!/usr/bin/env bash
# Project 25 - gosec: Go's sharp edges, each one proven with a test, plus what gosec does not see.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq gosec semgrep
OUT="$(out_dir "$HERE")"
GO_IMAGE="golang:1.27-bookworm"
GOSEC="$(command -v gosec)"
mkdir -p "$HOME/.kbx/cache/go" "$HOME/.kbx/cache/go-build"
T0=$(date +%s)

# go_run <command>: Go 1.27 and gosec in a container, in out/app, with module and build caches kept
go_run() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e GOPATH=/go -e GOCACHE=/gocache -e GOFLAGS=-mod=mod \
    "${KBX_DOCKER_EXTRA_ARGS[@]}" -v "$HOME/.kbx/cache/go:/go" -v "$HOME/.kbx/cache/go-build:/gocache" \
    -v "$GOSEC:/usr/local/bin/gosec:ro" -v "$OUT/app:/w" -w /w "$GO_IMAGE" sh -c "$*"
}
gosec_scan() {  # gosec_scan <package dir> -> out/gosec-<dir>.json, exit code in RC
  go_run "gosec -quiet -track-suppressions -fmt=json -out=/w/gosec-$1.json ./$1/..."; RC=$?
  mv "$OUT/app/gosec-$1.json" "$OUT/"
}
proofs() {  # proofs <package dir>: run the four proof tests, print the PROOF lines
  go_run "go test -count=1 -v -run Proof ./$1/" 2>&1 | grep -oE 'PROOF .*' | tee "$OUT/proofs-$1.txt" |
    while read -r _ name verdict rest; do printf '    %-16s %-10s %s\n' "$name" "${verdict%:}" "$rest"; done
}

banner "Project 25 - gosec: Go's sharp edges, with proof" \
       "Every finding comes with a test that exploits it, and one real bug comes without a finding."
fact "gosec inspects Go code through its syntax tree and type information; each rule has an ID such as G304 and a CWE."
fact "Go 1.24 added os.Root, which confines file access to one directory, and crypto/rand.Text for random tokens."

step "0. A small docs service with five habits that hurt"
cp -r "$HERE/app" "$OUT/app"
note "vulnerable/store.go    FindUser builds SQL with fmt.Sprintf"
note "vulnerable/token.go    NewResetToken seeds math/rand with the current second"
note "vulnerable/files.go    ReadDoc joins a user-supplied name onto the docs folder"
note "vulnerable/config.go   LoadConfig ignores the errors from reading and parsing the file"
note "vulnerable/client.go   the CRM client skips certificate checks; the server has no timeouts"
note "fixed/ holds the same functions written safely; proof_test.go is identical in both folders."
check "the proof tests are the same file in both packages" cmp -s "$OUT/app/vulnerable/proof_test.go" "$OUT/app/fixed/proof_test.go"

step "1. gosec on the vulnerable package"
gosec_scan vulnerable; rc=$RC
printf '    %-6s %-14s %-13s %s\n' rule severity location issue
jq -r '.Issues[] | select(.suppressions == null) | [.rule_id, "\(.severity)/\(.confidence)", "\(.file | sub(".*/"; "")):\(.line)", .details] | @tsv' "$OUT/gosec-vulnerable.json" |
  sort | while IFS=$'\t' read -r r s l d; do printf '    %-6s %-14s %-13s %s\n' "$r" "$s" "$l" "$(cut -c1-72 <<<"$d")"; done
note "$(jq '.Stats.found' "$OUT/gosec-vulnerable.json") findings, $(jq '.Stats.nosec' "$OUT/gosec-vulnerable.json") suppressed with #nosec; gosec exit code $rc"
expect_eq "gosec exit code" "$rc" 1
expect_eq "findings in the vulnerable package" "$(jq '.Stats.found' "$OUT/gosec-vulnerable.json")" 7

step "2. Proof: exploit each one"
proofs vulnerable
expect_eq "proofs that succeed against the vulnerable package" "$(grep -c EXPLOITED "$OUT/proofs-vulnerable.txt")" 4

step "3. The one gosec did not report"
note "gosec findings in store.go: $(jq '[.Issues[] | select(.file | endswith("store.go"))] | length' "$OUT/gosec-vulnerable.json"), yet the SQL injection proof succeeded."
note "In this version, rule G201 flags SQL that is built with Sprintf into a variable, but not the same call"
note "written inline: db.Query(fmt.Sprintf(\"SELECT ... '%s'\", name))."
note "A 15-line Semgrep rule (rules/sql-sprintf.yml) covers the inline form:"
grep -E 'pattern: ' "$HERE/rules/sql-sprintf.yml" | head -3 | sed 's/^ */      /'
(cd "$OUT/app" && semgrep --metrics=off --quiet --no-git-ignore --config "$HERE/rules/sql-sprintf.yml" --json vulnerable fixed > "$OUT/semgrep.json" 2>/dev/null)
jq -r '.results[] | "    semgrep: \(.path):\(.start.line)  \(.extra.message | .[0:80])"' "$OUT/semgrep.json"
expect_eq "gosec findings in store.go" "$(jq '[.Issues[] | select(.file | endswith("store.go"))] | length' "$OUT/gosec-vulnerable.json")" 0
expect_eq "Semgrep findings in vulnerable/store.go" "$(jq '[.results[] | select(.path == "vulnerable/store.go")] | length' "$OUT/semgrep.json")" 1

step "4. The fixes"
printf '    %-16s %-36s %s\n' issue "was" "now"
printf '    %-16s %-36s %s\n' "SQL injection" "fmt.Sprintf into db.Query" "a ? parameter" \
  "weak random" "math/rand seeded with the clock" "crypto/rand.Text()" \
  "path traversal" "os.ReadFile(filepath.Join(...))" "os.OpenRoot(base).ReadFile(name)" \
  "ignored errors" "data, _ := ...; json.Unmarshal" "errors returned; auth stays on by default" \
  "TLS and server" "InsecureSkipVerify, no timeouts" "normal checks, TLS 1.2+, ReadHeaderTimeout"
gosec_scan fixed; rc=$RC
note "gosec on fixed/: $(jq '.Stats.found' "$OUT/gosec-fixed.json") findings, exit $rc. Suppressions, each with its reason after \"--\":"
jq -r '.Issues[] | select(.suppressions) | "      \(.rule_id) \(.file | sub(".*/"; "")):\(.line)  \(.suppressions[0].justification)"' "$OUT/gosec-fixed.json"
expect_eq "gosec exit code on the fixed package" "$rc" 0
check "every suppression has a written reason" jqt '([.Issues[] | select(.suppressions)] | length) as $n | $n > 0 and ([.Issues[] | select(.suppressions) | .suppressions[0].justification | select(length > 0)] | length) == $n' "$OUT/gosec-fixed.json"

step "5. Proof again, against the fixed package"
proofs fixed
expect_eq "proofs that are blocked by the fixed package" "$(grep -c BLOCKED "$OUT/proofs-fixed.txt")" 4
expect_eq "Semgrep findings in fixed/" "$(jq '[.results[] | select(.path | startswith("fixed/"))] | length' "$OUT/semgrep.json")" 0

note "finished in $(( $(date +%s) - T0 ))s; gosec JSON, Semgrep JSON and proof output are in out/"
summary "Project 25 - gosec"
