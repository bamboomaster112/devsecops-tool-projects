#!/usr/bin/env bash
# Project 17 - pip-audit: one requirements file, two vulnerability databases.
# Audits a frozen requirements file against PyPI's advisories and against OSV, lets pip-audit
# fix it, proves the "fixed" file no longer installs, then lets the resolver produce a fix that does.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need python3 jq pip-audit
OUT="$(out_dir "$HERE")"
REQ="$HERE/app/requirements.txt"
PA=(pip-audit --no-deps --disable-pip --progress-spinner off)
T0=$(date +%s)

banner "Project 17 - pip-audit: one requirements file, two vulnerability databases" \
       "Find the vulnerable pins, compare where the advisories come from, and fix them without breaking the install."
fact "pip-audit was built by Trail of Bits with support from Google and lives under the Python Packaging Authority."
fact "Safety, the scanner in the course, now needs a login to scan (Safety CLI 3), so this lab uses pip-audit alone."

summary_table() {  # summary_table <pip-audit json>
  jq -r '.dependencies[] | select((.vulns | length) > 0)
         | [.name, .version, (.vulns | length), ([.vulns[].fix_versions[]?] | max_by(split(".") | map(tonumber? // 0)) // "none")] | @tsv' "$1" \
    | while IFS=$'\t' read -r n v c f; do printf '    %-14s %-11s %5s   %s\n' "$n" "$v" "$c" "$f"; done
}
count() { jq '[.dependencies[].vulns | length] | add' "$1"; }

step "0. The requirements file of an order service frozen in 2021"
grep -v '^#' "$REQ" | paste -sd' ' | fold -s -w 110 | sed 's/^/    /'
note "$(pip-audit --version), Python $(python3 -c 'import platform; print(platform.python_version())')"

step "1. Audit against PyPI's vulnerability data"
"${PA[@]}" -r "$REQ" -s pypi -f json -o "$OUT/pypi.json" >/dev/null 2>&1; rc=$?
printf '    %-14s %-11s %5s   %s\n' package version vulns "fixed in (highest needed)"
summary_table "$OUT/pypi.json"
note "$(count "$OUT/pypi.json") known vulnerabilities in $(jq '[.dependencies[] | select(.vulns | length > 0)] | length' "$OUT/pypi.json") of $(jq '.dependencies | length' "$OUT/pypi.json") packages"
expect_eq "pip-audit exits 1 when it finds something" "$rc" 1
expect_ge "vulnerabilities from PyPI" "$(count "$OUT/pypi.json")" 50

step "2. The same file against OSV, and how the two compare"
"${PA[@]}" -r "$REQ" -s osv -f json -o "$OUT/osv.json" >/dev/null 2>&1
python3 - "$OUT/pypi.json" "$OUT/osv.json" > "$OUT/compare.txt" <<'EOF'
import json, sys
def load(path):
    found = {}
    for dep in json.load(open(path))["dependencies"]:
        for v in dep.get("vulns", []):
            found.setdefault(dep["name"], []).append({v["id"], *v.get("aliases", [])})
    return found
a, b = load(sys.argv[1]), load(sys.argv[2])
def unique(items):  # the same advisory can appear twice under different IDs; count alias groups once
    groups = []
    for ids in items:
        if not any(ids & g for g in groups):
            groups.append(set(ids))
    return groups
both = only_a = only_b = 0
extra = []
for pkg in sorted(set(a) | set(b)):
    ga, gb = unique(a.get(pkg, [])), unique(b.get(pkg, []))
    for g in ga:
        if any(g & h for h in gb): both += 1
        else: only_a += 1; extra.append(("PyPI only", pkg, g))
    for g in gb:
        if not any(g & h for h in ga): only_b += 1; extra.append(("OSV only", pkg, g))
distinct_a = sum(len(unique(v)) for v in a.values())
distinct_b = sum(len(unique(v)) for v in b.values())
print(f"COUNTS {both} {only_a} {only_b} {distinct_a} {distinct_b}")
for where, pkg, g in extra:
    cve = sorted(i for i in g if i.startswith("CVE")) or sorted(g)
    print(f"EXTRA {where:9} {pkg:13} {', '.join(cve[:2])}")
EOF
read -r _ both only_pypi only_osv distinct_pypi distinct_osv < <(grep '^COUNTS' "$OUT/compare.txt")
note "PyPI: $(count "$OUT/pypi.json") entries = $distinct_pypi distinct advisories; OSV: $(count "$OUT/osv.json") entries = $distinct_osv"
note "(the same advisory is often listed twice, under a PYSEC and a GHSA ID)"
note "matched by ID or alias: $both in both, $only_pypi only in PyPI, $only_osv only in OSV"
grep '^EXTRA' "$OUT/compare.txt" | cut -c7- | sed 's/^/      /'
note "Both draw on the same open advisories; the difference is timing. Use one, and know which."
check "most advisories are in both databases" test "$both" -gt $(( (only_pypi + only_osv) * 10 ))

step "3. pip-audit --fix: every vulnerable pin raised to its fix version"
cp "$REQ" "$OUT/requirements.fixed.txt"
"${PA[@]}" -r "$OUT/requirements.fixed.txt" --fix >/dev/null 2>&1
diff <(grep -v '^#' "$REQ") <(grep -v '^#' "$OUT/requirements.fixed.txt") | awk '/^</{o[++n]=$2} /^>/{print "    " o[++m] "  ->  " $2}'
"${PA[@]}" -r "$OUT/requirements.fixed.txt" -f json -o "$OUT/fixed.json" >/dev/null 2>&1
expect_eq "vulnerabilities left in the fixed file" "$(count "$OUT/fixed.json")" 0
note "Flask 1 -> 3 and cryptography 3 -> 50 are major upgrades: the audit is clean, but is the app?"

step "4. Does the fixed file still install?"
python3 -m venv "$OUT/venv" && "$OUT/venv/bin/pip" install -q --upgrade pip packaging >/dev/null 2>&1
"$OUT/venv/bin/python" "$HERE/check_pins.py" "$OUT/requirements.fixed.txt" > "$OUT/conflicts.txt"
cut -c1-112 "$OUT/conflicts.txt" | sed 's/^/    /'
expect_ge "requirements the fixed pins break or leave out" "$(wc -l < "$OUT/conflicts.txt")" 3
note "--no-deps audits each pin on its own. It cannot see that Flask 3 needs newer neighbours."

step "5. Let the resolver do it: minimum safe versions in, a consistent lock out"
jq -r '.dependencies[] | if (.vulns | length) > 0
        then "\(.name)>=\([.vulns[].fix_versions[]?] | max_by(split(".") | map(tonumber? // 0)))"
        else .name end' "$OUT/pypi.json" > "$OUT/requirements.in"
"$OUT/venv/bin/pip" install --dry-run -q --only-binary :all: --report "$OUT/resolve.json" -r "$OUT/requirements.in" >/dev/null 2>&1; rc=$?
jq -r '.install[] | "\(.metadata.name)==\(.metadata.version)"' "$OUT/resolve.json" | sort -f > "$OUT/requirements.lock.txt"
paste -sd' ' "$OUT/requirements.lock.txt" | fold -s -w 110 | sed 's/^/    /'
"${PA[@]}" -r "$OUT/requirements.lock.txt" -f json -o "$OUT/lock.json" >/dev/null 2>&1
expect_eq "the resolver found a consistent set" "$rc" 0
expect_eq "vulnerabilities in the resolved lock" "$(count "$OUT/lock.json")" 0
note "New packages the old pins never listed, such as blinker, came in because Flask 3 needs them."

note "finished in $(( $(date +%s) - T0 ))s; reports are in out/"
summary "Project 17 - pip-audit"
