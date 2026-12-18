#!/usr/bin/env bash
# Project 24 - License gate: pip-licenses and license-checker against a written allowlist.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq
OUT="$(out_dir "$HERE")"
PY_IMAGE="python:3.12-slim"
mkdir -p "$HOME/.kbx/cache/pip"
T0=$(date +%s)
ensure_ci_image

# py_licenses <requirements file> <pip-licenses args...>: install into a throwaway venv, then run pip-licenses
py_licenses() { local req="$1"; shift
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e PIP_CACHE_DIR=/cache -e PIP_DISABLE_PIP_VERSION_CHECK=1 \
    "${KBX_DOCKER_EXTRA_ARGS[@]}" -v "$HOME/.kbx/cache/pip:/cache" -v "$OUT/app/invoices:/w" -w /w "$PY_IMAGE" \
    sh -c 'python -m venv /tmp/v && /tmp/v/bin/pip install -q -r "$0" pip-licenses==6.0.2 >/tmp/pip.log 2>&1 || { cat /tmp/pip.log >&2; exit 90; }
           exec /tmp/v/bin/pip-licenses --ignore-packages pip-licenses prettytable wcwidth "$@"' "$req" "$@"
}
lc() { (cd "$OUT/app/cms" && in_node npx -y license-checker@25.0.1 --production --excludePrivatePackages "$@"); }
# category <license string>: permissive, weak copyleft, strong copyleft or unknown
category() {
  case "$1" in
    *AFFERO*|*AGPL*|*"GPL-"[23]*|*"GNU General Public"*|GPL*) echo "strong copyleft";;
    *LGPL*|*"Lesser General"*|*MPL*|*Mozilla*|*EPL*) echo "weak copyleft";;
    *MIT*|*BSD*|*Apache*|*ISC*|*PSF*|*"Python Software"*|*0BSD*|*Unlicense*) echo "permissive";;
    *) echo "unknown";;
  esac
}

banner "Project 24 - License gate: a copyleft dependency in a closed-source product" \
       "Know every license you ship, block the ones Legal has not approved, and keep the notices you owe."
fact "AGPL-3.0 adds a network clause to the GPL: if you run a modified version as a service, its users are entitled to the source."
fact "TinyMCE moved from MIT to GPL-2.0-or-later with version 7 (March 2024), so a routine upgrade can change your obligations."

step "0. Two services and a written license policy"
cp -r "$HERE/app" "$OUT/app"
# shellcheck source=app/license-policy.env
source "$OUT/app/license-policy.env"
grep -E '^#' "$OUT/app/license-policy.env" | head -3 | sed 's/^# /    /'
note "Python allowlist: $PY_ALLOW"
note "npm allowlist:    $NPM_ALLOW"
note "invoices (Python): $(grep -v '^#' "$OUT/app/invoices/requirements.txt" | paste -sd' ' | sed 's/ /, /g')"
note "cms (Node.js):     $(jq -r '.dependencies | to_entries | map("\(.key) \(.value)") | join(", ")' "$OUT/app/cms/package.json")"
check "the policy defines both allowlists" test -n "$PY_ALLOW" -a -n "$NPM_ALLOW"

step "1. Python: what licenses do we actually ship?"
py_licenses requirements.txt --format=json > "$OUT/py-licenses.json" 2> "$OUT/py-install.log"; rc=$?
printf '    %-20s %-11s %-16s %s\n' package version category "license, as the package declares it"
jq -r '.[] | [.Name, .Version, .License] | @tsv' "$OUT/py-licenses.json" | while IFS=$'\t' read -r n v l; do
  printf '    %-20s %-11s %-16s %s\n' "$n" "$v" "$(category "$l")" "$(cut -c1-60 <<<"$l")"; done
note "The same license is spelled three ways (BSD-3-Clause, BSD License, Apache Software License; Apache-2.0),"
note "which is why the Python allowlist matches on parts of names."
expect_eq "pip-licenses inventory" "$rc" 0
expect_eq "strong copyleft packages found" "$(jq -r '.[].License' "$OUT/py-licenses.json" | while read -r l; do category "$l"; done | grep -c 'strong copyleft')" 2

step "2. Python: the gate"
py_licenses requirements.txt --partial-match --allow-only="$PY_ALLOW" > /dev/null 2> "$OUT/py-gate.txt"; rc=$?
head -1 "$OUT/py-gate.txt" | fold -s -w 106 | sed 's/^/    /'
note "pip-licenses exit code $rc. It stops at the first offender; the inventory above shows html2text (GPL-3.0) too."
expect_eq "pip-licenses --allow-only exit code" "$rc" 1

step "3. Node.js: the gate passes, until a routine upgrade"
(cd "$OUT/app/cms" && in_node npm ci --no-audit --silent) > "$OUT/npm-ci.log" 2>&1
lc --summary 2>/dev/null | sed 's/^/    /'
lc --onlyAllow "$NPM_ALLOW" > /dev/null 2> "$OUT/npm-gate-1.txt"; rc1=$?
note "with tinymce 6.8.6: exit $rc1. (dompurify's \"MPL-2.0 OR Apache-2.0\" passes: you may choose Apache-2.0.)"
note "TinyMCE 6 stopped getting open source security fixes on 31 October 2024, so someone upgrades to 7:"
(cd "$OUT/app/cms" && in_node npm install tinymce@7.9.3 --no-audit --silent) >> "$OUT/npm-ci.log" 2>&1
lc --onlyAllow "$NPM_ALLOW" > /dev/null 2> "$OUT/npm-gate-2.txt"; rc2=$?
grep -h 'licensed under' "$OUT/npm-gate-2.txt" | fold -s -w 106 | sed 's/^/    /'
expect_eq "license-checker with tinymce 6.8.6" "$rc1" 0
expect_eq "license-checker with tinymce 7.9.3" "$rc2" 1

step "4. Decide, record, fix"
printf '    %-10s %-21s %-31s %s\n' service package "was" "decision"
printf '    %-10s %-21s %-31s %s\n' invoices "PyMuPDF 1.26.6" "AGPL-3.0 or commercial" "replace with pypdf (BSD-3-Clause)" \
  invoices "html2text 2025.4.15" "GPL-3.0-or-later" "replace with markdownify (MIT)" \
  cms "tinymce 7.9.3" "GPL-2.0-or-later or commercial" "replace with hugerte (MIT fork of TinyMCE 6)"
printf 'flask==3.1.3\nrequests==2.34.2\npypdf==7.4.1\nmarkdownify==1.2.4\n' > "$OUT/app/invoices/requirements.txt"
(cd "$OUT/app/cms" && in_node npm uninstall tinymce --no-audit --silent && in_node npm install hugerte@1.0.15 --no-audit --silent) >> "$OUT/npm-ci.log" 2>&1
sed -i 's#node_modules", "tinymce"#node_modules", "hugerte"#; s#tinymce.min.js#hugerte.min.js#; s#tinymce.init#hugerte.init#' "$OUT/app/cms/server.js" "$OUT/app/cms/public/index.html"
py_licenses requirements.txt --partial-match --allow-only="$PY_ALLOW" > "$OUT/py-gate-fixed.txt" 2>&1; prc=$?
lc --onlyAllow "$NPM_ALLOW" > /dev/null 2> "$OUT/npm-gate-3.txt"; nrc=$?
note "pip-licenses gate: exit $prc.   license-checker gate: exit $nrc."
note "The code changes (fitz -> pypdf, html2text -> markdownify, tinymce -> hugerte) are small; the license risk is gone."
expect_eq "Python gate after the fix" "$prc" 0
expect_eq "npm gate after the fix" "$nrc" 0

step "5. Keep the notices you owe"
py_licenses requirements.txt --format=plain-vertical --with-license-file --no-license-path > "$OUT/THIRD-PARTY-python.txt" 2>/dev/null
lc --csv --out "/w/THIRD-PARTY-npm.csv" >/dev/null 2>&1; mv "$OUT/app/cms/THIRD-PARTY-npm.csv" "$OUT/" 2>/dev/null
note "MIT, BSD and Apache-2.0 allow almost anything, but all three require you to keep the copyright and license text."
note "out/THIRD-PARTY-python.txt: name, version, license and full license text per package, $(wc -l < "$OUT/THIRD-PARTY-python.txt") lines"
note "out/THIRD-PARTY-npm.csv:    $(( $(wc -l < "$OUT/THIRD-PARTY-npm.csv") - 1 )) packages with name, license and repository"
check "the Python notices include the MIT text" grep -q 'Permission is hereby granted' "$OUT/THIRD-PARTY-python.txt"
check "the npm notices list hugerte as MIT" grep -q '"hugerte@1.0.15","MIT"' "$OUT/THIRD-PARTY-npm.csv"

note "finished in $(( $(date +%s) - T0 ))s; inventories, gate output and notices are in out/"
summary "Project 24 - License gate"
