#!/usr/bin/env bash
# Project 73 - GuardDog: catch a malicious package before it is installed. Scan a real package, a planted
# PyPI look-alike and a planted npm package, then put the scanner in front of pip as a gate.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need python3
OUT="$(out_dir "$HERE")"
GD="$HOME/.venvs/guarddog/bin/guarddog"
S="$OUT/samples"
T0=$(date +%s)

r() { python3 "$HERE/gd_report.py" "$@"; }
scan() {  # scan <ecosystem> <target> <report> [extra flags]
  local eco="$1" target="$2" rep="$3"; shift 3
  "$GD" "$eco" scan "$target" "${SBX[@]}" "$@" --output-format json > "$rep" 2>>"$OUT/guarddog.err"
}

banner "Project 73 - GuardDog: catch a malicious package before install" \
       "A look-alike PyPI package and an npm package with a preinstall script, flagged and refused by a pre-install gate."
fact "A malicious package does its damage at install time: setup.py and npm install scripts run before anyone imports anything."
fact "Typosquats (reqeusts, lefft-pad) and dependency confusion are the two most common ways such packages get installed."

step "0. GuardDog and the planted samples"
check "guarddog is installed (setup/install-series2.sh)" test -x "$GD"
note "GuardDog $("$GD" --version 2>/dev/null | tail -1), by Datadog: YARA and pattern rules over the source, plus metadata rules."
SBX=(--sandbox)
if ! "$GD" pypi scan "$HERE/gd_report.py" --sandbox --output-format json >/dev/null 2>"$OUT/sandbox.err"; then
  SBX=(--no-sandbox); note "The kernel sandbox for the scan is not available here, so scans run with --no-sandbox (static analysis only)."
else
  note "Scans run inside GuardDog's kernel sandbox (Landlock), so even the scanner cannot be tricked into writing anywhere."
fi
python3 "$HERE/make_samples.py" "$S" >/dev/null
note "make_samples.py wrote out/samples: reqeusts-2.32.9.tar.gz (+ its PyPI metadata) and lefft-pad-1.3.1.tgz."
note "Both have the shape of real malware; every URL is under example.invalid and the install code stops at line 1."

step "1. A real package: requests 2.32.5 from PyPI"
"$GD" pypi scan requests -v 2.32.5 "${SBX[@]}" --output-format json > "$OUT/requests.json" 2>>"$OUT/guarddog.err"
note "Risk: $(r "$OUT/requests.json" --risk). Capabilities found (what the code can do, which is normal for an HTTP library):"
r "$OUT/requests.json" --capabilities | sed 's/^/    /'
check "requests is not high risk" bash -c "! python3 '$HERE/gd_report.py' '$OUT/requests.json' --risk | grep -q high_risk"

step "2. The look-alike: reqeusts 2.32.9"
scan pypi "$S/reqeusts-2.32.9.tar.gz" "$OUT/reqeusts.json" --metadata "$S/reqeusts.metadata.json"
note "Risk: $(r "$OUT/reqeusts.json" --risk). Threats, and where they matched:"
r "$OUT/reqeusts.json" --threats | sed 's/^/    /'
expect_eq "reqeusts is high risk" "$(r "$OUT/reqeusts.json" --risk | awk '{print $2}')" high_risk
expect_eq "typosquatting (looks like requests)" "$(r "$OUT/reqeusts.json" --rule typosquatting)" 1
expect_eq "credential file read" "$(r "$OUT/reqeusts.json" --rule threat-filesystem-read)" 1
expect_eq "network call during install" "$(r "$OUT/reqeusts.json" --rule threat-setup-network-in-install)" 1
expect_eq "download and execute" "$(r "$OUT/reqeusts.json" --rule threat-process-download-exec)" 1

step "3. The npm look-alike: lefft-pad 1.3.1"
scan npm "$S/lefft-pad-1.3.1.tgz" "$OUT/lefft-pad.json"
note "Risk: $(r "$OUT/lefft-pad.json" --risk). Threats:"
r "$OUT/lefft-pad.json" --threats | sed 's/^/    /'
expect_eq "lefft-pad is high risk" "$(r "$OUT/lefft-pad.json" --risk | awk '{print $2}')" high_risk
expect_eq "a preinstall script" "$(r "$OUT/lefft-pad.json" --rule threat-npm-preinstall-script)" 1

step "4. A gate in front of pip"
rm -rf "$OUT/venv"; python3 -m venv "$OUT/venv"
note "pip-guard.sh downloads the package without installing it, scans it, and installs only if it is not high risk."
SANDBOX="${SBX[0]}" "$HERE/pip-guard.sh" "$OUT/venv" requests==2.32.5 | sed 's/^/    /'
SANDBOX="${SBX[0]}" "$HERE/pip-guard.sh" "$OUT/venv" "$S/reqeusts-2.32.9.tar.gz" | sed 's/^/    /'
note "Installed in out/venv now: $("$OUT/venv/bin/pip" list --format=freeze 2>/dev/null | grep -viE '^(pip|setuptools)=' | tr '\n' ' ')"
check "requests was installed" bash -c "'$OUT/venv/bin/pip' show requests >/dev/null 2>&1"
check "reqeusts was not" bash -c "! '$OUT/venv/bin/pip' show reqeusts >/dev/null 2>&1"

note "finished in $(( $(date +%s) - T0 ))s; GuardDog reports and the samples are in out/"
summary "Project 73 - GuardDog"
