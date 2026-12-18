#!/usr/bin/env bash
# Project 53 - OpenSCAP and the SCAP Security Guide: scan a web image against the CIS Ubuntu 24.04 Level 1
# Server profile, tailor one rule with a reason, generate a fix script from the results, rebuild, rescan.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker python3
OUT="$(out_dir "$HERE")"
SSG_VERSION="0.1.83"; SSG_DIR="$HOME/.kbx/ssg/$SSG_VERSION"; DS="/ssg/ssg-ubuntu2404-ds.xml"
CIS="xccdf_org.ssgproject.content_profile_cis_level1_server"; WEB="xccdf_kbx53_profile_cis_level1_server_web"
T0=$(date +%s)

[[ -f "$SSG_DIR/ssg-ubuntu2404-ds.xml" ]] || { echo "SSG $SSG_VERSION is missing: run ./setup/install-series2.sh" >&2; exit 1; }
build() {  # build <tag> <Dockerfile> [build args]: images with no COPY are built without a context
  docker build -q -t "$1" "${@:3}" - < "$HERE/$2" >/dev/null
}
scan() {  # scan <web image tag> <report name> <profile> [oscap options]: results, HTML report, exit code in $RC
  # A scan takes about a minute. OpenSCAP 1.3.9 has been seen to hang now and then on a busy host, so each attempt
  # gets 5 minutes, and a scan that hangs is run once more.
  local attempt
  for attempt in 1 2; do
    docker run --rm -v "$SSG_DIR:/ssg:ro" -v "$HERE/tailoring.xml:/tailoring.xml:ro" -v "$OUT:/out" "kbx53-scan:$1" \
      timeout 300 oscap xccdf eval "${@:4}" --profile "$3" --results "/out/$2.xml" --report "/out/$2.html" "$DS" \
      >"$OUT/$2.txt" 2>"$OUT/$2.err"
    RC=$?
    [ "$RC" -ne 124 ] && return
    note "oscap did not finish within 5 minutes (attempt $attempt); running the scan again"
  done
}
s() { python3 "$HERE/ssg_summary.py" "$OUT/$1.xml" "${@:2}"; }
has_pkg() { docker run --rm "kbx53-web:$1" dpkg-query -W -f '${Status}' "$2" 2>/dev/null | grep -q 'install ok installed'; }

banner "Project 53 - OpenSCAP and the SCAP Security Guide" \
       "CIS Ubuntu 24.04 Level 1 Server on a web image: scan, tailor with a reason, generate the fix, rebuild, rescan."
fact "The SCAP Security Guide (ComplianceAsCode) turns CIS, STIG and other benchmarks into SCAP content that oscap runs."
fact "Rules that need a real machine (kernel, bootloader, partitions, services) report notapplicable inside a container."

step "0. The content and the images"
note "SCAP Security Guide $SSG_VERSION, Ubuntu 24.04 data stream. Profiles in it:"
build kbx53-web:legacy web.Dockerfile
build kbx53-scan:legacy scan.Dockerfile --build-arg IMAGE=kbx53-web:legacy
docker run --rm -v "$SSG_DIR:/ssg:ro" kbx53-scan:legacy oscap info --profiles "$DS" 2>/dev/null | sed 's/^xccdf_org.ssgproject.content_profile_/      /' | tee "$OUT/profiles.txt"
note "kbx53-web:legacy is Ubuntu 24.04 with Apache, plus openssh-server, sudo, cron, rsync, telnet, ftp, talk and nis."
note "kbx53-scan:legacy adds the OpenSCAP scanner $(docker run --rm kbx53-scan:legacy oscap --version | head -1 | awk '{print $NF}') in a throwaway layer on top."
check "the data stream has the CIS Level 1 Server profile" grep -q "^      cis_level1_server:" "$OUT/profiles.txt"

step "1. Scan the web image: CIS Level 1 Server"
scan legacy legacy "$CIS"
s legacy
note "oscap exit code $RC (2 = at least one rule failed). The HTML report is out/legacy.html."
expect_eq "rules that fail" "$(s legacy --count fail)" 15
check "the score is below 90" python3 -c "import sys; sys.exit(float('$(s legacy --score)') >= 90)"
check "Apache counts against the image (package_httpd_removed)" test "$(s legacy --result package_httpd_removed)" = fail
note "$(s legacy --count notapplicable) rules report notapplicable: every selected rule for GRUB, kernel modules, mount options,"
note "sysctl, services and the SSH server. They need a real machine, so they belong in the scan of the host, not the image."

step "2. Tailor the profile: Apache stays"
sed -n '/<xccdf:Profile/,/<\/xccdf:Profile>/p' "$HERE/tailoring.xml" | sed 's/^/    /'
scan legacy tailored "$WEB" --tailoring-file /tailoring.xml
s tailored --counts
note "The tailored profile extends CIS Level 1 Server and unselects one rule, with the reason in the file."
expect_eq "rules that fail with the tailored profile" "$(s tailored --count fail)" 14
expect_eq "result of package_httpd_removed" "$(s tailored --result package_httpd_removed)" notselected

step "3. Generate the fix from the results and rebuild"
mkdir -p "$OUT/build"
docker run --rm --user "$(id -u):$(id -g)" -v "$HERE/tailoring.xml:/tailoring.xml:ro" -v "$OUT:/out" kbx53-scan:legacy oscap xccdf generate fix \
  --fix-type bash --tailoring-file /tailoring.xml --result-id "xccdf_org.open-scap_testresult_$WEB" \
  --output /out/build/fix.sh /out/tailored.xml 2>"$OUT/fix.err"
note "fix.sh: $(grep -c 'BEGIN fix' "$OUT/build/fix.sh") fixes, one for each failed rule and none for rules that passed. The first one:"
awk '/BEGIN fix/{n++} n==1' "$OUT/build/fix.sh" | grep -v '^$' | head -12 | sed 's/^/      /'
build_rc=0; docker build -q -t kbx53-web:hardened --build-arg IMAGE=kbx53-web:legacy -f "$HERE/fix.Dockerfile" "$OUT/build" >/dev/null || build_rc=$?
build kbx53-scan:hardened scan.Dockerfile --build-arg IMAGE=kbx53-web:hardened
note "kbx53-web:hardened is built FROM the legacy image with fix.sh as one RUN step (build exit code $build_rc)."
expect_eq "fixes in fix.sh" "$(grep -c 'BEGIN fix' "$OUT/build/fix.sh")" 14
check "Apache is still installed" has_pkg hardened apache2
check "telnet is gone" bash -c "! docker run --rm kbx53-web:hardened dpkg-query -W -f '\${Status}' inetutils-telnet 2>/dev/null | grep -q 'install ok installed'"

step "4. Scan the hardened image"
scan hardened hardened "$WEB" --tailoring-file /tailoring.xml
s hardened
note "oscap exit code $RC. Before and after: out/tailored.html and out/hardened.html."
expect_eq "rules that fail" "$(s hardened --count fail)" 0
expect_eq "oscap exit code" "$RC" 0

note "finished in $(( $(date +%s) - T0 ))s"
summary "Project 53 - OpenSCAP and the SCAP Security Guide"
