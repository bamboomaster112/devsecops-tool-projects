#!/usr/bin/env bash
# Project 19 - OWASP Dependency-Check: Log4Shell inside a fat JAR.
# One JAR file hides seven libraries. Dependency-Check opens it, matches each library to the NVD,
# and leaves you to separate real findings from CPE noise, with a suppression file you can defend.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq curl python3 sha256sum
OUT="$(out_dir "$HERE")"
DC_IMAGE="owasp/dependency-check:13.1.0"
DCDATA="$HOME/.kbx/dependency-check"
FEED='https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{0}.json.gz'
mkdir -p "$DCDATA"
T0=$(date +%s)

# dc <args...>: Dependency-Check in its container, working in out/ (KBX_DC_CLI=<path>: a local CLI instead)
dc() {
  if [[ -n "${KBX_DC_CLI:-}" ]]; then (cd "$OUT" && "$KBX_DC_CLI" --data "$DCDATA" "$@")
  else docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e JAVA_OPTS="-Xmx1536m" \
         -v "$DCDATA:/data" -v "$OUT:/w" -w /w "$DC_IMAGE" --data /data "$@"; fi
}
# scan <jar> <report dir> [extra args]: exit code in $RC
scan() {
  local jar="$1" dir="$2"; shift 2
  mkdir -p "$OUT/$dir"
  dc --scan "$jar" --project orders-service --out "$dir" --format JSON --format HTML --format SARIF \
     --noupdate --disableOssIndex "$@" > "$OUT/$dir.log" 2>&1; RC=$?
}
# build_jar <set> <jar name>: download one set from app/libs.txt, check SHA-256, pack it like Spring Boot
build_jar() {
  local set="$1" jar="$2" path sha f
  mkdir -p "$OUT/lib/$set"
  while read -r s path sha; do
    [[ "$s" == "$set" ]] || continue
    f="$HOME/.kbx/cache/maven/$path"   # downloaded once, checked every time
    [[ -s "$f" ]] || { mkdir -p "$(dirname "$f")" && curl -fsSL --retry 4 --retry-delay 3 --retry-all-errors -o "$f" "https://repo1.maven.org/maven2/$path"; } || return 1
    echo "$sha  $f" | sha256sum -c --quiet || return 1
    cp "$f" "$OUT/lib/$set/"
  done < <(grep -v '^#' "$HERE/app/libs.txt")
  python3 - "$OUT/lib/$set" "$OUT/$jar" "$HERE/app/application.properties" <<'EOF'
import sys, zipfile, glob, os
src, jar, props = sys.argv[1:]
with zipfile.ZipFile(jar, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: org.springframework.boot.loader.launch.JarLauncher\n"
               "Start-Class: com.kbx.orders.App\nImplementation-Title: orders-service\n")
    z.write(props, "BOOT-INF/classes/application.properties")
    for j in sorted(glob.glob(src + "/*.jar")):
        z.write(j, "BOOT-INF/lib/" + os.path.basename(j), compress_type=zipfile.ZIP_STORED)
EOF
}
list_jar() { python3 -c 'import sys,zipfile; [print("    %-44s %8.0f KB" % (i.filename, i.file_size/1024)) for i in zipfile.ZipFile(sys.argv[1]).infolist()]' "$1"; }
report_table() {
  printf '    %-30s %4s %5s %4s  %s\n' library CVEs top KEV "first CVEs"
  jq -r '[.dependencies[] | select(.vulnerabilities) |
          {f: (.fileName | sub(".*: "; "")), n: (.vulnerabilities | length),
           top: ([.vulnerabilities[] | .cvssv3.baseScore // .cvssv2.score // 0] | max),
           kev: ([.vulnerabilities[] | select(.knownExploitedVulnerability)] | length),
           ids: ([.vulnerabilities[].name] | .[0:2] | join(" "))}] | sort_by(-.top)[] |
         [.f, .n, .top, .kev, .ids] | @tsv' "$1" |
    while IFS=$'\t' read -r f n top kev ids; do printf '    %-30s %4s %5s %4s  %s\n' "$f" "$n" "$top" "$kev" "$ids"; done
}
count() { jq '[.dependencies[].vulnerabilities[]?] | length' "$1"; }
count_for() { jq --arg j "$2" '[.dependencies[] | select(.fileName | endswith($j)) | .vulnerabilities[]?] | length' "$1"; }

banner "Project 19 - OWASP Dependency-Check: Log4Shell inside a fat JAR" \
       "One JAR, seven libraries inside. Find the real problems, explain the noise, gate the build."
fact "Dependency-Check was started by Jeremy Long in 2012 and is an OWASP Flagship project."
fact "Log4Shell (CVE-2021-44228) went on CISA's Known Exploited Vulnerabilities list on 10 December 2021, the day it was published."

step "0. The service: one JAR file with seven libraries inside"
build_jar v1 orders-service.jar; built=$?
list_jar "$OUT/orders-service.jar"
note "Like a Spring Boot fat JAR: the libraries sit inside BOOT-INF/lib. There is no pom.xml or lock file to read."
expect_eq "libraries downloaded from Maven Central match app/libs.txt" "$built" 0
[[ "$built" -eq 0 ]] || { summary "Project 19 - Dependency-Check"; exit 1; }

step "1. Fill the vulnerability database from NVD's JSON feeds, no API key"
docker image inspect "$DC_IMAGE" >/dev/null 2>&1 || { note "pulling $DC_IMAGE (about 1 GB, once)"; quiet docker pull "$DC_IMAGE"; }
note "source: one file per year, $FEED"
t=$(date +%s)
dc --updateonly --nvdDatafeed "$FEED" --disableOssIndex > "$OUT/update.log" 2>&1; rc=$?
grep -E 'Download Started|Skipping|complete|ERROR' "$OUT/update.log" | sed -E 's/^\[[A-Z]+\] //; s#https://nvd.nist.gov/feeds/json/cve/2.0/##' | awk 'NR<=2 || /complete|Skipping|ERROR/' | cut -c1-100 | sed 's/^/    /'
note "database: $(du -sh "$DCDATA" | cut -f1) in ~/.kbx/dependency-check, update took $(( $(date +%s) - t ))s; later runs fetch only what changed"
expect_eq "database update exit code" "$rc" 0

step "2. Scan the JAR"
scan orders-service.jar report-v1
report_table "$OUT/report-v1/dependency-check-report.json"
jq -r '[.dependencies[].vulnerabilities[]? | select(.knownExploitedVulnerability)] | unique_by(.name)[] |
       "    KEV: \(.name) \(.knownExploitedVulnerability.Name), listed \(.knownExploitedVulnerability.DateAdded)"' \
   "$OUT/report-v1/dependency-check-report.json"
note "$(count "$OUT/report-v1/dependency-check-report.json") findings in total. Open out/report-v1/dependency-check-report.html for the full report."
check "Log4Shell found in log4j-core" jqt '[.dependencies[] | select(.fileName | endswith("log4j-core-2.14.1.jar")) | .vulnerabilities[].name] | index("CVE-2021-44228")' "$OUT/report-v1/dependency-check-report.json"
check "Text4Shell (CVE-2022-42889) found in commons-text" jqt '[.dependencies[].vulnerabilities[]?.name] | index("CVE-2022-42889")' "$OUT/report-v1/dependency-check-report.json"
expect_ge "findings marked as known exploited (CISA KEV)" "$(jq '[.dependencies[].vulnerabilities[]? | select(.knownExploitedVulnerability)] | length' "$OUT/report-v1/dependency-check-report.json")" 1

step "3. Triage: read the advisory before you suppress anything"
note "log4j-api has $(count_for "$OUT/report-v1/dependency-check-report.json" log4j-api-2.14.1.jar) findings. Which Log4j module each advisory names:"
jq -r '.dependencies[] | select(.fileName | endswith("log4j-api-2.14.1.jar")) | .vulnerabilities[] |
       [.name, (.cvssv3.baseScore // 0), ([.description | scan("Log4j (API|Core|1-to-Log4j 2 bridge)")[0]] | first // "?")] | @tsv' \
   "$OUT/report-v1/dependency-check-report.json" | while IFS=$'\t' read -r id score mod; do
  printf '      %-16s CVSS %-4s  advisory names: Log4j %s\n' "$id" "$score" "$mod"; done
note "NVD's CPE is cpe:2.3:a:apache:log4j, the whole project, so every Log4j jar matches every Log4j CVE."
note "app/suppression.xml: one CVE on one module per entry, with the reason, the reviewer and a ticket:"
python3 - "$HERE/app/suppression.xml" <<'EOF'
import sys, re, xml.etree.ElementTree as ET
ns = {"s": "https://jeremylong.github.io/DependencyCheck/dependency-suppression.1.3.xsd"}
for e in ET.parse(sys.argv[1]).getroot().findall("s:suppress", ns):
    purl = re.sub(r"^\^pkg:maven/|@\.\*\$$|\\", "", e.find("s:packageUrl", ns).text)
    until = f"  until {e.get('until')}" if e.get("until") else ""
    print(f"      {e.find('s:cve', ns).text}  on {purl}{until}")
EOF
cp "$HERE/app/suppression.xml" "$OUT/suppression.xml"
scan orders-service.jar report-v1-triaged --suppression suppression.xml
R1="$OUT/report-v1/dependency-check-report.json"; R2="$OUT/report-v1-triaged/dependency-check-report.json"
note "findings: $(count "$R1") before, $(count "$R2") after, $(jq '[.dependencies[].suppressedVulnerabilities[]?] | length' "$R2") suppressed and still listed in the report"
note "log4j-api now: $(jq -r '[.dependencies[] | select(.fileName | endswith("log4j-api-2.14.1.jar")) | .vulnerabilities[]?.name] | join(" ")' "$R2"), a real issue in Log4j API"
expect_eq "findings left on log4j-api" "$(count_for "$R2" log4j-api-2.14.1.jar)" 1
check "Log4Shell is still reported" jqt '[.dependencies[].vulnerabilities[]?.name] | index("CVE-2021-44228")' "$R2"

step "4. The gate: fail the build on CVSS 7 or higher"
scan orders-service.jar report-v1-gate --suppression suppression.xml --failOnCVSS 7
grep -oE '^orders-service.jar: [^ ]+' "$OUT/report-v1-gate.log" | sed 's/^orders-service.jar: /    blocked: /'
note "Dependency-Check exit code: $RC"
expect_eq "exit code when a finding reaches CVSS 7" "$RC" 15

step "5. The fix: current versions of all seven libraries"
build_jar v2 orders-service.jar; built=$?
note "$(python3 -c 'import sys,zipfile; print(", ".join(n[13:] for n in zipfile.ZipFile(sys.argv[1]).namelist() if n.startswith("BOOT-INF/lib/")))' "$OUT/orders-service.jar")" | fold -s -w 104 | sed '2,$s/^/    /'
scan orders-service.jar report-v2 --suppression suppression.xml --failOnCVSS 7
note "findings: $(count "$OUT/report-v2/dependency-check-report.json"), exit code: $RC"
expect_eq "rebuilt JAR matches app/libs.txt" "$built" 0
expect_eq "findings after the upgrade" "$(count "$OUT/report-v2/dependency-check-report.json")" 0
expect_eq "the gate passes" "$RC" 0

note "finished in $(( $(date +%s) - T0 ))s; HTML, JSON and SARIF reports are in out/report-*/"
summary "Project 19 - Dependency-Check"
