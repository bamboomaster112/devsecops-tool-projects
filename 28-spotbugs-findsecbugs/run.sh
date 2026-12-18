#!/usr/bin/env bash
# Project 28 - SpotBugs and FindSecBugs: security bugs found in compiled Java, then proven and fixed.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker curl python3 sha256sum
OUT="$(out_dir "$HERE")"
JDK="eclipse-temurin:21-jdk-alpine"
CACHE="$HOME/.kbx/cache/spotbugs"
T0=$(date +%s)

# fetch <url> <file> <sha256>: download once into the cache, check every time
fetch() {
  [[ -s "$CACHE/$2" ]] || curl -fsSL --retry 4 --retry-delay 3 --retry-all-errors -o "$CACHE/$2" "$1" || return 1
  echo "$3  $CACHE/$2" | sha256sum -c --quiet
}
# jdk <command>: run in the JDK image with the lab folder at /w and the tools at /t
jdk() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$OUT:/w" -v "$CACHE:/t:ro" -w /w "$JDK" sh -c "$*"
}
SB="java -jar /t/spotbugs-4.10.5/lib/spotbugs.jar -textui -quiet -effort:max -auxclasspath /t/h2-2.5.252.jar"
FSB="-pluginList /t/findsecbugs-plugin-1.14.0.jar"
# summary_of <xml>: one line per finding -> priority, category, pattern, location
findings() {
  python3 - "$1" <<'EOF'
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
prio = {"1": "High", "2": "Medium", "3": "Low"}
for b in root.iter("BugInstance"):
    src = b.find("SourceLine")
    line = src.get("start") if src is not None and src.get("start") else "?"
    if src is not None and src.get("sourcefile"):
        where = f'{src.get("sourcefile")}:{line}'
    else:
        m, c = b.find("Method"), b.find("Class")
        where = f'{c.get("classname").split(".")[-1]}.{m.get("name") if m is not None else "?"}() (no line)'

    print(f'{prio.get(b.get("priority"), "?")}\t{b.get("category")}\t{b.get("type")}\t{where}')
EOF
}
count_cat() { findings "$1" | awk -F'\t' -v c="$2" '$2 == c' | wc -l; }

banner "Project 28 - SpotBugs and FindSecBugs: bugs in compiled Java" \
       "Bytecode is enough: find the bugs, prove four of them, fix them, and write down the one you accept."
fact "SpotBugs is the successor of FindBugs (2006, University of Maryland). It analyses .class files, not source code."
fact "FindSecBugs adds more than 140 security bug patterns to SpotBugs, from SQL injection to weak crypto and XXE."

step "0. A billing library, compiled"
mkdir -p "$CACHE"
fetch https://github.com/spotbugs/spotbugs/releases/download/4.10.5/spotbugs-4.10.5.tgz spotbugs-4.10.5.tgz \
  cce3244900cc215ccd9f5a8db29ed9468fc47824faf662f4fad005343d96007e && { [[ -d "$CACHE/spotbugs-4.10.5" ]] || tar -xzf "$CACHE/spotbugs-4.10.5.tgz" -C "$CACHE"; }; t1=$?
fetch https://repo1.maven.org/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/1.14.0/findsecbugs-plugin-1.14.0.jar \
  findsecbugs-plugin-1.14.0.jar 6fa340344fa433ff46c2985dab1010e8bc739f9395c983594a5240095e92abc8; t2=$?
fetch https://repo1.maven.org/maven2/com/h2database/h2/2.5.252/h2-2.5.252.jar h2-2.5.252.jar \
  90b11dc413da82070ef15fc943282c1408e6ffd34fa68998335fea8603b5ff20; t3=$?
cp -r "$HERE/app" "$HERE/app-fixed" "$HERE/proof" "$OUT/"
for f in "$OUT"/app/src/com/kbx/billing/*.java; do note "$(printf '%-24s' "$(basename "$f")") $(grep -m1 '^/\*\*' "$f" | sed 's#^/\*\* *##; s# *\*/$##')"; done
jdk 'mkdir -p /tmp/c && javac -g -d /tmp/c $(find app/src -name "*.java") && jar cf billing.jar -C /tmp/c . &&
     mkdir -p /tmp/n && javac -g:none -d /tmp/n $(find app/src -name "*.java") && jar cf billing-nodebug.jar -C /tmp/n .'; built=$?
note "javac -> billing.jar ($(du -k "$OUT/billing.jar" | cut -f1) KB) and billing-nodebug.jar (no line numbers, as some release builds ship)"
expect_eq "SpotBugs, FindSecBugs and H2 downloads match their SHA-256" "$t1$t2$t3" 000
expect_eq "the library compiles" "$built" 0

step "1. SpotBugs on its own"
jdk "$SB -xml:withMessages -output spotbugs.xml billing.jar"
findings "$OUT/spotbugs.xml" | sort | awk -F'\t' '{printf "    %-7s %-13s %-41s %s\n", $1, $2, $3, $4}'
note "$(findings "$OUT/spotbugs.xml" | wc -l) findings; SECURITY: $(count_cat "$OUT/spotbugs.xml" SECURITY). SpotBugs knows a few security patterns, and many bug patterns."
expect_eq "security findings from SpotBugs alone" "$(count_cat "$OUT/spotbugs.xml" SECURITY)" 2

step "2. SpotBugs with the FindSecBugs plugin"
jdk "$SB $FSB -xml:withMessages -output findsecbugs.xml billing.jar"
findings "$OUT/findsecbugs.xml" | awk -F'\t' '$2 == "SECURITY"' | sort -t$'\t' -k4 | awk -F'\t' '{printf "    %-7s %-41s %s\n", $1, $3, $4}'
note "$(count_cat "$OUT/findsecbugs.xml" SECURITY) security findings: XXE, SQL injection, command injection, path traversal,"
note "deserialization, a predictable Random, MD5, DES in ECB mode with a hard-coded key, and a hard-coded password."
expect_ge "security findings with FindSecBugs" "$(count_cat "$OUT/findsecbugs.xml" SECURITY)" 14

step "3. No source, no line numbers: still found"
jdk "$SB $FSB -xml:withMessages -output nodebug.xml billing-nodebug.jar"
note "billing-nodebug.jar was compiled with javac -g:none: no line numbers, no local variable names."
note "security findings: $(count_cat "$OUT/nodebug.xml" SECURITY) (with debug info: $(count_cat "$OUT/findsecbugs.xml" SECURITY)). Example without a line number:"
findings "$OUT/nodebug.xml" | awk -F'\t' '$3 == "XXE_DOCUMENT"' | awk -F'\t' '{printf "      %s %s at %s\n", $1, $3, $4}'
note "So SpotBugs can check a vendor's JAR or an old build you no longer have the source for."
expect_eq "security findings without debug info" "$(count_cat "$OUT/nodebug.xml" SECURITY)" "$(count_cat "$OUT/findsecbugs.xml" SECURITY)"

step "4. Proof against the vulnerable library"
jdk 'mkdir -p /tmp/c /tmp/p && javac -d /tmp/c $(find app/src -name "*.java") && javac -d /tmp/p -cp /tmp/c $(find proof -name "*.java") &&
     java -cp /tmp/c:/tmp/p:/t/h2-2.5.252.jar com.kbx.proof.Proofs' 2>/dev/null | grep '^PROOF' > "$OUT/proofs-vulnerable.txt"
while read -r _ name verdict rest; do printf '    %-18s %-10s %s\n' "$name" "${verdict%:}" "$rest"; done < "$OUT/proofs-vulnerable.txt"
expect_eq "attacks that worked" "$(grep -c EXPLOITED "$OUT/proofs-vulnerable.txt")" 4

step "5. The fixed library"
printf '    %-20s %s\n' "SQL" "PreparedStatement with ?, closed with try-with-resources" \
  "XML" "disallow-doctype-decl: a DOCTYPE is an error, so no external entities" \
  "files" "resolve + normalize + startsWith(reports folder); the class is final" \
  "processes" "ProcessBuilder(\"pdftotext\", path): one argument, no shell" \
  "settings" "a properties file instead of Java deserialization" \
  "crypto" "SecureRandom, PBKDF2 with a salt, AES-GCM with a key from the environment"
jdk "mkdir -p /tmp/c && javac -g -d /tmp/c \$(find app-fixed/src -name '*.java') && jar cf billing-fixed.jar -C /tmp/c . &&
     $SB $FSB -exclude app-fixed/spotbugs-exclude.xml -xml:withMessages -output fixed.xml billing-fixed.jar"
note "spotbugs-exclude.xml accepts one finding, with its reason:"
grep -E 'COMMAND_INJECTION in|keeps the path' "$OUT/app-fixed/spotbugs-exclude.xml" | sed 's/^ *<!-- *//; s/ *-->$//; s/^ */      /'
jdk 'mkdir -p /tmp/c /tmp/p && javac -d /tmp/c $(find app-fixed/src -name "*.java") && javac -d /tmp/p -cp /tmp/c $(find proof -name "*.java") &&
     java -cp /tmp/c:/tmp/p:/t/h2-2.5.252.jar com.kbx.proof.Proofs' 2>/dev/null | grep '^PROOF' > "$OUT/proofs-fixed.txt"
while read -r _ name verdict rest; do printf '    %-18s %-10s %s\n' "$name" "${verdict%:}" "$(cut -c1-80 <<<"$rest")"; done < "$OUT/proofs-fixed.txt"
note "findings in the fixed library: $(findings "$OUT/fixed.xml" | wc -l)"
expect_eq "findings in the fixed library, after the reviewed exclusion" "$(findings "$OUT/fixed.xml" | wc -l)" 0
expect_eq "attacks that were blocked" "$(grep -c BLOCKED "$OUT/proofs-fixed.txt")" 4

note "finished in $(( $(date +%s) - T0 ))s; SpotBugs XML reports are in out/"
summary "Project 28 - SpotBugs and FindSecBugs"
