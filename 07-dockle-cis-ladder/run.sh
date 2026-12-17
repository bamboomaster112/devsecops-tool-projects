#!/usr/bin/env bash
# Project 07 - Dockle: climb the CIS Docker Benchmark ladder.
# Five versions of the same image, from "everything wrong" to "nothing left to flag".
# Dockle inspects the built image (not the Dockerfile), so it sees what actually ships.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need dockle docker jq
OUT="$(out_dir "$HERE")"
BUILD="$OUT/build"; mkdir -p "$BUILD"
cd "$HERE" || exit 1          # Dockle reads .dockleignore from the current folder
start=$(date +%s)

banner "Project 07 - Dockle: climb the CIS Docker Benchmark ladder" \
  "Same app, five images. Each rung fixes one class of problem until Dockle has nothing left to say."
fact "Dockle checks a built image against CIS Docker Benchmark items plus its own best practices,"
fact "so it sees what really ships, including files the Dockerfile copied and later 'deleted'."

cp "$HERE/app.py" "$HERE"/stages/*.Dockerfile "$BUILD/"
# A dummy file named like an SSH private key (it contains no key) for rung 0.
printf 'not a real key, just a file name Dockle knows to look for\n' > "$BUILD/id_rsa"

printf '\n    %-22s %5s %5s %5s %5s  %s\n' rung FATAL WARN INFO PASS "what is still flagged"
for f in "$BUILD"/[0-9]-*.Dockerfile; do
  rung="$(basename "$f" .Dockerfile)"; n="${rung%%-*}"; tag="kbx/dockle-ladder:$n"
  if ! docker build -q -f "$f" -t "$tag" "$BUILD" >/dev/null 2>"$OUT/build-$n.log"; then
    fail "could not build rung $rung (see out/build-$n.log)"; continue
  fi
  dockle -f json -o "$OUT/rung-$n.json" "$tag" >/dev/null 2>&1
  s="$(jq -r '.summary | "\(.fatal) \(.warn) \(.info) \(.pass)"' "$OUT/rung-$n.json")"
  codes="$(jq -r '[.details[] | select(.level != "PASS" and .level != "SKIP" and .level != "IGNORE") | .code] | join(" ")' "$OUT/rung-$n.json")"
  read -r fatal warn info passed <<<"$s"
  printf '    %-22s %5s %5s %5s %5s  %s\n' "$rung" "$fatal" "$warn" "$info" "$passed" "${codes:--}"
  eval "FATAL_$n=$fatal WARN_$n=$warn INFO_$n=$info"
done

step "What rung 0 got wrong (Dockle's own words)"
jq -r '.details[] | select(.level == "FATAL" or .level == "WARN") | "    \(.level | .[0:5])  \(.code)  \(.title)\n             \(.alerts[0])"' \
  "$OUT/rung-0.json" | cut -c1-140

step "Checks"
expect_ge "rung 0: FATAL findings" "${FATAL_0:-0}" 4
check "rung 0: the password in ENV and the id_rsa file are both caught (CIS-DI-0010)" \
  jqt '[.details[] | select(.code == "CIS-DI-0010") | .alerts[]] | length >= 2' "$OUT/rung-0.json"
check "rung 1: no credential findings left" \
  jqt '[.details[] | select(.code == "CIS-DI-0010" and .level != "PASS")] | length == 0' "$OUT/rung-1.json"
expect_eq "rung 2: FATAL findings" "${FATAL_2:-?}" "0"
expect_eq "rung 3: WARN findings (non-root user is set)" "${WARN_3:-?}" "0"
expect_eq "rung 4: FATAL + WARN + INFO" "$(( ${FATAL_4:-9} + ${WARN_4:-9} + ${INFO_4:-9} ))" "0"
check "CIS-DI-0005 is ignored on purpose, and .dockleignore says why" \
  bash -c "grep -q '^CIS-DI-0005' '$HERE/.dockleignore' && grep -q 'retiring DCT' '$HERE/.dockleignore' \
    && jq -e '[.details[] | select(.code == \"CIS-DI-0005\")] | length == 0' '$OUT/rung-4.json' >/dev/null"

step "Why rung 4 matters: setuid programs are doors to root"
before="$(docker run --rm --entrypoint sh kbx/dockle-ladder:3 -c 'find / -xdev -perm /6000 -type f 2>/dev/null' | tr '\n' ' ')"
after="$(docker run --rm --entrypoint sh kbx/dockle-ladder:4 -c 'find / -xdev -perm /6000 -type f 2>/dev/null' | tr '\n' ' ')"
note "rung 3 setuid/setgid files: ${before:-none}"
note "rung 4 setuid/setgid files: ${after:-none}"
fact "PwnKit (CVE-2021-4034) was a bug in pkexec, a setuid-root program installed by default on every"
fact "major Linux distribution. It hid for 12+ years. A program without the setuid bit cannot be that door."
check "rung 4 has no setuid or setgid files" test -z "$after"
check "and the app still runs as the unprivileged user" \
  bash -c '[[ "$(docker run --rm --entrypoint id kbx/dockle-ladder:4 -un)" == app ]]'

step "Use it as a gate in CI"
if dockle --exit-code 1 --exit-level warn kbx/dockle-ladder:4 >/dev/null 2>&1; then
  pass "rung 4 passes: dockle --exit-code 1 --exit-level warn"
else
  fail "rung 4 should pass the gate"
fi
if dockle --exit-code 1 --exit-level warn kbx/dockle-ladder:0 >/dev/null 2>&1; then
  fail "rung 0 should fail the gate"
else
  pass "rung 0 is blocked by the same gate"
fi

note "finished in $(( $(date +%s) - start ))s; reports are in out/"
summary "Project 07 - Dockle"
