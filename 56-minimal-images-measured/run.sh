#!/usr/bin/env bash
# Project 56 - Minimal images, measured: one Go binary on five bases (Debian, Debian slim, distroless, Chainguard,
# scratch), compared on size, packages, CVEs, shells, users and wasted layers, with Syft, Grype and dive.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker syft grype dive python3
OUT="$(out_dir "$HERE")"
IMAGES=(debian slim distroless chainguard scratch)
T0=$(date +%s)

cleanup() { docker rm -f kbx56-debian kbx56-slim kbx56-distroless kbx56-chainguard kbx56-scratch >/dev/null 2>&1; }
trap cleanup EXIT
m() { python3 "$HERE/measure.py" "$OUT" "$@"; }
has_shell() { docker run --rm --entrypoint /bin/sh "kbx56:$1" -c 'exit 0' >/dev/null 2>&1; }
api() { docker run --rm --network "container:kbx56-$1" alpine:3.22 wget -qO- -T 3 http://127.0.0.1:8080/ 2>/dev/null; }

banner "Project 56 - Minimal images, measured" \
       "One Go binary on five bases: size, packages, CVEs, shells, users and wasted layers, measured instead of argued."
fact "Distroless and Chainguard images have no shell and no package manager: an attacker who gets in has no tools to use."
fact "A CVE in a package the app never loads is still on every scanner report, and someone still has to triage it."

step "0. One binary, five images"
docker image inspect alpine:3.22 >/dev/null 2>&1 || quiet docker pull alpine:3.22   # the side container for steps 3 and 4
for t in "${IMAGES[@]}"; do
  docker build -q --target "$t" -t "kbx56:$t" "$HERE" >/dev/null || { echo "build of $t failed" >&2; exit 1; }
  docker image inspect -f '{{.Size}}' "kbx56:$t" > "$OUT/size-$t.txt"
done
note "app/main.go: a status API using only Go's standard library, built once with CGO off into a static binary."
note "Targets in the Dockerfile: debian (debian:13 + curl), slim (debian:13-slim), distroless (static-debian13:nonroot),"
note "chainguard (cgr.dev/chainguard/static), scratch (nothing but the binary)."
note "Tools: syft $(syft version 2>/dev/null | awk '/^Version:/ {print $2}'), grype $(grype version 2>/dev/null | awk '/^Version:/ {print $2}'), dive $(dive --version | awk '{print $2}')"
check "all five images were built" bash -c "for t in ${IMAGES[*]}; do docker image inspect kbx56:\$t >/dev/null || exit 1; done"

step "1. Packages and CVEs"
# Grype's database is about 4 GB on disk. Use the one already here if it is less than 4 days old (Grype refuses
# one older than 5), so a run does not download a fresh copy every day.
BUILT=$(grype db status 2>/dev/null | awk '/^Built:/ {print $2}')
if [ -n "$BUILT" ] && [ $(( ($(date +%s) - $(date -d "$BUILT" +%s)) / 86400 )) -lt 4 ]; then export GRYPE_DB_AUTO_UPDATE=false; fi
for t in "${IMAGES[@]}"; do
  syft -q "docker:kbx56:$t" -o json > "$OUT/sbom-$t.json" 2>/dev/null
  grype -q "sbom:$OUT/sbom-$t.json" -o json > "$OUT/vulns-$t.json" 2>"$OUT/grype-$t.err"
  export GRYPE_DB_AUTO_UPDATE=false   # the database was checked on the first scan
done
m "${IMAGES[@]}"
note "Grype database built $(grype db status 2>/dev/null | awk '/^Built:/ {print $2}'). Fixable = a fixed version exists."
note "Packages with the most CVEs in the debian image: $(m debian --top 5)."
note "curl and libcurl4t64 are there only for the HEALTHCHECK. The status API is a static binary: it loads none of them."
expect_ge "packages in the Debian image" "$(m debian --packages)" 50
expect_ge "packages in Debian that distroless does not have" "$(( $(m debian --packages) - $(m distroless --packages) ))" 40
expect_eq "operating system packages in scratch" "$(m scratch --os-cves)" 0
check "the distroless image has fewer CVEs than Debian slim" test "$(m distroless --cves)" -lt "$(m slim --cves)"

step "2. The binary's own CVEs go everywhere"
for t in "${IMAGES[@]}"; do printf '      %-11s %s CVEs in the Go binary and its modules\n' "$t" "$(m "$t" --binary-cves)"; done
note "The binary is identical in all five, so its CVEs are too: a minimal base removes the OS packages, not the app's own risk."
note "Built with $(docker run --rm golang:1.27-alpine go version | awk '{print $3}'). When a Go CVE is published, all five get it, and only a rebuild fixes it."
check "the binary's CVE count is the same in every image" bash -c "[ \$(for t in ${IMAGES[*]}; do python3 '$HERE/measure.py' '$OUT' \$t --binary-cves; done | sort -u | wc -l) -eq 1 ]"

step "3. Shells, users and health checks"
for t in "${IMAGES[@]}"; do docker run -d --name "kbx56-$t" "kbx56:$t" >/dev/null; done
sleep 8
printf '      %-11s %-6s %-16s %-10s %s\n' image shell "runs as" health "GET /"
for t in "${IMAGES[@]}"; do
  sh=no; has_shell "$t" && sh=yes
  printf '      %-11s %-6s %-16s %-10s %s\n' "$t" "$sh" "uid $(api "$t" | python3 -c 'import json, sys; print(json.load(sys.stdin)["uid"])' 2>/dev/null)" \
    "$(docker inspect -f '{{.State.Health.Status}}' "kbx56-$t")" "$(api "$t" | head -c 60)"
done
note "Only the debian image runs as root, because nobody set USER. Its health check needs curl; the others call app -health."
check "the debian image runs as root" bash -c "docker run --rm --network container:kbx56-debian alpine:3.22 wget -qO- http://127.0.0.1:8080/ | grep -q '\"uid\":0'"
check "distroless, chainguard and scratch run as uid 65532" bash -c "for t in distroless chainguard scratch; do docker run --rm --network container:kbx56-\$t alpine:3.22 wget -qO- http://127.0.0.1:8080/ | grep -q '\"uid\":65532' || exit 1; done"
check "distroless, chainguard and scratch have no shell" bash -c "for t in distroless chainguard scratch; do docker run --rm --entrypoint /bin/sh kbx56:\$t -c true >/dev/null 2>&1 && exit 1; done; exit 0"

step "4. No shell? Debug from the side"
note "docker run --pid container:kbx56-distroless --network container:kbx56-distroless alpine:3.22 ..."
docker run --rm --pid container:kbx56-distroless --network container:kbx56-distroless alpine:3.22 \
  sh -c 'ps -o pid,user,args | head -2 | sed "s/^/      /"; printf "      /healthz: "; wget -qO- http://127.0.0.1:8080/healthz'
note "A throwaway container that shares the app's process and network namespaces brings its own tools and leaves with them."
check "the debug container sees the app process" bash -c "docker run --rm --pid container:kbx56-distroless alpine:3.22 ps -o args | grep -qx /app"

step "5. dive: wasted layers"
for t in debian slim distroless; do
  CI=true dive --ci --lowestEfficiency 0.95 --highestWastedBytes 20MB --highestUserWastedPercent 0.10 "kbx56:$t" \
    > "$OUT/dive-$t.txt" 2>&1; echo $? > "$OUT/dive-$t.rc"
done
sed 's/\x1b\[[0-9;]*m//g' "$OUT/dive-debian.txt" | awk '/^  efficiency:|^  wastedBytes:|^  userWastedPercent:/ {print "      " $0}'
note "The biggest wasted files in the debian image:"
sed 's/\x1b\[[0-9;]*m//g' "$OUT/dive-debian.txt" | awk '/^Count/ {on=1; next} /^Results/ {on=0} on && NF' | head -4 | sed 's/^/      /'
note "The apt lists are deleted in their own RUN, so the layer before still holds them. libcrypto is there twice because"
note "installing curl upgraded OpenSSL in a new layer, and the base layer's copy cannot be removed."
for t in debian slim distroless; do note "dive CI rules on $t: $(sed 's/\x1b\[[0-9;]*m//g' "$OUT/dive-$t.txt" | grep '^Result:')"; done
expect_eq "dive exit code for debian" "$(cat "$OUT/dive-debian.rc")" 1
expect_eq "dive exit code for slim" "$(cat "$OUT/dive-slim.rc")" 0

note "finished in $(( $(date +%s) - T0 ))s; SBOMs, Grype results and dive reports are in out/"
summary "Project 56 - Minimal images, measured"
