#!/usr/bin/env bash
# Project 06 - Gitleaks: deleted is not gone.
# A token copied into an image and deleted a step later is still in the image. So is a token
# passed as a build argument. Gitleaks finds both; a BuildKit secret mount leaves nothing behind.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../lib/common.sh"
need gitleaks docker python3 jq
OUT="$(out_dir "$HERE")"
BUILD="$OUT/build"; mkdir -p "$BUILD"
GL=(--config "$HERE/gitleaks.toml" --no-banner --redact --report-format json --exit-code 0)
start=$(date +%s)

banner "Project 06 - Gitleaks: deleted is not gone" \
  "Image layers and build history remember every secret you ever put in them."
fact "Codecov 2021: the attacker extracted a cloud storage key from an intermediate layer of a"
fact "public Codecov Docker image, then used it to tamper with the Bash Uploader."
fact "GitGuardian (2025 report): 23.8 million new secrets leaked on public GitHub in 2024, and over"
fact "100,000 valid secrets found in 15 million public Docker Hub images."

found() {  # found <report.json> <rule-id> -> number of findings for that rule
  jq --arg r "$2" '[.[] | select(.RuleID == $r)] | length' "$1"
}

step "0. Fake credentials for this run (random, generated now, never committed)"
GH_TOKEN="ghp_$(rand_alnum 36)"
KBX_TOKEN="kbx_live_$(rand_hex 16)"
printf 'GITHUB_TOKEN=%s\nKBX_API_TOKEN=%s\n' "$GH_TOKEN" "$KBX_TOKEN" > "$BUILD/deploy.env"
cp "$HERE"/Dockerfile.* "$BUILD/"
note "out/build/deploy.env holds a GitHub-style token and a token in our own kbx_live_ format"

step "1. Copy the file in, use it, delete it"
docker build -q -f "$BUILD/Dockerfile.leaky" -t kbx/leaky:1.0 "$BUILD" >/dev/null
check "the final filesystem has no /tmp/deploy.env" \
  docker run --rm --entrypoint sh kbx/leaky:1.0 -c 'test ! -e /tmp/deploy.env'
docker history --format '    {{.Size | printf "%-8s"}} {{.CreatedBy}}' kbx/leaky:1.0 | head -3 | cut -c1-110

step "2. Unpack every layer and scan them with Gitleaks"
docker save kbx/leaky:1.0 -o "$OUT/leaky.tar"
python3 "$HERE/extract_layers.py" "$OUT/leaky.tar" "$OUT/leaky-layers" | tail -3
gitleaks dir "$OUT/leaky-layers" "${GL[@]}" --report-path "$OUT/leaky-layers.json" 2>/dev/null
jq -r '.[] | "    \(.RuleID)  in \(.File | sub(".*/leaky-layers/"; ""))  ->  \(.Secret)"' "$OUT/leaky-layers.json"
expect_ge "GitHub token found in the 'deleted' file's layer" "$(found "$OUT/leaky-layers.json" github-pat)" 1
expect_ge "kbx_live_ token found by our custom rule" "$(found "$OUT/leaky-layers.json" kbx-live-api-token)" 1
check "the finding points at tmp/deploy.env in an earlier layer" \
  jqt '[.[] | select(.File | test("layer-[0-9]+/tmp/deploy.env"))] | length > 0' "$OUT/leaky-layers.json"

step "3. Build arguments end up in the image history"
docker build -q -f "$BUILD/Dockerfile.buildarg" --build-arg GITHUB_TOKEN="$GH_TOKEN" -t kbx/leaky-arg:1.0 "$BUILD" >/dev/null
docker history --no-trunc --format '{{.CreatedBy}}' kbx/leaky-arg:1.0 > "$OUT/history.txt"
gitleaks stdin "${GL[@]}" --report-path "$OUT/history.json" < "$OUT/history.txt" 2>/dev/null
jq -r '.[] | "    \(.RuleID)  in docker history  ->  \(.Secret)"' "$OUT/history.json"
expect_ge "GitHub token found in 'docker history' of the build-arg image" "$(found "$OUT/history.json" github-pat)" 1
note "Anyone who can pull the image can run docker history. Build args are not secrets."

step "4. The fix: a BuildKit secret mount"
docker build -q -f "$BUILD/Dockerfile.secretmount" --secret id=deploy,src="$BUILD/deploy.env" \
  -t kbx/no-leak:1.0 "$BUILD" >/dev/null
check "the build still used the secret (its output file exists)" \
  docker run --rm --entrypoint sh kbx/no-leak:1.0 -c 'test -s /tmp/fetched'
docker save kbx/no-leak:1.0 -o "$OUT/no-leak.tar"
python3 "$HERE/extract_layers.py" "$OUT/no-leak.tar" "$OUT/no-leak-layers" >/dev/null
gitleaks dir "$OUT/no-leak-layers" "${GL[@]}" --report-path "$OUT/no-leak-layers.json" 2>/dev/null
docker history --no-trunc --format '{{.CreatedBy}}' kbx/no-leak:1.0 \
  | gitleaks stdin "${GL[@]}" --report-path "$OUT/no-leak-history.json" 2>/dev/null
expect_eq "our tokens in the layers of the fixed image" \
  "$(( $(found "$OUT/no-leak-layers.json" github-pat) + $(found "$OUT/no-leak-layers.json" kbx-live-api-token) ))" "0"
expect_eq "our tokens in the history of the fixed image" \
  "$(( $(found "$OUT/no-leak-history.json" github-pat) + $(found "$OUT/no-leak-history.json" kbx-live-api-token) ))" "0"

step "5. Unit-test the custom rule (gitleaks.toml) before trusting it"
n=0
while read -r expect text; do
  [[ -z "$expect" || "$expect" == \#* ]] && continue
  n=$((n + 1))
  line="${text//TOKEN/$(rand_hex 16)}"
  printf '%s\n' "$line" | gitleaks stdin "${GL[@]}" --report-path "$OUT/rule-test-$n.json" 2>/dev/null
  hits="$(found "$OUT/rule-test-$n.json" kbx-live-api-token)"
  got=ignore; (( hits > 0 )) && got=detect
  shown="${text//TOKEN/<random>}"
  expect_eq "case $n: $shown" "$got" "$expect"
done < "$HERE/rule-tests.txt"

note "finished in $(( $(date +%s) - start ))s; reports are in out/ (secrets in them are redacted)"
summary "Project 06 - Gitleaks"
