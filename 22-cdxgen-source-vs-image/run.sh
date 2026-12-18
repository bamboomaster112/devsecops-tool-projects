#!/usr/bin/env bash
# Project 22 - cdxgen and Syft: an SBOM from the source, an SBOM from the image, and what only one of them sees.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq curl python3 syft grype
OUT="$(out_dir "$HERE")"
CDXGEN="@cyclonedx/cdxgen@12.9.3"
GOSU_URL="https://github.com/tianon/gosu/releases/download/1.14/gosu-amd64"
GOSU_SHA="bd8be776e97ec2b911190a82d9ab3fa6c013ae6d3121eea3d0bfd5c82a0eaf8c"
mkdir -p "$HOME/.kbx/cache/npm"
T0=$(date +%s)
ensure_ci_image

# cdxgen in the job image, with a persistent npm cache so npx installs it only once
cdxgen() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e npm_config_update_notifier=false -e CDXGEN_TELEMETRY=false \
    "${KBX_DOCKER_EXTRA_ARGS[@]}" -v "$HOME/.kbx/cache/npm:/tmp/.npm" -v "$OUT/app:/w" -w /w "$KBX_CI_IMAGE" \
    npx -y "$CDXGEN" "$@"
}
purls() { jq -r '.components[].purl // empty | split("?")[0] | gsub("%40"; "@")' "$1" | sort -u; }
kinds() { jq -r '[.components[] | .purl // empty | ltrimstr("pkg:") | split("/")[0]] | group_by(.)[] | "\(.[0])=\(length)"' "$1" | paste -sd' '; }
gtypes() { jq -r '[.matches[].artifact.type] | group_by(.)[] | "\(.[0])=\(length)"' "$1" | paste -sd' '; }
gcount() { jq '.matches | length' "$1"; }

banner "Project 22 - cdxgen and Syft: an SBOM from the source, an SBOM from the image" \
       "Two honest inventories of the same app, and the parts only one of them can see."
fact "cdxgen is the CycloneDX project's own SBOM generator; it reads source trees for more than 20 ecosystems."
fact "An SBOM made from the repository lists what you asked for. One made from the image lists what you ship."

step "0. The badge service: source, Dockerfile, image"
cp -r "$HERE/app" "$OUT/app"
note "package.json: $(jq -r '.dependencies | to_entries | map("\(.key) \(.value)") | join(", ")' "$OUT/app/package.json"); dev: $(jq -r '.devDependencies | keys | join(", ")' "$OUT/app/package.json")"
grep -E '^(FROM|COPY --chmod)' "$OUT/app/Dockerfile" | sed 's/^/    Dockerfile: /'
curl -fsSL -o "$OUT/app/gosu" "$GOSU_URL" && echo "$GOSU_SHA  $OUT/app/gosu" | sha256sum -c --quiet; dl=$?
(cd "$OUT/app" && in_node npm ci --omit=dev --no-audit --silent) > "$OUT/npm-ci.log" 2>&1
quiet docker build -t kbx-badges:1.3.0 "$OUT/app"; built=$?
note "CI ran npm ci --omit=dev ($(ls "$OUT/app/node_modules" | wc -l) packages), then docker build -> kbx-badges:1.3.0, $(docker image inspect kbx-badges:1.3.0 --format '{{.Size}}' | awk '{printf "%d MB", $1/1e6}')"
expect_eq "gosu download matches its SHA-256" "$dl" 0
expect_eq "image build" "$built" 0

step "1. Source SBOM with cdxgen"
cdxgen -t js -o bom-source.json . > "$OUT/cdxgen.log" 2>&1; rc=$?
S="$OUT/app/bom-source.json"
note "CycloneDX $(jq -r .specVersion "$S"): $(jq '.components | length' "$S") components, $(jq '.dependencies | length' "$S") dependency-graph entries"
note "dev dependencies (cdx:npm:package:development=true): $(jq '[.components[] | select(any(.properties[]?; .name == "cdx:npm:package:development" and .value == "true"))] | length' "$S")"
note "kinds: $(kinds "$S")"
expect_eq "cdxgen exit code" "$rc" 0
expect_ge "dev-only components marked" "$(jq '[.components[] | select(any(.properties[]?; .name == "cdx:npm:package:development" and .value == "true"))] | length' "$S")" 50

step "2. Image SBOM with Syft"
syft -q docker:kbx-badges:1.3.0 -o cyclonedx-json="$OUT/bom-image.json" 2>/dev/null; rc=$?
I="$OUT/bom-image.json"
note "CycloneDX $(jq -r .specVersion "$I"): $(jq '[.components[] | select(.purl)] | length' "$I") packages (plus $(jq '[.components[] | select(.type == "file")] | length' "$I") file entries)"
note "kinds: $(kinds "$I")"
jq -r '.components[] | select(.purl // "" | test("^pkg:(generic|golang/stdlib)")) | "    found by binary inspection: \(.name) \(.version)"' "$I"
note "npm packages by location: $(jq -r '[.components[] | select(.purl // "" | startswith("pkg:npm")) | ([.properties[]? | select(.name == "syft:location:0:path") | .value][0] // "" | if startswith("/app/") then "your app" else "the Node image (npm, corepack, yarn)" end)] | group_by(.) | map("\(.[0]) \(length)") | join("; ")' "$I")"
expect_eq "syft exit code" "$rc" 0
check "the image SBOM sees OS packages, Go modules and the Node binary" jqt '([.components[].purl // "" | select(startswith("pkg:apk"))] | length > 0) and ([.components[].purl // "" | select(startswith("pkg:golang"))] | length > 0) and ([.components[].purl // "" | select(startswith("pkg:generic/node"))] | length == 1)' "$I"

step "3. Compare the two inventories"
purls "$S" > "$OUT/src.txt"; purls "$I" > "$OUT/img.txt"
jq -r '.components[] | select(any(.properties[]?; .name == "cdx:npm:package:development" and .value == "true")) | .purl | split("?")[0] | gsub("%40"; "@")' "$S" | sort -u > "$OUT/dev.txt"
comm -23 "$OUT/src.txt" "$OUT/img.txt" > "$OUT/only-source.txt"; comm -13 "$OUT/src.txt" "$OUT/img.txt" > "$OUT/only-image.txt"
both=$(comm -12 "$OUT/src.txt" "$OUT/img.txt" | wc -l); osrc=$(wc -l < "$OUT/only-source.txt"); oimg=$(wc -l < "$OUT/only-image.txt")
odev=$(comm -12 "$OUT/only-source.txt" "$OUT/dev.txt" | wc -l)
printf '    %-22s %5s  %s\n' "in both" "$both" "your production dependencies (and a few the npm CLI happens to share)" \
  "only in the source" "$osrc" "$odev of them dev dependencies: eslint, mocha and their trees, never shipped" \
  "only in the image" "$oimg" "$(sed -E 's#^pkg:([^/]+)/.*#\1#' "$OUT/only-image.txt" | sort | uniq -c | awk '{printf "%s %s, ", $2, $1}' | sed 's/, $//')"
check "everything only in the source is a dev dependency" test "$osrc" -eq "$odev"
expect_ge "packages only the image SBOM sees" "$oimg" 100

step "4. Scan both SBOMs with Grype"
grype -q "sbom:$S" -o json > "$OUT/grype-source.json" 2>/dev/null
grype -q "sbom:$I" -o json > "$OUT/grype-image.json" 2>/dev/null
python3 - "$OUT/grype-source.json" "$OUT/grype-image.json" "$OUT/dev.txt" <<'EOF'
import json, sys
src, img = (json.load(open(f))["matches"] for f in sys.argv[1:3])
dev = {l.strip().replace("pkg:npm/", "") for l in open(sys.argv[3])}
def where(m):
    a, paths = m["artifact"], [l.get("path", "") for l in m["artifact"].get("locations", [])]
    if a["type"] == "apk": return "OS packages (Alpine 3.20)"
    if a["type"] == "binary": return f"Node.js runtime {a['version']}"
    if a["type"] == "go-module": return "gosu (built with Go 1.16)"
    if any(p.startswith("/usr/local/lib/node_modules") or p.startswith("/opt/yarn") for p in paths): return "npm/yarn bundled in the Node image"
    return "your production dependencies"
rows = {}
for m in img: rows.setdefault(where(m), [0, 0])[1] += 1
for m in src:
    a = m["artifact"]
    k = "dev dependencies (not shipped)" if f'{a["name"]}@{a["version"]}' in dev else "your production dependencies"
    rows.setdefault(k, [0, 0])[0] += 1
print(f"    {'where the vulnerable code lives':40} {'source SBOM':>11} {'image SBOM':>11}")
for k, (a, b) in sorted(rows.items(), key=lambda x: -x[1][1]):
    print(f"    {k:40} {a:>11} {b:>11}")
print(f"    {'total':40} {len(src):>11} {len(img):>11}")
EOF
check "the image SBOM finds more than the source SBOM" test "$(gcount "$OUT/grype-image.json")" -gt "$(gcount "$OUT/grype-source.json")"

step "5. Why is qs in the app? The dependency graph answers"
python3 - "$S" <<'EOF'
import json, sys
bom = json.load(open(sys.argv[1]))
name = {c["bom-ref"]: f'{c["name"]} {c["version"]}' for c in bom["components"]}
root = bom["metadata"]["component"]["bom-ref"]; name[root] = bom["metadata"]["component"]["name"] + " (your app)"
graph = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
target = next(r for r, n in name.items() if n.startswith("qs "))
prev, queue = {root: None}, [root]
while queue:
    r = queue.pop(0)
    for d in graph.get(r, []):
        if d not in prev: prev[d] = r; queue.append(d)
path, r = [], target
while r: path.append(name.get(r, r)); r = prev.get(r)
print("    " + "  ->  ".join(reversed(path)))
EOF
note "The source SBOM records who pulled each package in, so a finding in qs points to the express upgrade that fixes it."
check "the dependency graph links the app to qs" jqt '[.dependencies[] | select(.ref | test("body-parser")) | .dependsOn[] | select(test("/qs@"))] | length >= 1' "$S"

step "6. Fix the image: current Node, no gosu, no package managers at runtime"
grep -vE '^#' "$OUT/app/Dockerfile.fixed" | head -3 | sed 's/^/    Dockerfile.fixed: /'
quiet docker build -t kbx-badges:1.3.1 -f "$OUT/app/Dockerfile.fixed" "$OUT/app"; built=$?
syft -q docker:kbx-badges:1.3.1 -o cyclonedx-json="$OUT/bom-image-fixed.json" 2>/dev/null
grype -q "sbom:$OUT/bom-image-fixed.json" -o json > "$OUT/grype-image-fixed.json" 2>/dev/null
note "image findings: $(gcount "$OUT/grype-image.json") before ($(gtypes "$OUT/grype-image.json")), $(gcount "$OUT/grype-image-fixed.json") after ($(gtypes "$OUT/grype-image-fixed.json"))"
note "left: the Express 4.18.2 tree (an npm fix, as in labs 18 and 21) and $(jq '[.matches[] | select(.artifact.type == "apk")] | length' "$OUT/grype-image-fixed.json") Alpine findings to pick up with the next base image rebuild"
docker run --rm kbx-badges:1.3.1 node -e 'require("/app/node_modules/express"); require("/app/node_modules/qrcode")' >/dev/null 2>&1; runs=$?
expect_eq "fixed image builds" "$built" 0
expect_eq "the app's modules still load in the fixed image" "$runs" 0
check "image findings cut by at least 80 percent" test "$(( $(gcount "$OUT/grype-image-fixed.json") * 5 ))" -le "$(gcount "$OUT/grype-image.json")"

docker image rm -f kbx-badges:1.3.0 kbx-badges:1.3.1 >/dev/null 2>&1
note "finished in $(( $(date +%s) - T0 ))s; SBOMs and Grype results are in out/"
summary "Project 22 - cdxgen and Syft"
