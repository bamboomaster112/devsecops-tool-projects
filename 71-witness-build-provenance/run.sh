#!/usr/bin/env bash
# Project 71 - Build provenance you can verify. witness records each pipeline step (test, build) as a signed
# in-toto attestation; a signed policy says which steps, which key and which rules an artifact must have.
# Then five ways to ship an artifact the pipeline did not make, and witness verify rejecting each one.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need witness git openssl python3
OUT="$(out_dir "$HERE")"
W="$OUT/work"; K="$OUT/keys"; A="$OUT/attestations"
T0=$(date +%s)

# The pipeline runs with a clean environment: witness records environment variables in the attestation,
# so nothing from this shell (tokens, keys) can end up in it.
pipeline_env=(env -i PATH="$PATH" HOME="$OUT/home" LANG=C.UTF-8 CI=true PIPELINE=kbx-release)
wrun() {  # wrun <key> <step> <attestation file> -- command...: one pipeline step under witness
  local key="$1" stepname="$2" outfile="$3"; shift 4
  (cd "$W" && "${pipeline_env[@]}" witness run --step "$stepname" -k "$key" -o "$outfile" \
     --attestor-product-include-glob 'dist/*' -- "$@") > "$OUT/witness-$stepname.log" 2>&1
}
verify() {  # verify <artifact> <attestation>...: PASS, or REJECTED and why
  local art="$1"; shift; local args=(); for f in "$@"; do args+=(-a "$f"); done
  (cd "$W" && witness verify -p "$OUT/policy.signed.json" -k "$K/owner.pub" -f "$art" "${args[@]}") > "$OUT/verify.log" 2>&1
  local rc=$?
  if [ $rc -eq 0 ]; then echo "PASS"; else echo "REJECTED"; python3 "$HERE/why.py" "$OUT/verify.log" | sed 's/^/      /'; fi
  return $rc
}
newkey() { openssl genpkey -algorithm ed25519 -out "$1.key" 2>/dev/null && openssl pkey -in "$1.key" -pubout -out "$1.pub"; }
commit() { git -C "$W" -c user.email=dev@kbx.local -c user.name=dev -c commit.gpgsign=false commit -qam "$1"; }

banner "Project 71 - Build provenance you can verify" \
       "witness signs what each pipeline step did; a policy rejects any artifact the pipeline did not build."
fact "in-toto (2019, CNCF graduated 2025) describes a supply chain as steps, who may perform them, and what each step produced."
fact "witness is an in-toto implementation: it wraps a command, hashes what went in and came out, and signs the record."

step "0. Keys, the project and the policy"
mkdir -p "$K" "$A" "$OUT/home"
newkey "$K/ci"; newkey "$K/owner"
note "witness $(witness version 2>/dev/null | awk '{print $2}'); two ed25519 keys made for this run:"
note "  keys/ci     the pipeline's signing key (in real life: in the CI system's secret store or a KMS)"
note "  keys/owner  the security team's key, which signs the policy"
rm -rf "$W"; cp -r "$HERE/app" "$W"
git -C "$W" init -q -b main && git -C "$W" add -A && commit "release 1.0"; mkdir -p "$W/dist"
note "The project: a small Python app, its tests, a .gitignore; one commit on main ($(git -C "$W" rev-parse --short HEAD))."
KID=$(python3 "$HERE/make_policy.py" "$K/ci.pub" "$OUT/policy.json")
witness sign -k "$K/owner.key" -f "$OUT/policy.json" -o "$OUT/policy.signed.json" >/dev/null 2>&1
witness policy check "$OUT/policy.signed.json" > "$OUT/policy-check.log" 2>&1
note "policy.json: steps test and build, both signed by key ${KID:0:16}..., with Rego rules:"
note "  test: the tests passed.  build: exactly the release build command; no uncommitted changes in git."
note "witness sign wrapped it in a DSSE envelope signed by keys/owner; witness policy check: $(grep -oE 'Passed: [0-9]+' "$OUT/policy-check.log"), $(grep -oE 'Failed: [0-9]+' "$OUT/policy-check.log")"
check "the signed policy is valid" grep -q "Failed: 0" "$OUT/policy-check.log"

step "1. The pipeline: test, then build, each under witness"
wrun "$K/ci.key" test "$A/test.json" -- python3 -m unittest discover -s tests -q
wrun "$K/ci.key" build "$A/build.json" -- python3 -m zipapp src -o dist/hello.pyz -p "/usr/bin/env python3"
note "dist/hello.pyz says: $(python3 "$W/dist/hello.pyz")"
python3 - "$A/build.json" <<'PY' | sed 's/^/    /'
import base64, json, sys
env = json.load(open(sys.argv[1]))
st = json.loads(base64.b64decode(env["payload"]))
print(f"build.json: a DSSE envelope ({env['payloadType']}), {len(env['signatures'])} signature, key {env['signatures'][0]['keyid'][:16]}...")
print(f"  in-toto statement {st['_type'].rsplit('/', 1)[1]}, predicate {st['predicateType'].split('/')[-2]}")
for s in st["subject"]:
    n = s["name"].split("/v0.1/")[-1]
    if n.startswith(("file:", "commithash:")):
        print(f"  subject {n[:60]:<60} sha256:{list(s['digest'].values())[0][:16]}...")
for a in st["predicate"]["attestations"]:
    t, x = a["type"].split("/")[-2], a["attestation"]
    if t == "command-run": print(f"  command-run  {' '.join(x['cmd'])}  (exit {x['exitcode']})")
    if t == "material":    print(f"  material     {len(x)} files hashed before the command ran")
    if t == "product":     print(f"  product      {', '.join(x)}")
    if t == "git":         print(f"  git          commit {x['commithash'][:12]} on {x.get('branch')}, {len(x.get('status', {}))} paths that differ from the commit")
    if t == "environment": print(f"  environment  {x['os']}, user {x['username']}, {len(x['variables'])} variables")
PY
check "both attestations were written" test -s "$A/test.json" -a -s "$A/build.json"

step "2. Verify the pipeline's artifact"
R=$(verify dist/hello.pyz "$A/test.json" "$A/build.json"); note "witness verify -p policy.signed.json -k owner.pub -f dist/hello.pyz: $R"
expect_eq "the pipeline's artifact" "$(printf '%s' "$R" | head -1)" PASS
cp "$W/dist/hello.pyz" "$OUT/hello-release.pyz"

step "3. Five artifacts the pipeline did not make"
note "a) A hotfix, committed and built on a laptop, then copied to the release server:"
sed -i 's/This build came from the pipeline./Hotfixed on a laptop./' "$W/src/greet.py"; commit "hotfix"
(cd "$W" && python3 -m zipapp src -o "$OUT/hotfix.pyz" -p "/usr/bin/env python3")
git -C "$W" reset -q --hard HEAD~1
R_A=$(verify "$OUT/hotfix.pyz" "$A/test.json" "$A/build.json"); note "   $R_A"

note "b) The release, changed after the build (one line appended):"
cp "$OUT/hello-release.pyz" "$OUT/tampered.pyz"; printf '\n# patched\n' >> "$OUT/tampered.pyz"
R_B=$(verify "$OUT/tampered.pyz" "$A/test.json" "$A/build.json"); note "   $R_B"

note "c) An attacker with their own key runs the same steps under witness:"
newkey "$K/attacker"
wrun "$K/attacker.key" test "$A/test-attacker.json" -- python3 -m unittest discover -s tests -q
wrun "$K/attacker.key" build "$A/build-attacker.json" -- python3 -m zipapp src -o dist/evil.pyz -p "/usr/bin/env python3"
R_C=$(verify dist/evil.pyz "$A/test-attacker.json" "$A/build-attacker.json"); note "   $R_C"

note "d) The pipeline key, but a build with an extra command slipped in:"
wrun "$K/ci.key" build "$A/build-extra.json" -- sh -c 'python3 -m zipapp src -o dist/extra.pyz -p "/usr/bin/env python3" && echo extra'
R_D=$(verify dist/extra.pyz "$A/test.json" "$A/build-extra.json"); note "   $R_D"

note "e) The pipeline key and the right command, from a tree with an uncommitted backdoor:"
printf '\nimport os  # backdoor: runs whatever KBX_RUN says\nif os.environ.get("KBX_RUN"): os.system(os.environ["KBX_RUN"])\n' >> "$W/src/greet.py"
wrun "$K/ci.key" build "$A/build-dirty.json" -- python3 -m zipapp src -o dist/hello.pyz -p "/usr/bin/env python3"
R_E=$(verify dist/hello.pyz "$A/test.json" "$A/build-dirty.json"); note "   $R_E"
git -C "$W" checkout -q -- src/greet.py

step "4. Checks"
expect_eq "a hotfix built on a laptop" "$(printf '%s' "$R_A" | head -1)" REJECTED
expect_eq "the release changed after the build" "$(printf '%s' "$R_B" | head -1)" REJECTED
expect_eq "attestations signed by the attacker's key" "$(printf '%s' "$R_C" | head -1)" REJECTED
expect_eq "a build with an extra command" "$(printf '%s' "$R_D" | head -1)" REJECTED
expect_eq "a build from uncommitted changes" "$(printf '%s' "$R_E" | head -1)" REJECTED
check "the reason for d) shows the command" bash -c "printf '%s' \"\$1\" | grep -q 'unexpected build command'" _ "$R_D"
check "the reason for e) names the changed file" bash -c "printf '%s' \"\$1\" | grep -q 'src/greet.py'" _ "$R_E"
expect_eq "variables in the attestation that came from this shell" "$(python3 - "$A/build.json" <<'PY'
import base64, json, sys
st = json.loads(base64.b64decode(json.load(open(sys.argv[1]))["payload"]))
v = next(a["attestation"]["variables"] for a in st["predicate"]["attestations"] if a["type"].endswith("environment/v0.1"))
print(len(set(v) - {"PATH", "HOME", "LANG", "CI", "PIPELINE"}))
PY
)" 0

note "finished in $(( $(date +%s) - T0 ))s; keys, the policy and every attestation are in out/"
summary "Project 71 - Build provenance with witness"
