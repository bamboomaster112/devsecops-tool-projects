#!/usr/bin/env bash
# Project 33 - TruffleHog: secrets in deep Git history, hidden refs, dangling commits and image layers.
# Every secret here is generated at run time and is fake; the kbx_live_ tokens are "live" only for a
# local stand-in token service on 127.0.0.1.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need git docker jq python3 trufflehog
OUT="$(out_dir "$HERE")"
SERVER="$OUT/server.git"     # stands in for the Git server
WORK="$OUT/work"             # a developer's clone
PORT=8133
T0=$(date +%s)
VPID=""
trap '[[ -n "$VPID" ]] && kill "$VPID" 2>/dev/null; docker image rm -f kbx-lab33:1 >/dev/null 2>&1' EXIT

rnd() { python3 -c "import secrets,sys; print(''.join(secrets.choice(sys.argv[1]) for _ in range(int(sys.argv[2]))))" "$1" "$2"; }
commit() { git -C "$WORK" -c user.name="Dev" -c user.email=dev@kbx.local commit -qm "$1"; }
th() { trufflehog "$@" --no-update --json 2>/dev/null; }
show() {  # one line per finding: detector, verified, where
  jq -r '[(if .DetectorName == "CustomRegex" then .ExtraData.name else .DetectorName end), (if .Verified then "verified" else "unverified" end),
          (.SourceMetadata.Data.Git // .SourceMetadata.Data.Docker // .SourceMetadata.Data.Filesystem |
           "\(.file // "?")\(if .commit then " @ " + .commit[0:8] else "" end)\(if .layer then " in layer " + .layer[7:19] else "" end)"),
          (.Raw[0:12] + "...")] | @tsv' | sort -u |
    while IFS=$'\t' read -r d v w r; do printf '    %-17s %-11s %-38s %s\n' "$d" "$v" "$w" "$r"; done
}

banner "Project 33 - TruffleHog: secrets in deep Git history" \
       "Deleting a secret does not remove it. Find it in history, hidden refs, dangling commits and image layers, then rotate it."
fact "TruffleHog has hundreds of detectors, and most of them can check a found key against its service: verified means it still works."
fact "GitHub keeps refs/pull/<n>/head for every pull request, so a force-push does not remove a commit that was in a PR."

step "0. A repository with a past"
LIVE="kbx_live_$(rnd abcdefghijklmnopqrstuvwxyz0123456789 24)"
DEAD="kbx_live_$(rnd abcdefghijklmnopqrstuvwxyz0123456789 24)"
AK="AKIA$(rnd ABCDEFGHIJKLMNOPQRSTUVWXYZ234567 16)"
SK="$(rnd 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+' 40)"
GH="ghp_$(rnd ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 36)"
echo "$LIVE" > "$OUT/live-tokens.txt"   # the token service's list of tokens that still work
git init -q --bare -b main "$SERVER"
git -C "$SERVER" config uploadpack.allowAnySHA1InWant true   # like GitHub: any commit can be fetched by its SHA
git clone -q "$SERVER" "$WORK" 2>/dev/null
echo "# payments service" > "$WORK/README.md"; git -C "$WORK" add -A; commit "Start the payments service"
printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n' "$AK" "$SK" > "$WORK/settings.env"
git -C "$WORK" add -A; commit "Add settings"
git -C "$WORK" rm -q settings.env; echo "settings.env" > "$WORK/.gitignore"; git -C "$WORK" add -A; commit "Remove settings, ignore them"
git -C "$WORK" push -q origin main 2>/dev/null
note "main:      an AWS key committed in settings.env, removed in the next commit"
git -C "$WORK" checkout -q -b feature/deploy
printf '#!/bin/sh\ncurl -H "Authorization: token %s" https://api.github.com/user\n' "$GH" > "$WORK/deploy.sh"
git -C "$WORK" add -A; commit "Deploy script"; old=$(git -C "$WORK" rev-parse HEAD)
git -C "$WORK" push -q origin feature/deploy 2>/dev/null; git -C "$WORK" push -q origin "$old:refs/pull/7/head" 2>/dev/null
printf '#!/bin/sh\ncurl -H "Authorization: token $GITHUB_TOKEN" https://api.github.com/user\n' > "$WORK/deploy.sh"
git -C "$WORK" add -A; git -C "$WORK" -c user.name=Dev -c user.email=dev@kbx.local commit -q --amend -m "Deploy script"
git -C "$WORK" push -q -f origin feature/deploy 2>/dev/null
note "feature:   a GitHub token, removed with a force-push after pull request #7 was opened"
git -C "$WORK" checkout -q -b spike/billing main
printf 'BILLING_TOKEN=%s\nOLD_BILLING_TOKEN=%s\n' "$LIVE" "$DEAD" > "$WORK/billing.env"
git -C "$WORK" add -A; commit "Billing spike"; git -C "$WORK" push -q origin spike/billing 2>/dev/null
git -C "$WORK" push -q origin --delete spike/billing 2>/dev/null; git -C "$WORK" checkout -q main
note "spike:     two internal kbx_live_ tokens on a branch that was pushed, then deleted"
printf 'FROM alpine:3.22\nWORKDIR /app\nCOPY settings.env /app/settings.env\nRUN echo "load settings" && rm /app/settings.env\nCMD ["sh"]\n' > "$OUT/Dockerfile"
printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n' "$AK" "$SK" > "$OUT/settings.env"
quiet docker build -q -t kbx-lab33:1 -f "$OUT/Dockerfile" "$OUT"; built=$?
note "image:     kbx-lab33:1 copies settings.env in one layer and deletes it in the next"
note "all secrets are generated now and fake; the kbx_live_ tokens are checked by a local stand-in token service"
expect_eq "the image builds" "$built" 0

step "1. Scan what you see today: nothing"
git clone -q "$SERVER" "$OUT/fresh" 2>/dev/null
th filesystem "$OUT/fresh" --exclude-paths=<(echo '\.git/') > "$OUT/today.json"
note "trufflehog filesystem on a fresh clone of main: $(jq -s length "$OUT/today.json") findings. The files are clean."
expect_eq "findings in today's files" "$(jq -s length "$OUT/today.json")" 0

step "2. Scan the history"
th git "file://$OUT/fresh" > "$OUT/history.json"
show < "$OUT/history.json"
note "The AWS key is still in commit \"Add settings\". Anyone with a clone has it."
check "the deleted AWS key is found in history" jqt -s '[.[] | select(.DetectorName == "AWS")] | length >= 1' "$OUT/history.json"
check "the force-pushed and deleted branches are not seen by a normal scan" jqt -s '[.[] | select(.DetectorName != "AWS")] | length == 0' "$OUT/history.json"

step "3. What a clone does not see: hidden refs and dangling commits"
git clone -q --mirror "$SERVER" "$OUT/mirror.git" 2>/dev/null
note "server refs: $(git -C "$OUT/mirror.git" for-each-ref --format='%(refname)' | paste -sd' ')"
git -C "$SERVER" fsck --unreachable --no-reflogs 2>/dev/null | awk '$2 == "commit" {print $3}' > "$OUT/dangling.txt"
note "git fsck --unreachable on the server: $(wc -l < "$OUT/dangling.txt") dangling commit(s), kept until the server runs gc"
while read -r c; do git -C "$OUT/mirror.git" fetch -q "$SERVER" "$c:refs/heads/recovered/${c:0:8}"; done < "$OUT/dangling.txt"
note "git clone --mirror copies refs/pull/*; a dangling commit can be fetched by its SHA, as on GitHub. Scanning the mirror:"
python3 "$HERE/verifier.py" "$PORT" "$OUT/live-tokens.txt" & VPID=$!; sleep 1
th git "file://$OUT/mirror.git" --bare --config "$HERE/detectors.yaml" --results=verified,unverified,unknown > "$OUT/deep.json"
show < "$OUT/deep.json"
check "the force-pushed GitHub token is found through refs/pull/7/head" jqt -s '[.[] | select(.DetectorName == "Github")] | length >= 1' "$OUT/deep.json"
check "the tokens from the deleted branch are found" jqt -s '[.[] | select(.Raw | startswith("kbx_live_"))] | length == 2' "$OUT/deep.json"

step "4. Verified or not: what to fix first"
note "TruffleHog asked the token service about each kbx_live_ token, AWS about the key and GitHub about the token."
jq -rs 'group_by(.Verified)[] | "    \(if .[0].Verified then "verified  " else "unverified" end) \(length): \([.[] | (if .DetectorName == "CustomRegex" then .ExtraData.name else .DetectorName end)] | unique | join(", "))"' "$OUT/deep.json"
note "The AWS finding also names account $(jq -rs '[.[] | select(.DetectorName == "AWS")][0].ExtraData.account // "?"' "$OUT/deep.json"): TruffleHog decodes it from the key ID itself, without calling AWS."
th git "file://$OUT/mirror.git" --bare --config "$HERE/detectors.yaml" --results=verified --fail > "$OUT/verified.json"; rc=$?
note "trufflehog --results=verified --fail: exit code $rc; verified: $(jq -rs '[.[] | (if .DetectorName == "CustomRegex" then .ExtraData.name else .DetectorName end) + " " + .Raw[0:14] + "..."] | join(", ")' "$OUT/verified.json")"
note "Unverified does not mean harmless: it can be revoked, fake, or valid for a service TruffleHog could not reach."
expect_eq "exit code of the verified-only gate" "$rc" 183
expect_eq "verified internal tokens (the live one, not the revoked one)" "$(jq -s '[.[] | select(.Raw | startswith("kbx_live_"))] | length' "$OUT/verified.json")" 1
expect_eq "the verified token is the live one" "$(jq -rs '[.[] | select(.Raw | startswith("kbx_live_"))][0].Raw' "$OUT/verified.json")" "$LIVE"

step "5. The same AWS key in an image layer"
th docker --image docker://kbx-lab33:1 > "$OUT/image.json"
show < "$OUT/image.json"
note "docker run shows no /app/settings.env, but the layer that added it is still in the image anyone can pull."
check "the key is found in the image layer" jqt -s '[.[] | select(.DetectorName == "AWS")] | length >= 1' "$OUT/image.json"

step "6. Respond: rotate first, then clean up"
: > "$OUT/live-tokens.txt"
note "The live kbx_live_ token is revoked in the token service. The verified-only gate again:"
th git "file://$OUT/mirror.git" --bare --config "$HERE/detectors.yaml" --results=verified --fail > "$OUT/verified-after.json"; rc=$?
note "exit code $rc, $(jq -s length "$OUT/verified-after.json") verified secrets. The same commits, the same token, but it no longer works."
git -C "$SERVER" reflog expire --expire=now --all; git -C "$SERVER" gc -q --prune=now 2>/dev/null
note "Server clean-up: gc removed $(wc -l < "$OUT/dangling.txt") dangling commit(s); now $(git -C "$SERVER" fsck --unreachable --no-reflogs 2>/dev/null | grep -c commit)."
note "refs/pull/7/head still holds the GitHub token. On GitHub only support can remove a pull request ref,"
note "and every existing clone, fork and image keeps its copy. That is why rotation, not deletion, is the fix."
expect_eq "verified internal tokens after the revocation" "$(jq -s '[.[] | select(.Raw | startswith("kbx_live_"))] | length' "$OUT/verified-after.json")" 0

note "finished in $(( $(date +%s) - T0 ))s; TruffleHog JSON results are in out/"
summary "Project 33 - TruffleHog"
