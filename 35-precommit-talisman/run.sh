#!/usr/bin/env bash
# Project 35 - pre-commit and Talisman: a commit hook and a push hook stop a planted key before it
# leaves the machine. The key, the AWS credentials and the fixture are generated at run time and are fake.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need git docker jq python3 openssl pre-commit talisman
OUT="$(out_dir "$HERE")"
SERVER="$OUT/server.git"
REPO="$OUT/mobile-api"
T0=$(date +%s)

commit() { git -C "$REPO" -c user.name=Dev -c user.email=dev@kbx.local commit "$@"; }
push() { (cd "$REPO" && git -c push.negotiate=false push origin main); }
plain() { sed 's/\x1b\[[0-9;]*m//g'; }
hooks() { plain | grep -E '\.\.\.(Passed|Failed|Skipped)' | sed -E 's/\.{3,}/  /; s/^/    /'; }
server_files() { git -C "$SERVER" log --all --name-only --format= | sort -u; }

banner "Project 35 - pre-commit and Talisman: stop the key before it leaves" \
       "A commit hook catches a planted key; when it is skipped, a push hook catches it before the server sees it."
fact "pre-commit (the framework) runs hooks from any language at each Git stage; each hook runs in its own pinned environment."
fact "Talisman is by Thoughtworks. It checks file names, file contents, entropy and sizes, and reads what Git is about to push."

step "0. The mobile API and its hooks"
git init -q --bare -b main "$SERVER"
git clone -q "$SERVER" "$REPO" 2>/dev/null
cp "$HERE/pre-commit-config.yaml" "$REPO/.pre-commit-config.yaml"
printf '# mobile api\n' > "$REPO/README.md"
(cd "$REPO" && pre-commit install -t pre-commit) | sed 's/^/    /'
install -m 755 "$HERE/pre-push-hook.sh" "$REPO/.git/hooks/pre-push"
note "pre-push hook installed at .git/hooks/pre-push (Talisman $(talisman --version | awk '{print $2}'))"
printf 'threshold: medium  # low findings are reported, medium and high stop the push\nallowed_patterns:\n  - "rev: [0-9a-f]{40}"  # pinned pre-commit hook commits, not secrets\nversion: "1.0"\n' > "$REPO/.talismanrc"
note ".talismanrc: medium and high findings stop a push, and the 40-character SHA that pins pre-commit-hooks is allowed."
git -C "$REPO" add -A
(cd "$REPO" && pre-commit run --all-files) > "$OUT/run-all.txt" 2>&1; rc=$?
hooks < "$OUT/run-all.txt"
note "The first run cloned pre-commit-hooks at its frozen commit and built its environment; later runs reuse it."
commit -qm "Start the mobile API" > "$OUT/commit-0.txt" 2>&1 && push > "$OUT/push-0.txt" 2>&1; rc0=$?
expect_eq "all hooks pass on the clean repository" "$rc" 0
expect_eq "first commit and push" "$rc0" 0

step "1. The commit hook: a planted key"
mkdir -p "$REPO/deploy" "$REPO/config"
openssl genpkey -algorithm ed25519 -out "$REPO/deploy/deploy-key.pem" 2>/dev/null
AK="AKIA$(python3 -c 'import secrets; print("".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)))')"
printf '[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n' "$AK" "$(rand_alnum 40)" > "$REPO/config/aws-credentials"
note "A developer adds deploy/deploy-key.pem and config/aws-credentials to set up a deployment."
git -C "$REPO" add -A
commit -qm "Deploy from the laptop" > "$OUT/commit-1.txt" 2>&1; rc=$?
hooks < "$OUT/commit-1.txt"
plain < "$OUT/commit-1.txt" | grep -E '^Private key found' | sed 's/^/    detect-private-key: /'
plain < "$OUT/commit-1.txt" | awk '/^RuleID:/ {r=$2} /^File:/ {printf "    gitleaks: %-18s %s\n", r, $2}'
note "Gitleaks shows REDACTED instead of the values, so the hook output does not leak them into a CI log."
note "detect-aws-credentials passed: it only looks for the AWS keys configured on this machine (~/.aws, environment)."
check "the commit is stopped" test "$rc" -ne 0
check "detect-private-key and gitleaks both fail" \
  bash -c "grep -q 'detect private key.*Failed' '$OUT/commit-1.txt' && grep -q 'gitleaks.*Failed' '$OUT/commit-1.txt'"
check "gitleaks finds the private key and the AWS access key" \
  bash -c "grep -q 'RuleID:.*private-key' '$OUT/commit-1.txt' && grep -q 'RuleID:.*aws-access-token' '$OUT/commit-1.txt'"

step "2. The push hook: when the commit hook is skipped"
commit -q --no-verify -m "Deploy from the laptop" > "$OUT/commit-2.txt" 2>&1; rc_nv=$?
note "git commit --no-verify skips every commit hook: exit code $rc_nv, the commit is in the local history."
push > "$OUT/push-2.txt" 2>&1; rc=$?
note "git push runs the pre-push hook, and Talisman checks the commits that are about to leave:"
plain < "$OUT/push-2.txt" | awk -F'|' 'NF>3 && $2 ~ /[a-z]/ {f=$2; gsub(/ /,"",f); e=$3; gsub(/^ +| +$/,"",e); s=$4; gsub(/ /,"",s); printf "    %-24s %-6s %s\n", f, s, e}'
note "git push exit code $rc; files on the server: $(server_files | paste -sd' ')"
check "the push is stopped" test "$rc" -ne 0
check "the server never received the key" bash -c "! git -C '$SERVER' log --all --name-only --format= | grep -q 'deploy-key.pem'"
check "Talisman flags the key by its name and its content" \
  bash -c "grep -q 'pattern' '$OUT/push-2.txt' && grep -q 'base64' '$OUT/push-2.txt'"

step "3. Fix it while it is still local"
git -C "$REPO" reset -q --soft HEAD~1
git -C "$REPO" rm -q --cached deploy/deploy-key.pem config/aws-credentials
rm -f "$REPO/deploy/deploy-key.pem" "$REPO/config/aws-credentials"
printf '*.pem\nconfig/aws-credentials\n' > "$REPO/.gitignore"
printf '#!/bin/sh\n# The deploy key comes from the CI secret store as DEPLOY_KEY.\nprintf "%%s" "$DEPLOY_KEY" > /tmp/deploy-key && chmod 600 /tmp/deploy-key\n' > "$REPO/deploy/use-key.sh"
git -C "$REPO" add -A
note "The commit never left the machine, so undoing it locally is enough: reset, remove the files, ignore them."
note "The deploy key now comes from the CI secret store, and the AWS access from the runner's role."
commit -qm "Deploy with the key from the CI secret store" > "$OUT/commit-3.txt" 2>&1; rc_c=$?
push > "$OUT/push-3.txt" 2>&1; rc_p=$?
hooks < "$OUT/commit-3.txt"
note "commit exit code $rc_c, push exit code $rc_p"
plain < "$OUT/push-3.txt" | grep -q 'deploy/use-key.sh' && note "Talisman reported one low finding (the word key in use-key.sh) without stopping the push."
expect_eq "commit and push after the fix" "$rc_c$rc_p" 00
check "no key file anywhere on the server" bash -c "! git -C '$SERVER' log --all --name-only --format= | grep -qE 'deploy-key|aws-credentials'"

step "4. A reviewed exception that expires when the file changes"
mkdir -p "$REPO/tests/fixtures"
python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(96)).decode())' > "$REPO/tests/fixtures/avatar.png.b64"
git -C "$REPO" add -A && commit -qm "Snapshot test for the avatar endpoint" > "$OUT/commit-4.txt" 2>&1
push > "$OUT/push-4a.txt" 2>&1; rc_a=$?
note "A snapshot test adds a base64 image. Talisman stops the push (exit code $rc_a): $(plain < "$OUT/push-4a.txt" | grep -m1 -o 'Expected file to not contain' || echo '?')."
cs=$(cd "$REPO" && talisman --checksum tests/fixtures/avatar.png.b64 | awk '/checksum:/ {print $2}')
printf 'fileignoreconfig:\n  - filename: tests/fixtures/avatar.png.b64\n    checksum: %s\n' "$cs" >> "$REPO/.talismanrc"
note "talisman --checksum gives the file's checksum; the reviewed exception in .talismanrc is tied to it:"
sed 's/^/      /' "$REPO/.talismanrc"
git -C "$REPO" add -A && commit -qm "Talisman: accept the avatar fixture (reviewed: QA-77)" > /dev/null 2>&1
push > "$OUT/push-4b.txt" 2>&1; rc_b=$?
note "With the reviewed exception committed: push exit code $rc_b"
python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(96)).decode())' > "$REPO/tests/fixtures/avatar.png.b64"
git -C "$REPO" add -A && commit -qm "New avatar snapshot" > /dev/null 2>&1
push > "$OUT/push-4c.txt" 2>&1; rc_c=$?
note "Someone replaces the fixture's content: push exit code $rc_c. The checksum no longer matches, so the file is checked again."
check "the fixture stops the first push" test "$rc_a" -ne 0
expect_eq "push with the reviewed exception" "$rc_b" 0
check "a changed file loses its exception" test "$rc_c" -ne 0
note "Local hooks are a safety net: git push --no-verify skips them too. The CI gates of projects 33 and 34 are what the team enforces."

note "finished in $(( $(date +%s) - T0 ))s; hook output is in out/"
summary "Project 35 - pre-commit and Talisman"
