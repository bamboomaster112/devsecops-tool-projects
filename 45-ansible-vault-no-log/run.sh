#!/usr/bin/env bash
# Project 45 - Ansible Vault and no_log: a database password committed in plain text, then encrypted with
# Ansible Vault. ansible-core masks the vaulted value in task output, but not a value derived from it or a
# secret that never went through Vault; no_log hides them all. Every secret is made per run.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker git python3
OUT="$(out_dir "$HERE")"
REPO="$OUT/deploy-repo"
ANSIBLE_IMAGE="kbx-lab44-ansible:15.1.0"
T0=$(date +%s)

ansible_in_repo() {  # run an Ansible command in the repository; ANSIBLE_LOG_PATH also writes a log file
  docker run --rm -i -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$REPO:/work" -w /work \
    -e ANSIBLE_NOCOLOR=1 -e ANSIBLE_LOG_PATH=/work/.ansible.log -e ANSIBLE_LOCALHOST_WARNING=False \
    -e ANSIBLE_INVENTORY_UNPARSED_WARNING=False "$ANSIBLE_IMAGE" "$@"
}
playbook() { ansible_in_repo ansible-playbook --vault-password-file .vault-pass -i localhost, -e "deploy_token=$DEPLOY_TOKEN" "$@"; }
commit() { git -C "$REPO" add -A && git -C "$REPO" -c user.name=Dev -c user.email=dev@kbx.local commit -qm "$1"; }
cmds() {  # the "cmd" of each failed task, with the secrets replaced by labels for the screen
  grep -oE '"cmd": \[[^]]*\]' "$1" | sed -E "s#$DB_PASSWORD#<PASSWORD>#g; s#$B64#<BASE64 OF orders:PASSWORD>#g; s#$DEPLOY_TOKEN#<DEPLOY TOKEN>#g; s/^/      /" | cut -c1-118
}

banner "Project 45 - Ansible Vault and no_log" \
       "Encrypt the secret in Git; then see what Ansible masks in its output, what it misses, and what no_log hides."
fact "Ansible Vault encrypts with AES-256, with a key derived from the vault password and a random salt (PBKDF2)."
fact "Recent ansible-core versions replace vaulted values with \$REDACTED\$ in task output; no_log hides the whole task result."

step "0. A deploy repository with a password in it"
docker image inspect "$ANSIBLE_IMAGE" >/dev/null 2>&1 || quiet docker build -t "$ANSIBLE_IMAGE" -f "$HERE/../44-ansible-hardening-lynis/controller.Dockerfile" "$HERE/../44-ansible-hardening-lynis"
OLD_PASSWORD="$(rand_alnum 24)"
mkdir -p "$REPO/group_vars/all"
cp "$HERE"/*.yml "$REPO/"
printf -- '---\ndb_password: %s\n' "$OLD_PASSWORD" > "$REPO/group_vars/all/vault.yml"
git init -q -b main "$REPO"; commit "Deploy playbooks with the database password"
note "group_vars/all/vault.yml has db_password: ${OLD_PASSWORD:0:4}... in plain text, and it is committed."
check "the password is in Git history in plain text" bash -c "git -C '$REPO' log -p | grep -qF '$OLD_PASSWORD'"

step "1. Encrypt with Ansible Vault, and rotate"
rand_alnum 32 > "$REPO/.vault-pass"; chmod 600 "$REPO/.vault-pass"
printf '.vault-pass\n.ansible.log\n' > "$REPO/.gitignore"
DB_PASSWORD="$(rand_alnum 24)"
printf -- '---\ndb_password: %s\n' "$DB_PASSWORD" > "$REPO/group_vars/all/vault.yml"
ansible_in_repo ansible-vault encrypt --vault-password-file .vault-pass group_vars/all/vault.yml >/dev/null 2>&1
commit "Rotate the database password and encrypt it"
head -3 "$REPO/group_vars/all/vault.yml" | sed 's/^/      /'
note "The old password stays in commit 1 whatever happens next, so it is rotated: the new one (${DB_PASSWORD:0:4}...)"
note "is encrypted before its first commit. The vault password is in .vault-pass, which .gitignore keeps out of Git."
expect_eq "first line of the vault file" "$(head -1 "$REPO/group_vars/all/vault.yml")" '$ANSIBLE_VAULT;1.1;AES256'
check "the vault password file is ignored by Git" git -C "$REPO" check-ignore -q .vault-pass
check "the new password is nowhere in Git history" bash -c "! git -C '$REPO' log -p --all | grep -qF '$DB_PASSWORD'"

step "2. A failing task with the vaulted password"
DEPLOY_TOKEN="dpl_$(rand_alnum 32)"
B64="$(printf 'orders:%s' "$DB_PASSWORD" | base64 -w0)"
playbook check-db.yml > "$OUT/check-db.txt" 2>&1
grep -oE '"cmd": \[[^]]*\]' "$OUT/check-db.txt" | sed 's/^/      /' | cut -c1-118
note "ansible-core $(ansible_in_repo ansible --version 2>/dev/null | head -1 | grep -o 'core [0-9.]*' | cut -d' ' -f2) knows the value came from Vault and masks it in the output and in the log file."
check "the password is not in the output" bash -c "! grep -qF '$DB_PASSWORD' '$OUT/check-db.txt'"
check "the output shows \$REDACTED\$ in its place" grep -qF 'orders:$REDACTED$@' "$OUT/check-db.txt"
check "the password is not in the log file" bash -c "! grep -qF '$DB_PASSWORD' '$REPO/.ansible.log'"

step "3. What the masking does not cover"
rm -f "$REPO/.ansible.log"
playbook call-api.yml > "$OUT/call-api.txt" 2>&1
cmds "$OUT/call-api.txt"
note "Ansible masks the exact vaulted string. The Basic auth header holds base64 of orders:<password>, a new string,"
note "and the deploy token came from CI with -e, so Ansible never knew it was a secret. Both are in clear text:"
note "  base64 -d gives back: orders:${DB_PASSWORD:0:4}...    token: ${DEPLOY_TOKEN:0:8}..."
check "the base64 form of the password is in the output" grep -qF "$B64" "$OUT/call-api.txt"
check "the deploy token is in the output" grep -qF "$DEPLOY_TOKEN" "$OUT/call-api.txt"
check "and in the log file" grep -qF "$DEPLOY_TOKEN" "$REPO/.ansible.log"

step "4. The same tasks with no_log: true"
rm -f "$REPO/.ansible.log"
playbook call-api-no-log.yml > "$OUT/call-api-no-log.txt" 2>&1; rc=$?
grep -E '^(fatal|failed|ok|.*censored)' "$OUT/call-api-no-log.txt" | fold -w 110 | head -4 | sed 's/^/      /'
note "Exit code $rc: the run still fails, but each task's result says only that it was hidden."
check "neither secret is on screen" bash -c "! grep -qE '$B64|$DEPLOY_TOKEN' '$OUT/call-api-no-log.txt'"
check "neither secret is in the log file" bash -c "! grep -qE '$B64|$DEPLOY_TOKEN' '$REPO/.ansible.log'"
note "Use Vault for secrets at rest, no_log on every task that handles one, and treat the masking as a safety net."

note "finished in $(( $(date +%s) - T0 ))s; the repository, the playbook output and the logs are in out/"
summary "Project 45 - Ansible Vault and no_log"
