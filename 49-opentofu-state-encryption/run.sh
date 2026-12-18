#!/usr/bin/env bash
# Project 49 - Secrets in Terraform state: a database password marked sensitive is hidden on screen but
# written in plain text to the state file and the plan file. OpenTofu's state encryption hides it there too.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need tofu jq
OUT="$(out_dir "$HERE")"
WORK="$OUT/infra"
T0=$(date +%s)

tf() { (cd "$WORK" && tofu "$@" -input=false -no-color </dev/null); }
hits() {  # times the password appears in a file; a plan file is a zip archive, so its members are searched
  python3 -c '
import sys, zipfile
path, secret = sys.argv[1], sys.argv[2].encode()
try:
    with zipfile.ZipFile(path) as z:
        print(sum(z.read(n).count(secret) for n in z.namelist()))
except zipfile.BadZipFile:
    print(open(path, "rb").read().count(secret))
except FileNotFoundError:
    print(0)
' "$1" "$TF_VAR_db_password"
}

banner "Project 49 - Secrets in Terraform state" \
       "sensitive = true hides a password on screen; the state file still has it. OpenTofu can encrypt the state."
fact "OpenTofu, the open-source fork of Terraform, added client-side state and plan encryption in version 1.7 (2024)."
fact "Anyone who can read a Terraform state file can read every secret any resource or output put into it."

step "0. A database password in Terraform"
cp -r "$HERE/infra" "$WORK"
export TF_VAR_db_password; TF_VAR_db_password="$(rand_alnum 24)"
note "infra/main.tf: a terraform_data resource holding the database settings, and an output with the password."
note "Both the variable and the output are marked sensitive = true. The password comes from TF_VAR_db_password: ${TF_VAR_db_password:0:4}..."
tf init > "$OUT/init.txt" 2>&1
check "OpenTofu $(tofu version | head -1 | awk '{print $2}') initialised the folder" grep -q 'successfully initialized' "$OUT/init.txt"

step "1. What sensitive = true hides, and what it does not"
tf plan -out=plan.bin > "$OUT/plan-1.txt" 2>&1
grep -E 'password|db_password' "$OUT/plan-1.txt" | head -3 | sed 's/^/      /'
tf apply -auto-approve > "$OUT/apply-1.txt" 2>&1
note "On screen: (sensitive value). In the files:"
note "  terraform.tfstate  $(hits "$WORK/terraform.tfstate") copies of the password, in plain JSON"
note "  plan.bin           $(hits "$WORK/plan.bin") copies inside the zip (a saved plan, as CI pipelines pass from plan to apply)"
jq -r '.resources[0].instances[0].attributes.input.value.password // empty' "$WORK/terraform.tfstate" | sed -E 's/^(....).*/      jq .resources[0]...password -> \1... (cut here)/'
check "the password is not on screen" bash -c "! grep -qF '$TF_VAR_db_password' '$OUT/plan-1.txt' '$OUT/apply-1.txt'"
check "the state file has it in plain text" test "$(hits "$WORK/terraform.tfstate")" -gt 0
check "the saved plan has it too" test "$(hits "$WORK/plan.bin")" -gt 0

step "2. Turn on encryption and migrate"
export TF_VAR_state_passphrase; TF_VAR_state_passphrase="$(rand_alnum 32)"
cp "$HERE/encryption-migrate.tf" "$WORK/encryption.tf"
note "encryption.tf: key_provider pbkdf2 (passphrase from TF_VAR_state_passphrase), method aes_gcm for state and plans,"
note "and a fallback to unencrypted so the existing state can be read one last time."
rm -f "$WORK/plan.bin"
tf apply -auto-approve > "$OUT/apply-2.txt" 2>&1; rc=$?
note "tofu apply: exit code $rc, $(grep -oE 'No changes|Apply complete[^.]*' "$OUT/apply-2.txt" | head -1). The state was rewritten encrypted:"
head -c 240 "$WORK/terraform.tfstate" | sed -E 's/(.{110})/\1\n/g' | sed 's/^/      /'; echo
tf plan -out=plan.bin > "$OUT/plan-2.txt" 2>&1
note "terraform.tfstate: $(hits "$WORK/terraform.tfstate") copies of the password.  plan.bin: $(hits "$WORK/plan.bin") copies."
expect_eq "apply exit code" "$rc" 0
expect_eq "copies of the password in the state file" "$(hits "$WORK/terraform.tfstate")" 0
expect_eq "copies of the password in the plan file" "$(hits "$WORK/plan.bin")" 0
check "no unencrypted backup of the old state is left" bash -c "! grep -qaF '$TF_VAR_db_password' '$WORK'/terraform.tfstate* "

step "3. Finish the migration, and who can read it now"
cp "$HERE/encryption.tf" "$WORK/encryption.tf"
note "encryption.tf: no fallback, and enforced = true for state and plans."
GOOD="$TF_VAR_state_passphrase"; TF_VAR_state_passphrase="$(rand_alnum 32)"
tf plan > "$OUT/plan-wrong.txt" 2>&1; rc_wrong=$?
note "With a wrong passphrase: exit code $rc_wrong, $(grep -oiE 'decryption failed[^:]*' "$OUT/plan-wrong.txt" | head -1)."
TF_VAR_state_passphrase="$GOOD"
tf plan > "$OUT/plan-3.txt" 2>&1; rc_good=$?
note "With the right one: exit code $rc_good, $(grep -oE 'No changes' "$OUT/plan-3.txt" | head -1)."
note "tofu output -raw db_password still prints it: the passphrase is now the key to every secret in the state."
note "Keep it in the CI secret store, rotate it with a second key_provider and the fallback, and limit who reads both."
check "a wrong passphrase cannot read the state" test "$rc_wrong" -ne 0
expect_eq "the right passphrase reads it" "$rc_good" 0
check "tofu output -raw prints the password to whoever has the passphrase" test "$(cd "$WORK" && tofu output -no-color -raw db_password 2>/dev/null </dev/null)" = "$TF_VAR_db_password"

note "finished in $(( $(date +%s) - T0 ))s; the state, plan files and command output are in out/"
summary "Project 49 - OpenTofu state encryption"
