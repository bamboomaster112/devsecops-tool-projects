# 49 · Secrets in Terraform State

> A database password is marked `sensitive = true`, so OpenTofu shows `(sensitive value)` on screen. The state file still holds it three times in plain JSON, and a saved plan file four more times. OpenTofu's client-side encryption migrates the state to AES-GCM with a key derived from a passphrase, encrypts plan files too, and then refuses to write either without encryption. A wrong passphrase cannot read the state; the right one reads everything, so the passphrase becomes the secret to protect.

| | |
|---|---|
| Tool | OpenTofu 1.13.12 (state and plan encryption) |
| Run | `./49-opentofu-state-encryption/run.sh` |
| Builds on | New in this series |
| Result | 11 checks |

## Did you know?

- `sensitive = true` only changes what is shown on screen. Every value a resource or output holds is written to the state file as it is.
- A saved plan (`tofu plan -out=plan.bin`) is a zip archive that includes a copy of the state and the planned values, so it holds the secrets too. CI pipelines often keep it as an artifact between the plan and apply jobs.
- OpenTofu, the open-source fork of Terraform, added client-side state and plan encryption in version 1.7. The `pbkdf2` key provider turns a passphrase into a key; others use AWS KMS, GCP KMS or OpenBao.
- A `fallback` method lets OpenTofu read the old unencrypted state once, and `enforced = true` stops it writing unencrypted state or plans later.

## The idea

| Step | What happens |
|---|---|
| 0 | A `terraform_data` resource and an output hold the database password; both are `sensitive` |
| 1 | Plan and apply show `(sensitive value)`; the state file has the password 3 times, the plan file 4 times |
| 2 | `encryption-migrate.tf` (pbkdf2, aes_gcm, fallback to unencrypted): after one apply, 0 copies in the state and in a new plan |
| 3 | `encryption.tf` (no fallback, enforced): a wrong passphrase fails, the right one reads the state and the password |

## Files

- `infra/main.tf`: the database settings in a `terraform_data` resource, which is built into OpenTofu, so the lab needs no cloud provider. An `aws_db_instance` stores its password in the state the same way.
- `encryption-migrate.tf`: encryption for state and plans, with a fallback for the migration.
- `encryption.tf`: the same without the fallback, and `enforced = true`.
- `run.sh`: works in `out/infra`. The database password and the state passphrase are made for each run and passed as `TF_VAR_` environment variables, as CI would.

## Walkthrough

### Step 1: sensitive is a display setting

`tofu plan -out=plan.bin` and `tofu apply` print `(sensitive value)` for the password. Then the script counts the password in the files: 3 times in `terraform.tfstate` (in the resource's input, its output attribute, and the root output) and 4 times inside the `plan.bin` zip. `jq` reads it straight out of the state.

### Step 2: Encrypt and migrate

`encryption-migrate.tf` adds a `pbkdf2` key provider with the passphrase from `TF_VAR_state_passphrase`, an `aes_gcm` method for the state and for plans, and a fallback to `unencrypted`. One `tofu apply` with no changes reads the old state through the fallback and writes it back encrypted. The file now starts with the key provider's metadata (salt, 600,000 iterations, SHA-512) and an `encrypted_data` field. The password appears 0 times in the state and 0 times in a new plan file, and no unencrypted backup is left.

### Step 3: Finish the migration

`encryption.tf` removes the fallback and sets `enforced = true`. With a wrong passphrase, `tofu plan` fails with "decryption failed". With the right one it reports no changes, and `tofu output -raw db_password` prints the password. Whoever holds the passphrase holds every secret in the state, so it belongs in the CI secret store, with access limited and a plan to rotate it (a second key provider plus the fallback).

## Results

- Before: the password in the state 3 times and in the plan file 4 times, while the screen showed none.
- After: 0 copies in either file, and OpenTofu enforces encryption from then on.
- The state is readable only with the passphrase.

## How this makes you safer

- A leaked state file or CI artifact no longer leaks every database password and key in it.
- Encryption is enforced by the tool, so nobody can turn it off by accident.
- The secret to protect shrinks from "every state file and plan artifact" to one passphrase or KMS key.

## Try this next

1. Replace the `pbkdf2` key provider with `aws_kms` and a KMS key, so no passphrase exists at all.
2. Rotate the passphrase: add a second `pbkdf2` provider and method, make the old one the fallback, apply, then remove it.
3. Run `tofu show -json plan.bin` before and after encryption, and see which values are hidden in each.
4. Write a check for project 47's Trivy or project 48's KICS that fails when a `terraform` block has no `encryption` block.
