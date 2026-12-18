# 45 · Ansible Vault and no_log

> A deploy repository has its database password committed in plain text. The password is rotated and the new one is encrypted with Ansible Vault before its first commit. A failing task then shows that current ansible-core masks the vaulted value as `$REDACTED$` in its output. The same run also shows what the masking misses: the base64 form of the password in a Basic auth header, and a deploy token that came from CI and never went through Vault. `no_log: true` hides both.

| | |
|---|---|
| Tool | Ansible 15.1.0 (ansible-core 2.22.1): `ansible-vault`, `no_log` |
| Run | `./45-ansible-vault-no-log/run.sh` |
| Builds on | Practical DevSecOps CDP 7.14 |
| Result | 12 checks |

## Did you know?

- Ansible Vault encrypts with AES-256. The key comes from the vault password and a random salt through PBKDF2, so the same file encrypted twice looks different each time.
- Encrypting a file does not remove the clear-text version from earlier commits. Rotate the secret, and encrypt the new one before it is committed.
- Recent ansible-core versions register vaulted values as secrets and print `$REDACTED$` in their place. They mask the exact string only.
- `no_log: true` hides a task's arguments and result on screen, in callback plugins and in the log file, even when the task fails.

## The idea

| Step | What happens |
|---|---|
| 0 | `group_vars/all/vault.yml` holds the database password in plain text, and it is committed |
| 1 | Rotate the password, encrypt the file with `ansible-vault encrypt`, keep `.vault-pass` out of Git |
| 2 | A failing `psql` task: the vaulted password appears as `$REDACTED$` |
| 3 | A Basic auth header (base64 of `orders:password`) and a deploy token passed with `-e`: both in clear text, on screen and in the log |
| 4 | The same tasks with `no_log: true`: nothing but "the output has been hidden" |

## Files

- `check-db.yml`: a task that connects to the database with the vaulted password in the URL.
- `call-api.yml`: two API calls, one with a Basic auth header built from the password, one with a deploy token from CI.
- `call-api-no-log.yml`: the same two tasks with `no_log: true`.
- `run.sh`: builds the repository in `out/deploy-repo`, runs `ansible-vault` and the playbooks in the Ansible image from project 44, and checks the output and the log file (`ANSIBLE_LOG_PATH`). All commands fail on purpose: there is no database, API, `psql` or `curl` in the lab.

## Walkthrough

### Step 0 and 1: Plain text, then Vault

The first commit has `db_password` in clear text. Encrypting that file now would leave the old value in commit 1, so the password is rotated: the new one is written, encrypted with `ansible-vault encrypt --vault-password-file .vault-pass`, and committed. The file now starts with `$ANSIBLE_VAULT;1.1;AES256`, `.vault-pass` is in `.gitignore`, and the new password appears nowhere in Git history. In CI, the vault password comes from the secret store.

### Step 2: The vaulted value is masked

`check-db.yml` fails, and the error shows the whole command. Where the password would be, ansible-core prints `$REDACTED$`, on screen and in the log file. It can do that because it knows the value came from Vault.

### Step 3: What the masking misses

`call-api.yml` fails twice:

- The health check sends `Authorization: Basic <base64 of orders:password>`. That base64 string is new, so it is printed in full, and `base64 -d` gives the password back.
- The deploy tracker call sends a token that CI passed in with `-e deploy_token=...`. Ansible never knew it was a secret, so it is printed in full, and it is in the log file too.

### Step 4: no_log

`call-api-no-log.yml` runs the same two tasks with `no_log: true`. Both still fail and the run still stops, but each result says only that the output has been hidden. Neither secret is on screen or in the log.

## Results

- The new password is encrypted in Git; the old one remains in commit 1 and has been rotated.
- Masking hides the exact vaulted value; derived values and non-vault secrets get through.
- With `no_log: true`, no secret appears in the output or the log file.

## How this makes you safer

- Secrets in the repository are encrypted, and the key to them stays in the secret store.
- A failing deploy does not put credentials into CI logs, which are often readable by many more people than the vault.
- Knowing the limits of automatic masking keeps you from relying on it for secrets it cannot see.

## Try this next

1. Use `ansible-vault encrypt_string` to encrypt a single variable inside `vars.yml` instead of the whole file.
2. Run `ansible-vault rekey` to change the vault password, and check that `git diff` shows every line of the file changing.
3. Add `--diff` to a template task that writes the password to a file, and see what the diff output shows with and without `no_log`.
4. Run a secret scanner from projects 33 to 36 on `out/deploy-repo` and see which commits it flags.
