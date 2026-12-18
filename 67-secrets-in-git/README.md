# 67 · Secrets in Git, Safely

> GitOps wants everything in Git, Secrets included. A Kubernetes Secret manifest is base64, which anyone can decode, so committing one commits the password. This project puts the same database password into a Git repository three ways: as a plain Secret, as a SealedSecret that only the cluster's controller can open, and as a SOPS file encrypted for an age key. It shows what each looks like in Git and in a diff, and runs gitleaks over the history, which tells the safe files from the leak once its rules are tuned.

| | |
|---|---|
| Tool | Sealed Secrets 0.41.2 (controller and `kubeseal`), SOPS 3.13.3, age 1.4.0, gitleaks 8.30.0, kind 1.37 |
| Run | `./67-secrets-in-git/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 8; the gitleaks history scans in [project 06](../06-gitleaks-deleted-not-gone) |
| Result | 8 checks |

## Did you know?

- Sealed Secrets' default scope is `strict`: the ciphertext is bound to the Secret's name and namespace, so copying a SealedSecret into another namespace gives you nothing.
- SOPS encrypts values, not whole files. With `encrypted_regex: ^(data|stringData)$` the names, labels and keys stay readable, and a diff shows which field changed.
- age 1.4 generates a post-quantum hybrid key (ML-KEM-768 with X25519) by default. Its recipient string is almost 2,000 characters; `age-keygen -pq=false` gives the classic short one.
- Deleting a committed Secret in a new commit leaves it in history. The only real fix is to rotate the password.

## The idea

| Step | What happens |
|---|---|
| 0 | A new Git repository; commit 1 adds `db-creds.yaml`, a plain Secret: `base64 -d` returns the password |
| 1 | The Sealed Secrets controller in `kube-system`; `kubeseal` encrypts with its public certificate; the controller opens it in `kbx67`, but not when copied into `kbx67-other` |
| 2 | An age key pair and a `.sops.yaml`; `api-creds.enc.yaml` committed with only the values encrypted; decrypted into the cluster with the key, refused without it |
| 3 | One value changed with `sops set`: the diff touches that field and SOPS's metadata only |
| 4 | gitleaks on the whole history: the default rules flag the sealed file as well as the real leak; `gitleaks.toml` keeps only the real one |

## Files

- `.sops.yaml.template`: SOPS creation rules for `*.enc.yaml`: encrypt `data` and `stringData` for one age recipient, filled in at run time.
- `gitleaks.toml`: gitleaks' default rules plus an allowlist for `*.sealed.yaml`, with the reason in the file.
- `run.sh`: creates the repository in `out/`, a password and an age key for the run (lab keys only, never committed), installs the Sealed Secrets controller from its checksummed release manifest, and runs each step.

## Walkthrough

### Step 0: The plain Secret

`kubectl create secret generic db-creds --dry-run=client -o yaml` writes a manifest with `data.password` in base64. The project commits it, as many teams did before they knew better, and decodes it straight from the file.

### Step 1: Sealed Secrets

The controller generates a key pair inside the cluster and publishes the certificate. `kubeseal --fetch-cert` gets it, and `kubeseal` encrypts each value with it: the SealedSecret's `encryptedData.password` starts with `AgC...` and is safe to commit. The plain file is removed in commit 2.

Applied to `kbx67`, the controller decrypts it into a normal Secret with the right password. The same SealedSecret copied into `kbx67-other` fails with `no key could decrypt secret (password)`: under the strict scope the name and namespace are part of the encryption, so the ciphertext cannot be replayed elsewhere.

### Step 2: SOPS with age

```yaml
creation_rules:
  - path_regex: .*\.enc\.yaml$
    encrypted_regex: ^(data|stringData)$
    age: <recipient>
```

`sops encrypt -i api-creds.enc.yaml` leaves `kind`, `name` and the keys `password` and `user` readable and replaces each value with `ENC[AES256_GCM,data:...,iv:...,tag:...]`. With `SOPS_AGE_KEY_FILE` pointing to the private key, `sops decrypt` returns the manifest and it goes straight into the cluster. Without the key: `Failed to get the data key required to decrypt the SOPS file.`

Sealed Secrets suits a team where only the cluster needs to read secrets. SOPS suits files that people or a CI job also need to read, and it works with KMS services as well as age.

### Step 3: A diff a reviewer can read

`sops set` changes the `user` value. `git diff` shows one encrypted line replaced, plus SOPS's `lastmodified` and `mac`. A reviewer can see that the user changed without seeing the old or the new value.

### Step 4: gitleaks

| Run | Findings |
|---|---|
| Default rules | 4: `kubernetes-secret-yaml` and `generic-api-key` (twice) on `db-creds.yaml` in commit 1, and `generic-api-key` on `db-creds.sealed.yaml` |
| With `gitleaks.toml` | 3, all on `db-creds.yaml` in commit 1 |

The sealed file's long base64 under `password:` looks like a key to the generic rule: a false positive, and a common one in GitOps repositories. After tuning, what is left is the real leak: the plain Secret in the first commit, still in history although the file was deleted in commit 2. The SOPS file is never flagged, because its values are `ENC[...]`.

## Results

- The same password committed three ways, with what each looks like in Git and who can open it.
- A gitleaks config that tells encrypted files from real leaks, and the leak it still finds in history.
- About a minute once the cluster is up; the repository, keys and reports in `out/`.

## How this makes you safer

- Secrets can live in Git next to the manifests that use them, readable only by the cluster or by whoever holds the key.
- Reviewers see which secret changed without seeing its value.
- A tuned secret scanner stops crying wolf over encrypted files, so its real findings get attention.

## Try this next

1. Rotate the Sealed Secrets key (`--key-renew-period`) and re-encrypt with `kubeseal --re-encrypt`.
2. Add a second age recipient to `.sops.yaml` for a break-glass key, then run `sops updatekeys`.
3. Seal with `--scope namespace-wide` and see which copy now works.
4. Run gitleaks as a pre-commit hook ([project 35](../35-precommit-talisman)) so the plain Secret never reaches commit 1.
