# 35 · pre-commit and Talisman: Stop the Key Before It Leaves

> A developer sets up a deployment from their laptop and adds a private key and an AWS credentials file to the repository. The commit hook, run by the pre-commit framework, stops the commit. The developer skips it with `--no-verify`, and Talisman, in the pre-push hook, stops the push. The server never sees the key, so fixing the local history is enough. A reviewed exception for a test fixture shows how Talisman ties an exception to the file's checksum.

| | |
|---|---|
| Tools | pre-commit 4.7.0, pre-commit-hooks 6.0.0, Gitleaks 8.30.1, Talisman 1.37.0 |
| Run | `./35-precommit-talisman/run.sh` |
| Builds on | Practical DevSecOps CDP 5.11 |
| Result | 13 checks |

## Did you know?

- The pre-commit framework runs each hook in its own environment, built from the hook's repository at a pinned version. `pre-commit autoupdate --freeze` pins each repository to a commit SHA instead of a tag, because a tag can be moved.
- `detect-aws-credentials` from pre-commit-hooks only looks for the AWS keys configured on your own machine (`~/.aws`, environment variables). It does not find a new AWS key that someone else pasted in.
- `git commit --no-verify` skips every commit hook, and `git push --no-verify` skips the push hook. Local hooks are a safety net, not a control.
- Git gives a pre-push hook the list of refs being pushed on stdin. Talisman reads it, so this lab installs Talisman as Git's own pre-push hook. The pre-commit framework passes those refs in environment variables instead.
- A Talisman exception (`fileignoreconfig`) holds the file's checksum. When the file changes, the exception no longer applies and the file is checked again.

## The idea

| Step | What happens |
|---|---|
| 0 | A repository with a server, pre-commit hooks at commit time and Talisman at push time |
| 1 | A private key and AWS credentials: `detect-private-key` and Gitleaks stop the commit |
| 2 | `git commit --no-verify`: Talisman stops the push, and the server has no key |
| 3 | Undo the local commit, ignore the files, use the CI secret store: commit and push pass |
| 4 | A base64 test fixture: an exception tied to its checksum, which expires when the file changes |

## Files

- `pre-commit-config.yaml`: the team's `.pre-commit-config.yaml`. `pre-commit-hooks` is pinned to the commit SHA of v6.0.0; Gitleaks runs from its image, pinned to v8.30.1.
- `pre-push-hook.sh`: the Git pre-push hook that runs `talisman --githook pre-push`.
- `run.sh`: creates the repository and its server in `out/` and runs the four steps. The key, the AWS credentials and the fixture are generated at run time.
- pre-commit and Talisman are installed by `setup/install-series2.sh`.

## Walkthrough

### Step 0: The mobile API and its hooks

The script creates a bare repository as the server and clones it. `pre-commit install -t pre-commit` writes the commit hook, and `pre-push-hook.sh` becomes `.git/hooks/pre-push`. The `.talismanrc` sets two things:

- `threshold: medium`: low findings are reported, medium and high stop the push.
- `allowed_patterns`: the 40-character commit SHA that pins pre-commit-hooks looks like a hex secret to Talisman, so it is allowed by a pattern.

`pre-commit run --all-files` passes on the clean repository. The first run clones pre-commit-hooks at its pinned commit and builds its environment; later runs reuse it. The first commit and push go through.

### Step 1: The commit hook

The developer adds `deploy/deploy-key.pem` (an Ed25519 private key) and `config/aws-credentials` and commits. Two hooks fail:

- `detect-private-key` finds the `BEGIN PRIVATE KEY` line.
- Gitleaks finds the private key and the AWS access key ID, and sometimes the secret key as a generic API key, depending on its entropy. The output shows `REDACTED` instead of the values, so a CI log does not leak them.

`detect-aws-credentials` passes, because these are not the AWS keys configured on this machine.

### Step 2: The push hook

The developer runs `git commit --no-verify`, and the commit is in the local history. `git push` runs the pre-push hook. Talisman checks every commit that is about to leave and stops the push:

- `deploy-key.pem`: the file name matches `.pem`, and the content has base64 text (high).
- `aws-credentials`: base64 text and two secret patterns (high), and two keyword findings (low).

The server still has only the first three files.

### Step 3: Fix it while it is still local

Because the commit never left the machine, `git reset --soft HEAD~1` and removing the two files is enough. `.gitignore` gets `*.pem` and `config/aws-credentials`. The deploy job now reads the key from the CI secret store, and AWS access comes from the runner's role. The commit and the push go through. Talisman reports one low finding, the word "key" in the new script, without stopping the push.

### Step 4: A reviewed exception that expires

A snapshot test adds `tests/fixtures/avatar.png.b64`, a base64 image. Talisman stops the push. After a review, the team adds the file to `fileignoreconfig` in `.talismanrc` with the checksum that `talisman --checksum` reports, and the push goes through. Later someone replaces the fixture's content. The checksum no longer matches, so Talisman checks the file again and stops the push.

## Results

- The key and the AWS credentials never reach the server, even after the commit hook is skipped.
- Two layers, three tools: `detect-private-key` and Gitleaks at commit time, Talisman at push time.
- Exceptions are reviewed and tied to a pattern or a checksum, and they are in the repository for everyone to see.

## How this makes you safer

- A planted key is caught on the developer's machine, where fixing it costs a `git reset`, not a key rotation.
- A skipped commit hook still meets a second check before anything leaves the laptop.
- Hook versions are pinned, so a change to a hook's repository does not change what runs on every laptop.
- Exceptions cannot silently cover new content.

## Try this next

1. Run `pre-commit autoupdate --freeze` and look at the `rev` lines it writes.
2. Run `talisman --scan` in the repository to scan its whole history, and open the report it writes.
3. Run `SKIP=gitleaks git commit ...` and see which hooks still run.
4. Add `gitleaks git` as a CI step on the server side, so `--no-verify` no longer matters.
