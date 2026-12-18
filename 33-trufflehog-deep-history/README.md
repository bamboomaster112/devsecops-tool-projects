# 33 · TruffleHog: Secrets in Deep Git History

> A team removed every secret from its code, and a scan of today's files finds nothing. But an AWS key is still in an old commit, a GitHub token survives a force-push inside a pull request ref, two internal tokens sit in a commit whose branch was deleted, and the same AWS key is inside an image layer. TruffleHog finds all of them, asks each service whether the secret still works, and gates the build only on the ones that do. Rotating the live token is what makes the gate pass.

| | |
|---|---|
| Tool | TruffleHog 3.100.2 |
| Run | `./33-trufflehog-deep-history/run.sh` |
| Builds on | Practical DevSecOps CDP 5.1 and 5.2 |
| Result | 11 checks |

## Did you know?

- TruffleHog has more than 800 detectors, and most of them can check a found secret against its service. **Verified** means the service accepted it, so it works right now.
- GitHub keeps `refs/pull/<n>/head` for every pull request. A force-push removes a commit from the branch, but not from the pull request ref, and a normal `git clone` does not download pull request refs.
- A commit whose branch was deleted stays on the server until garbage collection runs. GitHub lets anyone fetch such a commit by its SHA.
- A `RUN rm` in a Dockerfile adds a new layer that hides the file. The layer that added the file is still in the image, and anyone who can pull the image can read it.
- An AWS access key ID encodes the account number. TruffleHog decodes it without calling AWS.

## The idea

| Step | What happens |
|---|---|
| 0 | A repository with four kinds of hidden secret, and an image built from it |
| 1 | Scan today's files: 0 findings |
| 2 | Scan the history of a normal clone: the AWS key, but not the other secrets |
| 3 | Scan a mirror, with the pull request ref and the dangling commit: all of them |
| 4 | Verified or unverified: the gate fails only on secrets that still work (exit 183) |
| 5 | Scan the image: the AWS key in a deleted layer |
| 6 | Revoke the live token: the gate passes; clean the server, and see what cleaning cannot reach |

## Files

- `run.sh`: builds the repository, the server and the image, then runs the six steps. Every secret is generated at run time and is fake.
- `detectors.yaml`: a custom TruffleHog detector for the company's own `kbx_live_` tokens, with a verification endpoint.
- `verifier.py`: a stand-in for the company's token service on 127.0.0.1. It answers 200 for a live token and 403 for any other.
- TruffleHog is installed by `setup/install-series2.sh`. The JSON results are written to `out/`.

## Walkthrough

### Step 0: A repository with a past

The script creates a bare repository that stands in for the Git server, and a developer's clone:

- **main**: an AWS key committed in `settings.env`, then removed in the next commit, with `settings.env` added to `.gitignore`.
- **feature/deploy**: a `deploy.sh` with a GitHub token is pushed, and pull request #7 is opened on that commit (`refs/pull/7/head`). The developer then amends the commit to use `$GITHUB_TOKEN` and force-pushes.
- **spike/billing**: a `billing.env` with two internal `kbx_live_` tokens is pushed, then the branch is deleted on the server. One token is still live; the other was revoked long ago.
- **kbx-lab33:1**: an image whose Dockerfile copies `settings.env` and deletes it in the next `RUN`.

The server is configured like GitHub, so any commit can be fetched by its SHA.

### Step 1: Scan what you see today

`trufflehog filesystem` on a fresh clone of main finds 0 secrets. The files are clean, and a scanner that only looks at files would stop here.

### Step 2: Scan the history

`trufflehog git` on the same clone scans every commit, and finds the AWS key in the commit "Add settings". Deleting the file did not remove the key: anyone with a clone has it.

The scan does not see the GitHub token or the internal tokens. Their commits are not on any branch a clone downloads.

### Step 3: Hidden refs and dangling commits

The server has three refs: two branches and `refs/pull/7/head`. `git fsck --unreachable` on the server shows one dangling commit, the one from the deleted spike branch.

`git clone --mirror` copies every ref, pull request refs included. The script then fetches the dangling commit by its SHA, as anyone can do on GitHub. `trufflehog git --bare` on the mirror now finds all four secrets: the AWS key, the GitHub token from the force-pushed commit, and both internal tokens.

### Step 4: Verified or not

For each finding, TruffleHog asked the service that issued it. AWS and GitHub reject the fake key and token, so both are unverified. For the internal tokens, the custom detector posts each match to the company's token service, which accepts the live one. TruffleHog also reads the AWS account number from the key ID, without a call to AWS.

The CI gate runs `trufflehog --results=verified --fail`. It exits 183 because one secret still works, and the check confirms that it is the live internal token, not the revoked one.

Unverified does not mean harmless: a secret can be unverified because it was revoked, because it is fake, or because TruffleHog could not reach the service. Unverified findings go to a review queue; verified ones block the build.

### Step 5: The same key in an image layer

`trufflehog docker --image docker://kbx-lab33:1` scans each layer and finds the AWS key in `/app/settings.env`, in the layer that the `COPY` created. `docker run` shows no such file, because the next layer deletes it, but the image still carries it.

### Step 6: Rotate first, then clean up

The live internal token is revoked in the token service. The same gate on the same commits now finds no verified secret: the token is still in history, but it no longer opens anything.

The server then expires its reflog and runs `git gc --prune=now`, which removes the dangling commit. `refs/pull/7/head` still holds the GitHub token: on GitHub, only GitHub Support can remove a pull request ref, and every existing clone, fork and image keeps its own copy. That is why the response to a leaked secret is rotation first. Rewriting history comes second, if at all.

> **When you run this locally:** if your network sends GitHub API calls through a proxy that adds its own credentials, the fake GitHub token shows as verified. On a normal network it is unverified. The checks look only at the internal tokens, so they pass either way.

## Results

- Today's files: 0 findings. Full history, hidden refs, a dangling commit and an image layer: 4 secrets.
- The gate fails (exit 183) on the one secret that still works, and passes on the same history once it is revoked.
- A server clean-up removes the dangling commit but not the pull request ref.

## How this makes you safer

- You find secrets where file scanners and normal clones do not look: old commits, pull request refs, deleted branches and image layers.
- Verification tells you which leaks are live, so the first hour of an incident goes to rotating them.
- A custom detector with your own verifier covers the internal tokens that no public detector knows.
- The team learns that deleting a secret is not the fix. Revoking it is.

## Try this next

1. Remove `--results=verified --fail` from step 4 and compare the exit code: the default gate fails on unverified findings too.
2. Run `trufflehog git file://<mirror> --bare --since-commit <sha>` to scan only commits newer than a given point, as a pre-merge check would.
3. Add a second regex to `detectors.yaml` for a test-environment token prefix, and point its `verify` endpoint at a different path.
4. Build the image with a multi-stage Dockerfile that reads `settings.env` through `RUN --mount=type=secret`, and scan it again.
