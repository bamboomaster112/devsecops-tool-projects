# 34 · detect-secrets: A Baseline, a Hook and an Audit

> An export service has three years of history and eight secret findings on day one. Blocking every commit until all eight are fixed would stop the team; ignoring them would leave real keys in place. detect-secrets records today's findings in a baseline, so a pre-commit hook fails only on new secrets. An audit then labels each finding real or false positive, and a CI gate makes sure the baseline never turns into a quiet allowlist.

| | |
|---|---|
| Tool | detect-secrets 1.5.0 (Yelp) |
| Run | `./34-detect-secrets-baseline/run.sh` |
| Builds on | Practical DevSecOps CDP 5.10 |
| Result | 16 checks |

## Did you know?

- The baseline file stores a SHA-1 hash of each secret, with its file, line and type. You can commit it safely: it never holds the secret in clear text.
- detect-secrets has 27 plugins (AWS, Slack, Stripe, private keys, entropy checks, keywords and more) and 11 filters that drop likely false positives, such as UUIDs, `${VAR}` templates and lock files.
- One secret can produce several findings. The AWS secret key in this lab matches the AWS plugin, the Base64 entropy plugin and the keyword plugin.
- The audit question is "Should this string be committed to the repository?". Answering **y** marks a false positive; **n** marks a real secret.
- By default detect-secrets checks AWS keys and Slack tokens with a network call, and drops the ones the service rejects. That makes results depend on the network, so this lab runs every scan and the hook with `--no-verify`.
- `# pragma: allowlist secret` on a line tells every detect-secrets scan to skip that line. It is visible in code review, which a baseline entry is not.

## The idea

| Step | What happens |
|---|---|
| 0 | A repository with an AWS key pair, a Slack webhook, a test password, an example URL and a hash |
| 1 | `detect-secrets scan`: 8 findings in a baseline, with hashes instead of secrets |
| 2 | A pre-commit hook: known findings pass, a moved finding updates the baseline, a new Stripe key fails |
| 3 | `detect-secrets audit`: 5 findings labelled real, 3 false positives; the CI gate fails |
| 4 | Rotate and remove the real secrets, allowlist the test fixture, rescan: the gate passes |
| 5 | Someone adds a secret to the baseline to get past the hook: the gate catches the unaudited entry |

## Files

- `run.sh`: builds the repository in `out/export-service` and runs the five steps. Every secret is generated at run time and is fake.
- `pre-commit-hook.sh`: the Git pre-commit hook. It runs `detect-secrets-hook --no-verify --baseline .secrets.baseline` on the staged files.
- `detect-secrets.Dockerfile`: detect-secrets 1.5.0 and Git in a Python image. The script builds it on the first run.

## Walkthrough

### Step 0: The export service and its past

The repository has four files with something that looks like a secret:

- `app/settings.py`: an AWS key pair for an old upload bucket, and a hex hash of the static files.
- `app/notify.py`: a Slack webhook URL.
- `tests/fixtures/users.py`: a test user's password.
- `docs/setup.md`: an example database URL with the password `changeme`.

### Step 1: Scan once, keep a baseline

`detect-secrets scan > .secrets.baseline` finds 8 findings, which come from 6 distinct secrets. The baseline lists each one with its type, file, line and hashed secret. The check confirms that the AWS key and secret do not appear in the baseline. The baseline is committed with the code.

### Step 2: The hook

The hook script runs `detect-secrets-hook` on the staged files:

- **a)** A docs change in a file that already has a known finding: the commit goes through.
- **b)** A comment added at the top of `settings.py` moves the known AWS key down a line. The hook updates the line numbers in the baseline and stops the commit with "The baseline file was updated". With the updated baseline added, the commit goes through.
- **c)** A new Stripe key in `app/payments.py`: the hook stops the commit and lists only that file. The key is reported twice, by the Stripe plugin and by the Base64 entropy plugin. Reading the key from the environment lets the commit through.

### Step 3: Audit

`detect-secrets audit .secrets.baseline` shows each finding with the lines around it and asks whether the string should be committed. The answers here mark the AWS key pair and the Slack webhook as real (5 findings, 3 distinct secrets), and the hash, the example URL and the test password as false positives. The labels are saved in the baseline as `is_secret`.

The CI gate runs `detect-secrets audit --report --json` and accepts only findings in the `VERIFIED_FALSE` category. It fails, because 3 report entries are real secrets. The baseline stopped the hook from blocking old findings; it did not make them safe.

### Step 4: Fix

First the AWS key pair and the webhook are rotated, because they stay in Git history (project 33 shows where). Then:

- `settings.py` uses the instance role for the bucket and no longer holds keys.
- `notify.py` reads the webhook from the environment.
- The test fixture gets `# pragma: allowlist secret (test-only user, SEC-218)`.

`detect-secrets scan --baseline .secrets.baseline` updates the baseline in place: the removed secrets and the allowlisted line drop out, and the audit labels of the two remaining findings stay. The gate passes and the hook lets the commit through.

### Step 5: The shortcut the gate catches

A developer adds `app/cache.py` with a Redis password, and the hook stops the commit. Instead of fixing the code, they run `detect-secrets scan --baseline` so the new secret is in the baseline, and the next commit goes through. The gate fails: the new entry is `UNVERIFIED`, because nobody audited it. In code review, every new entry in `.secrets.baseline` needs an audit label and a reviewer.

## Results

- 8 findings on day one, accepted into a baseline that holds hashes, not secrets.
- New secrets fail the hook; known ones do not block unrelated work.
- After the audit: 3 real secrets rotated and removed, 2 false positives kept with their labels, 1 test fixture allowlisted inline.
- The CI gate fails on any finding that is real or unaudited.

## How this makes you safer

- You can add secret scanning to an old repository today without stopping the team.
- Every finding gets a decision, recorded next to the code.
- The baseline shrinks over time instead of becoming a place to hide new secrets.
- Developers see a secret at commit time, before it reaches the server.

## Try this next

1. Run `detect-secrets audit --stats .secrets.baseline` and `--report --only-real` on the step 3 baseline.
2. Exclude the fixtures folder with `detect-secrets scan --exclude-files '^tests/fixtures/'` instead of the pragma, and compare which one a reviewer would notice.
3. Add `--exclude-secrets 'changeme'` to drop the example password from the baseline.
4. Wire the hook through the pre-commit framework instead of a plain Git hook. Project 35 shows how.
