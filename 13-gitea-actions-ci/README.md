# 13 · Gitea Actions: Your Own GitHub on the Box

> A Git server and a CI runner in two containers on the KodeBox, and a pipeline that stops a leaked token. Deleting the file does not fix it; revoking the token and recording the finding does.

| | |
|---|---|
| Tool | Gitea 28.5.0, act_runner 0.6.1, Gitleaks 8.30.1 |
| Run | `./13-gitea-actions-ci/run.sh` |
| Builds on | Practical DevSecOps CDP chapter 3 (GitLab CI/CD labs 3.1 to 3.7) |
| Result | 10 checks |

## Did you know?

- Gitea began in 2016 as a community fork of Gogs. In September 2026, [Gitea 28.0 dropped the historical "1." prefix](https://linuxiac.com/gitea-28-0-drops-1-x-versioning-adds-audit-logs-and-bot-accounts/): what would have been 1.28 is simply 28.
- [Gitea 1.19 (March 2023)](https://blog.gitea.com/release-of-1.19.0) added Gitea Actions, a built-in CI that reads GitHub Actions workflow files. Jobs run on [act_runner](https://gitea.com/gitea/act_runner), which is built on Gitea's fork of the `act` project used in lab 14.
- The course uses GitLab for its pipelines. GitLab needs more memory than this whole 4 GB box has, while Gitea and its runner start in a few seconds.

## The idea

| Run | Commit | What the pipeline does |
|---|---|---|
| 1 | Add greeting app and CI | secret scan passes, tests pass |
| 2 | Add deploy settings (with a token) | secret scan fails, tests never run |
| 3 | Remove deploy settings | still fails: the token is in history |
| 4 | Record revoked token | passes, with the finding written down |

The secret scan runs on every commit in the repository, not just the latest files. That is why deleting the file in run 3 is not enough, and why the honest fix is to revoke the token and then record its fingerprint in `.gitleaksignore` with a ticket number.

## Files

- `app/greeter/greet.py` and `app/tests/test_greet.py`: the "product", one function and its tests.
- `app/.gitea/workflows/ci.yml`: the pipeline, a `secret-scan` job and a `test` job that needs it.
- `../lib/gitea.sh`: starts Gitea and the runner, creates the admin user and token, and waits for runs. Later labs reuse it.
- `../lib/ci-image/Dockerfile`: the job image (Node for actions, Git, Python, Gitleaks, Hadolint).
- `run.sh`: pushes four commits and checks what the pipeline does with each one.

## Walkthrough

### Step 0: Start Gitea and its runner

`gitea_up` starts Gitea with SQLite on a private Docker network, bound to `127.0.0.1:3000` so nothing outside the box can reach it. It creates an admin user with a random password (kept in `~/.kbx/gitea.env`, mode 600) and a fresh API token for this run, builds the job image and registers one runner with the label `kbx`.

### Step 1: The pipeline

Two jobs. `secret-scan` checks out every commit (`fetch-depth: 0`) and runs Gitleaks over the whole history. `test` runs the unit tests and `needs` the scan, so it never starts while a secret is present. `actions/checkout` is pinned to a full commit SHA, the lesson of lab 16.

### Step 2: First push

The first commit runs both jobs and passes.

### Step 3: A deploy token gets committed

The script writes `config/deploy.env` with a random GitHub-style token, generated at run time, and pushes it. Gitleaks finds it, prints it as `REDACTED`, and gives the rule, file, line, commit and a fingerprint. The `test` job is skipped.

### Step 4: Delete the file and push again

The next commit removes the file. The pipeline still fails, because the commit that added the token is still in the repository and anyone who clones it gets the token.

### Step 5: The real fix

A leaked token must be revoked at its provider first; this one was fake. Then its fingerprint goes into `.gitleaksignore` with the date and a ticket number, so the exception is visible and reviewable. The next run passes and the tests run again.

### Step 6: The four runs

A summary of the four runs, which is the story of the lab in one table.

## How this makes you safer

- A secret scan of the full history catches tokens that a scan of the latest files would miss.
- `needs:` turns the scan into a gate: nothing after it runs while a secret is in the code.
- Exceptions are written down with a reason and a ticket, instead of being silenced.

## Try this next

1. Turn on branch protection for `main` in Gitea and require the `secret-scan` check before merging.
2. Add a third job that builds the Docker image and runs Hadolint on it.
3. Rewrite history to remove the commit with `git filter-repo`, and see which clones still have it.

## Sources

- [Gitea 1.19.0 release notes](https://blog.gitea.com/release-of-1.19.0): Gitea Actions introduced.
- [Linuxiac: Gitea 28.0 drops 1.x versioning](https://linuxiac.com/gitea-28-0-drops-1-x-versioning-adds-audit-logs-and-bot-accounts/).
- [act_runner](https://gitea.com/gitea/act_runner) and [Gitleaks](https://github.com/gitleaks/gitleaks).
