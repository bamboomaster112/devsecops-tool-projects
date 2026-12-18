# 14 · act: Run GitHub Actions Workflows on the Box

> The same workflow file, run locally for `push` and `pull_request`, with no commit pushed and no runner queue. Then two act defaults that are convenient for a laptop and risky for anything shared.

| | |
|---|---|
| Tool | act 0.2.99, Hadolint 2.16.1, Gitleaks 8.30.1 |
| Run | `./14-act-local-actions/run.sh` |
| Builds on | Practical DevSecOps CDP 3.11 (Continuous Integration Using GitHub Actions) |
| Result | 12 checks |

## Did you know?

- act was written by [Casey Lee (nektos)](https://github.blog/2020-07-03-github-action-hero-casey-lee/) so that workflow changes could be tested without a commit and push each time. The project dates from January 2019 and has [over 70,000 stars](https://www.star-history.com/nektos/act).
- Gitea's runner from lab 13 is built on a fork of act, so the two read the same workflow files.
- By default act mounts the host's Docker socket into every job container and runs jobs on the host network. Step 5 proves the first one and turns it off.

## The idea

| Run | Event | What happens |
|---|---|---|
| 1 | push | `lint-dockerfile` fails on Hadolint rules, so `smoke` and `deploy` never start |
| 2 | push, one job | the fixed Dockerfile passes in about a second |
| 3 | push, with a secret | all four jobs pass; the secret prints as `***` |
| 4 | pull_request | `deploy` is skipped by its `if:` condition |
| 5 | workflow_dispatch | a probe shows the Docker socket inside a job, then not |

act maps `runs-on: ubuntu-latest` to the small job image from lab 13 (`-P ubuntu-latest=kbx-ci:1`), so nothing large is downloaded.

## Files

- `app/.github/workflows/security.yml`: four jobs: `lint-dockerfile`, `secrets`, `smoke` (needs both) and `deploy` (needs smoke, only on push to main).
- `app/Dockerfile`: the first version, with five Hadolint findings.
- `app/Dockerfile.fixed`: the fixed version: `COPY`, a non-root user and JSON `CMD`.
- `app/server.py`: a small health endpoint, the app being built.
- `run.sh`: runs act five times and checks each result.

## Walkthrough

### Step 0: act reads the workflow and plans the jobs

`act -l` lists the jobs, the stage each runs in (from `needs:`) and the events that trigger them.

### Step 1: Run the push pipeline

`act push` runs the workflow the way GitHub would for a push to `main`. Hadolint reports five findings; one error (`ADD` instead of `COPY`) and two warnings fail the job with `--failure-threshold warning`. The jobs that need it never start, and act exits non-zero like a red pipeline.

### Step 2: Fix the Dockerfile and rerun only the failing job

`act -j lint-dockerfile` runs one job. The fix takes about a second to verify: no commit pushed, no wait for a hosted runner.

### Step 3: The whole push pipeline, with a secret

`-s API_KEY` passes a secret the same way GitHub does. The job prints `Using key ***`: act masks secrets in its output, and the check confirms the real value never appears in the log. `deploy` runs because this is a push to `main`.

### Step 4: Same file, pull_request event

The same workflow for a pull request runs three jobs. `deploy` is skipped by `if: github.event_name == 'push' && github.ref == 'refs/heads/main'`, the guard that keeps pull requests away from deploy credentials.

### Step 5: Two act defaults worth changing

A probe job checks for `/var/run/docker.sock`. With act's default flags the socket is mounted into the job, which means any step can start containers on the host or read other containers. `--container-daemon-socket -` removes it, and every run in this lab uses that flag. Jobs also run on the host network by default, so they can reach anything the box can.

## How this makes you safer

- Workflow and security-job changes are tested locally before they reach a shared runner.
- Secrets are passed with `-s` and masked, instead of being pasted into files or the workflow.
- Knowing act's defaults keeps a convenience tool from becoming a way onto the host.

## Try this next

1. Add `act -n` (dry run) to a pre-push hook so broken workflows never leave the laptop.
2. Run `act -l pull_request` against a real repository and compare it with what the GitHub UI shows.
3. Put the flags from `run.sh` into a `.actrc` file so every team member gets the safer defaults.

## Sources

- [GitHub blog: GitHub Action Hero, Casey Lee](https://github.blog/2020-07-03-github-action-hero-casey-lee/).
- [act on GitHub](https://github.com/nektos/act) and its [star history](https://www.star-history.com/nektos/act).
- [Hadolint rules](https://github.com/hadolint/hadolint#rules).
