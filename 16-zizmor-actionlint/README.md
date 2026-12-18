# 16 · Lint the Pipeline Itself: zizmor and actionlint

> A workflow file is code that runs with your repository's tokens. actionlint checks that it is valid; zizmor checks that it is safe. Then the tj-actions trick, replayed on the local Gitea: a moved tag changes what a pipeline runs, and a SHA pin does not move.

| | |
|---|---|
| Tool | zizmor 1.33.1, actionlint 1.7.12, Gitea 28.5.0 |
| Run | `./16-zizmor-actionlint/run.sh` |
| Builds on | Series 1 lab 09 (Checkov on GitHub Actions workflows) |
| Result | 15 checks |

## Did you know?

- In March 2025 attackers moved the version tags of `tj-actions/changed-files`, an action used in [over 23,000 repositories](https://thehackernews.com/2025/03/github-action-compromise-puts-cicd.html?hl=da), to a commit that printed CI secrets into build logs. [CISA](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066) tracked it as CVE-2025-30066 and added it to its Known Exploited Vulnerabilities catalog.
- zizmor was created by [William Woodruff](https://fosdem.org/schedule/event/fosdem-2025-6543-hunting-for-github-actions-bugs-with-zizmor) in 2024 and is sponsored by Grafana Labs and Trail of Bits. actionlint, by rhysd, has checked workflow files since 2021.
- GitHub itself accepts workflows with unknown keys, typo'd runner labels and jobs that `need` a job that does not exist. actionlint exists because those mistakes only show up when the workflow runs.

## The idea

| Line | Mistake | Found by |
|---|---|---|
| 3 | `pull_request_target` runs fork code with the base repository's secrets | zizmor `dangerous-triggers` |
| 6 | `permissions: write-all` | zizmor `excessive-permissions` |
| 12, 15 | actions pinned to tags (`@v4`, `@v45`) | zizmor `unpinned-uses` |
| 12 | checkout leaves the token on disk for later steps | zizmor `artipacked` |
| 18 | the PR title pasted into a shell command | zizmor `template-injection`, actionlint `expression` |
| 26, 30 | a typo'd runner label and a `needs:` on a job that does not exist | actionlint |

## Files

- `workflows/vulnerable/.github/workflows/pr-greeter.yml`: a pull request greeter with all of the mistakes above.
- `workflows/fixed/.github/workflows/pr-greeter.yml`: the same workflow, fixed by hand.
- `run.sh`: runs both tools, applies zizmor's auto-fixes to a copy, then replays a tag move on Gitea.

## Walkthrough

### Step 0: The workflow under review

The first 22 lines of the greeter, numbered, so the findings can be matched to lines.

### Step 1: actionlint

Three findings: the untrusted PR title in an inline script, the runner label `ubuntu-lates`, and a job that needs `lable`. Exit code 1.

### Step 2: zizmor

Six findings, five of them high severity: the dangerous trigger, write-all permissions, two tag-pinned actions, the template injection, and credentials persisted by checkout. Exit code 14, which means at least one high-severity finding.

### Step 3: Fix it

`zizmor --fix=all` repairs two findings automatically: it adds `persist-credentials: false` and moves the PR title into an environment variable. The other four need a human, and the fixed workflow passes both tools with exit code 0.

### Step 4: Why pin to a SHA

On the local Gitea, an action repository `hello-action` gets a `v1` tag, and an app workflow uses it twice: once by tag and once by full commit SHA. Run 1 prints the reviewed code in both jobs. Then an "attacker" commits a new step and force-moves `v1`. Nothing in the app repository changes, yet in run 2 the tag-pinned job runs the attacker's step, with the job's settings readable. The SHA-pinned job runs the reviewed code. This is how the tj-actions compromise reached its users.

### Step 5: Use both as a gate in CI

zizmor writes SARIF for code scanning and exits 14 on high findings; actionlint exits 1 on any error. With a GitHub token, zizmor's online mode adds audits such as `known-vulnerable-actions` and `impostor-commit`.

## How this makes you safer

- Workflow mistakes are caught in review, before they hand a fork a write token.
- SHA pins turn "trust the tag" into "trust this exact code".
- Two of six fixes are free, and the rest come with a line number and a reason.

## Try this next

1. Run `zizmor` with `GH_TOKEN` set on one of your own repositories and look for `known-vulnerable-actions`.
2. Add both tools to the lab 13 pipeline as a `workflow-lint` job.
3. Pin an action by SHA, then use Renovate (lab 23) to keep the pin up to date.

## Sources

- [CISA alert on CVE-2025-30066](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066) and [The Hacker News](https://thehackernews.com/2025/03/github-action-compromise-puts-cicd.html?hl=da).
- [zizmor audits](https://docs.zizmor.sh/audits/) and [FOSDEM 2025: Hunting for GitHub Actions bugs with zizmor](https://fosdem.org/schedule/event/fosdem-2025-6543-hunting-for-github-actions-bugs-with-zizmor).
- [actionlint checks](https://github.com/rhysd/actionlint/blob/main/docs/checks.md).
