# 23 · Renovate on Gitea: From Vulnerable Dependency to Merged Pull Request

> A notification service has two vulnerable npm dependencies, and its pipeline fails on main because of them. Renovate, set to open security fixes only, finds both and opens a pull request for each. Both pipelines fail, for a good reason. Grouping the fixes gives one pull request that passes, and after the merge main is green again. No human edits a single version number.

| | |
|---|---|
| Tool | Renovate 45.41.3 (container), with Gitea and Gitea Actions from lab 13 |
| Run | `./23-renovate-security-prs/run.sh` |
| Builds on | Practical DevSecOps CDP 4.32 to 4.34 |
| Result | 12 checks |

## Did you know?

- Renovate was started by Rhys Arkins in 2017. It runs on GitHub, GitLab, Bitbucket, Azure DevOps, Gitea and Forgejo, and you can self-host it as a single container, as this lab does.
- The preset `security:only-security-updates` turns off routine version bumps and keeps only fixes for known vulnerabilities, using OSV data (`osvVulnerabilityAlerts`).
- Security pull requests get `[SECURITY]` in the title and skip schedules and waiting periods, so they arrive as soon as Renovate runs.
- Renovate updates the lockfile too, by running the package manager itself. That is why this lab adds npm to the Renovate image: the stock image downloads npm on demand through the GitHub API, which needs a token.

## The idea

| Step | What happens |
|---|---|
| 0 | `lodash 4.17.15` and `node-fetch 2.6.0`; the pipeline (`npm ci`, `npm audit --audit-level=high`, `npm test`) fails on main |
| 1 | `renovate.json` extends `security:only-security-updates` and labels fixes `security` |
| 2 | Renovate run 1: two pull requests, one per package, each with `package.json` and `package-lock.json` changes |
| 3 | Both pipelines fail: each branch fixes one package, and the audit still sees the other |
| 4 | `groupName: "security fixes"`: Renovate closes the two and opens one grouped pull request, which passes |
| 5 | Merge; the pipeline on main passes; a third Renovate run finds nothing left to do |

## Files

- `app/package.json`, `package-lock.json`, `src/notify.js` and `test/notify.test.js`: the notification service.
- `app/.gitea/workflows/ci.yml`: the pipeline, with `actions/checkout` pinned to a commit SHA.
- `app/renovate.json`: the security-only Renovate configuration.
- `renovate.Dockerfile`: `renovate/renovate:45.41.3` with npm copied in from the official Node image.
- `run.sh`: the six steps. It reuses `lib/gitea.sh` from lab 13 and runs Renovate as a container on the same Docker network as Gitea, with a fresh API token for each run.

## Walkthrough

### Step 0: A service and a pipeline that fails

The script starts Gitea and its runner (or reuses them), creates the repository `kbx/lab23-notify`, adds a `security` label and pushes the service. The pipeline installs from the lockfile, runs `npm audit --audit-level=high` and the tests. The audit reports 2 high-severity vulnerabilities, so the run fails.

### Step 1: Security fixes only

`renovate.json` extends `security:only-security-updates`, turns off the dependency dashboard issue and labels vulnerability fixes `security`. Renovate itself runs from `kbx-renovate:45.41.3`, built once from `renovate.Dockerfile`.

### Step 2: Renovate opens the fixes

The first run reads the repository through the Gitea API, checks each dependency against OSV data and opens two pull requests: lodash to 4.18.1 and node-fetch to 2.6.7, both marked `[SECURITY]` and labelled `security`. Each one changes `package.json` and `package-lock.json`, so `npm ci` installs exactly the fixed versions.

### Step 3: Both pipelines fail, and they should

Every push to a Renovate branch runs the pipeline. Both fail at the audit step, because each branch still contains the other vulnerable package. This is the gate doing its job: neither pull request alone would make main pass. Teams often give up on the gate at this point; grouping is the better answer.

### Step 4: Group the fixes

The script commits `"groupName": "security fixes"` under `vulnerabilityAlerts`. On its second run Renovate closes the two single-package pull requests and opens one, "Update security fixes [SECURITY]", on the branch `renovate/security-fixes`. Its pipeline passes.

### Step 5: Merge

The grouped pull request is merged through the API. Main now has lodash 4.18.1 and node-fetch 2.6.7, and its pipeline passes. A third Renovate run opens nothing, because nothing is left to fix.

## Results

- The pipeline on main goes from failure to success, through a bot's pull request and a passing branch pipeline.
- Two single-package pull requests are rejected by the gate; one grouped pull request passes it.
- Lockfiles are updated by Renovate, so the fix installs exactly as tested.
- Renovate's JSON logs are in `out/renovate-1.log` to `out/renovate-3.log`.

## How this makes you safer

- Known-vulnerable dependencies get a fix proposal without anyone watching advisory feeds.
- Every fix goes through the same pipeline as any other change before it is merged.
- Security-only mode keeps the noise low, so the security pull requests get attention.
- Grouping keeps an all-or-nothing gate in place instead of weakening it.

## Try this next

1. Remove the `extends` line and run Renovate again: see how many routine update pull requests it opens.
2. Add `"automerge": true` under `vulnerabilityAlerts` and let Renovate merge the grouped fix itself once the pipeline passes.
3. Pin `actions/checkout` to an older SHA and enable the `github-actions` manager with a GitHub token, to get action updates too.

## Sources

- [Renovate documentation](https://docs.renovatebot.com/), [security presets](https://docs.renovatebot.com/presets-security/) and [configuration options](https://docs.renovatebot.com/configuration-options/) (`vulnerabilityAlerts`, `osvVulnerabilityAlerts`, `binarySource`).
- [Renovate on GitHub](https://github.com/renovatebot/renovate).
- [Gitea Actions](https://docs.gitea.com/usage/actions/overview).
