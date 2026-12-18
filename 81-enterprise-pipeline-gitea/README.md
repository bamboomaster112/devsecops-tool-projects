# 81 · An Enterprise Pipeline on Gitea Actions

> The capstone for the pipeline half of Series 2. One workflow on the KodeBox's own Gitea runs eight scanners in six gates: secrets in the whole history, SAST, dependencies, infrastructure as code, the built image and a DAST scan of the running container. Every tool writes SARIF, one small Python policy decides what blocks a release, and the project 78 backlog script collects the rest. Release 1.0 of a small service fails all six gates; release 1.1, fixed where the gates pointed, passes them all, and what it still has goes to the backlog instead of blocking.

| | |
|---|---|
| Tool | Gitea 28.5.0 and act_runner 0.6.1, Gitleaks 8.30.1, Semgrep 1.186.0, Bandit 1.9.4, OSV-Scanner 2.8.0, Hadolint 2.16.1, Trivy 0.77.0 (client and server), Nuclei 3.11.1 |
| Run | `./81-enterprise-pipeline-gitea/run.sh` |
| Builds on | Practical DevSecOps CDP chapter 10; Gitea Actions from [project 13](../13-gitea-actions-ci), the gates' tools from projects 17 to 49, the backlog from [project 78](../78-one-backlog-sarif-epss-kev) |
| Result | 8 checks |

## Did you know?

- A pipeline gate is a policy decision written as code: which findings stop a release and which are only tracked. Here the scanners never fail the job; one step, `gates.py`, reads their SARIF and decides.
- Trivy can run as a server. The job uses `trivy image --server`, so the box's vulnerability database is loaded once instead of being downloaded into every job container.
- Gitleaks scans the whole history with `fetch-depth: 0`. Deleting `.env` in release 1.1 does not make the secret go away; revoking it and recording its fingerprint in `.gitleaksignore`, with the reason, does.
- The checkout action is pinned to a full commit SHA with the version as a comment, the habit [project 16](../16-zizmor-actionlint) checks for.

## The idea

| Step | What happens |
|---|---|
| 0 | Gitea and its runner (from project 13), a job image `kbx-ci-sec:1` with every scanner, and a Trivy server that shares the box's database |
| 1 | `.gitea/workflows/security.yml`: one job, one step per tool, then the gates and the backlog; `ci/gates.py` holds the policy |
| 2 | billing-api 1.0 is pushed: the run fails, and all six gates say why |
| 3 | billing-api 1.1, fixed where the gates pointed, is pushed: the run succeeds |
| 4 | The two runs side by side, and each run's backlog |

## Files

- `app-v1/`: billing-api 1.0: SQL built from a string, `shell=True`, `yaml.load`, `debug=True`, Flask and Werkzeug 2.2.2, a Dockerfile with `ADD` running as root, a privileged Deployment. A `.env` with a fake Stripe key is generated at run time.
- `app-v2/`: billing-api 1.1: parameterized SQL, an argument list instead of a shell, `yaml.safe_load`, no debug, current Flask, Werkzeug, Jinja2, PyYAML and requests, `python:3.13-slim` with `COPY` and a non-root user, a Deployment that meets the restricted Pod Security level.
- `ci/security.yml`: the workflow. `ci/gates.py`: the policy, one line per gate. `ci/dast/`: three Nuclei templates for this service (the Werkzeug debugger console, a SQL error in a response, a missing `nosniff` header).
- `job-image/Dockerfile`: the Series 2 CI image plus the Docker CLI, Semgrep, Bandit and the checksum-verified Trivy, OSV-Scanner and Nuclei binaries already on the box.
- `run.sh`: starts Gitea and the runner if needed, builds the job image once, pushes the two releases, waits for each run and reads the gate table from the job log.

## Walkthrough

### Step 0 and 1: The pipeline and its policy

| Gate | Tool | Blocks the release on |
|---|---|---|
| secrets | Gitleaks | any secret in the history |
| sast | Semgrep, Bandit | a Semgrep ERROR, a Bandit HIGH |
| sca | OSV-Scanner | a dependency CVE with CVSS 7 or more |
| iac | Hadolint, Trivy config | a Hadolint error, a HIGH or CRITICAL misconfiguration |
| image | Trivy, through the server | a CRITICAL vulnerability with a fix available |
| dast | Nuclei | a HIGH or CRITICAL web finding |

The job builds the image through the host's Docker, starts it on the CI network and points Nuclei at it, then removes it. The last step, the backlog, runs even when a gate fails, so a failed run still produces the full list.

### Step 2: Release 1.0

The run fails after about 4 minutes. The gate table from the job log:

| Gate | Tool | Results | Blocking |
|---|---|---|---|
| secrets | gitleaks | 1 | 1 |
| sast | semgrep | 4 | 3 |
| sast | bandit | 7 | 2 |
| sca | osv | 37 | 14 |
| iac | hadolint | 2 | 1 |
| iac | trivy-config | 19 | 3 |
| image | trivy-image | 1 | 1 |
| dast | nuclei | 3 | 2 |

The two blocking DAST findings are the Werkzeug debugger console on `/console`, which `debug=True` exposes (anyone who gets past its PIN can run Python on the server), and a database error message in a response; the third is the missing `nosniff` header, which is low.

### Step 3: Release 1.1

The fixes follow the table: parameterized queries, no shell, safe YAML loading, no debug mode, upgraded dependencies, a slim non-root image, a restricted Deployment. The leaked key is revoked, and its fingerprint goes into `.gitleaksignore` with the date and ticket. The run succeeds in about 3.5 minutes. Some results remain (5 from Bandit, 3 configuration findings, and the low-severity missing `nosniff` header from Nuclei), but none is above a gate's line.

### Step 4: Side by side

| Gate | 1.0 | 1.1 |
|---|---|---|
| secrets | FAIL | PASS |
| sast | FAIL | PASS |
| sca | FAIL | PASS |
| iac | FAIL | PASS |
| image | FAIL | PASS |
| dast | FAIL | PASS |

The backlog for 1.0 has 74 results folded into 49 findings; for 1.1, 9 low-priority findings. They are tracked, not blocking: the difference between a gate and a backlog.

## Results

- One workflow with six gates and eight scanners, run twice on the KodeBox: 1.0 blocked by all six, 1.1 released.
- A gate policy of eight lines in `ci/gates.py`, and a backlog for everything below the line.
- About 20 minutes the first time (building the job image), about 8 minutes after that.

## How this makes you safer

- Every release passes the same checks, in the same order, before it can be deployed.
- The policy lives in the repository, so changing what blocks a release is a reviewed change.
- Findings below the line are not lost: they land in one ranked backlog.

## Try this next

1. Lower the SCA gate to CVSS 5 and see which 1.1 dependency would block.
2. Add a `cosign sign` step after the image gate and the admission check from [project 82](../82-secure-delivery-k8s).
3. Write a fourth Nuclei template for a header your own service must send.
4. Split the job into one job per gate with `needs:` so the gates run in parallel on two runners.
