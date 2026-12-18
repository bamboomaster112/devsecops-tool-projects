# 48 · KICS: One Scanner for Five IaC Formats

> One KICS run checks a Terraform security group, a Kubernetes Deployment, a Dockerfile, an Ansible playbook and a CloudFormation template with more than 2,000 built-in queries, plus one query the team wrote in Rego for its own rule: every Deployment needs a `team` label. The gate fails on one CRITICAL and eight HIGH findings. Small fixes in all five files clear them, and the medium and low findings stay in the report for later.

| | |
|---|---|
| Tool | KICS 2.2.3 (Checkmarx) |
| Run | `./48-kics-five-formats/run.sh` (about 2 minutes: two scans) |
| Builds on | Practical DevSecOps CDP 7.15 and 7.24 |
| Result | 6 checks |

## Did you know?

- KICS stands for Keeping Infrastructure as Code Secure. It is by Checkmarx, and every query is a small Rego policy that you can read in the image under `/app/bin/assets/queries`.
- A custom query is a folder with a `metadata.json` and a `query.rego`, the same format as the built-in ones. `-q` can be given more than once to load both.
- KICS's exit code tells you the highest severity found: 60 for CRITICAL, 50 for HIGH, 40 for MEDIUM. `--fail-on` decides which severities count.
- One scanner for every format means one report, one way to suppress findings and one gate, whatever the team writes its infrastructure in.

## The idea

| Step | What happens |
|---|---|
| 0 | Five files with typical mistakes, and a custom query for company rule KBX-K8S-3 |
| 1 | One scan: findings on all five platforms; exit code 60 with `--fail-on critical,high` |
| 2 | The nine CRITICAL and HIGH findings, including the custom one |
| 3 | Fixes in all five files: 0 CRITICAL or HIGH, exit code 0 |

## Files

- `iac/terraform/main.tf`: a security group with SSH open to `0.0.0.0/0`.
- `iac/kubernetes/deployment.yaml`: a privileged container, the `latest` tag, no `team` label.
- `iac/docker/Dockerfile`: `FROM python:latest`, `ADD` from a URL, no `USER`.
- `iac/ansible/playbook.yml`: a password set without `no_log`, `state: latest`, mode `0777`.
- `iac/cloudformation/template.yaml`: a publicly accessible, unencrypted RDS instance.
- `custom-queries/k8s_workload_team_label/`: the company rule as a KICS query (HIGH).
- `run.sh`: runs KICS from its image on a copy in `out/iac`, with the built-in queries and the custom one, and saves both JSON reports.

## Walkthrough

### Step 1: One scan

2,153 queries (2,152 built in and one custom) run on 5 files in about a minute:

| Platform | CRITICAL | HIGH | MEDIUM | LOW | INFO |
|---|---|---|---|---|---|
| Ansible | 0 | 0 | 0 | 2 | 0 |
| CloudFormation | 1 | 2 | 2 | 5 | 0 |
| Dockerfile | 0 | 1 | 3 | 2 | 2 |
| Kubernetes | 0 | 3 | 9 | 10 | 1 |
| Terraform | 0 | 2 | 1 | 1 | 2 |

With `--fail-on critical,high`, KICS exits 60.

### Step 2: What blocks the merge

- CloudFormation: RDS publicly accessible (CRITICAL), storage not encrypted, no customer-managed key.
- Dockerfile: no `USER`, so the container runs as root.
- Kubernetes: privileged container, privilege escalation allowed, and the custom finding "Workload Without Team Label".
- Terraform: SSH exposed to the whole internet, unrestricted ingress.

### Step 3: The fixes

- Terraform: SSH from `10.20.0.0/16` only.
- Kubernetes: `team: payments`, `privileged: false`, `allowPrivilegeEscalation: false`.
- Dockerfile: `USER 10001` before `CMD`.
- CloudFormation: `PubliclyAccessible: false`, `StorageEncrypted: true` and a KMS key.

The second scan has no CRITICAL or HIGH findings and exits 0. The medium and low findings, such as missing resource limits and probes, are still in `out/scan-2.json`.

## Results

- Findings on all five platforms from one run, with one report format.
- A company rule enforced by a 20-line Rego query.
- Exit code 60 before the fixes, 0 after.

## How this makes you safer

- Every infrastructure format the team uses is checked the same way, so nothing slips through because "we don't scan CloudFormation".
- Rules that are specific to your company become code that runs on every change.
- A severity gate blocks the dangerous findings now and lets the team work through the rest over time.

## Try this next

1. Add `# kics-scan ignore-line` above one MEDIUM finding and see it disappear from the report.
2. Run with `--report-formats sarif,html` and open the HTML report.
3. Change the custom query so it also checks StatefulSets and DaemonSets.
4. Remove `--disable-secrets` and add a fake password to one file to see KICS's secrets queries.
