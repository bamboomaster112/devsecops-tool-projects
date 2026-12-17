# 09 · Checkov: review infrastructure and pipelines before they exist

> A public bucket, SSH open to the internet, a public unencrypted database and an IAM policy
> that can do anything: caught in the pull request. Then the CI pipeline itself, because in
> 2026 attackers went after pipelines.

**Tool:** Checkov 3.4.6 · **Time:** 25 minutes · **Run:** `./09-checkov-iac-review/run.sh`

## Did you know?

- Gartner predicted that through 2025, **99 percent of cloud security failures would be the
  customer's fault**, mostly misconfiguration.
- Checkov was created by Bridgecrew; Palo Alto Networks bought Bridgecrew in 2021 for
  **$156 million**. Checkov passed 1 million downloads in its first full year.
- **March 2026:** the Trivy supply-chain attack began with a GitHub Actions misconfiguration
  (Snyk traces it to a `pull_request_target` workflow), and attackers then moved 75 of 76
  `trivy-action` version tags to malicious commits.

## The idea

**Terraform** (`infra/` and `infra-fixed/`):

| Mistake | Check |
|---|---|
| bucket ACL `public-read`, no public access block | CKV_AWS_20, CKV2_AWS_6 |
| SSH from 0.0.0.0/0 | CKV_AWS_24 |
| RDS publicly accessible and unencrypted | CKV_AWS_17, CKV_AWS_16 |
| IAM policy `Action: "*"`, `Resource: "*"` | CKV_AWS_62 and friends |
| no `owner` / `data_classification` tags | **CKV2_KBX_1**, our YAML policy in `policies/` |

Checkov has dozens of checks per resource. `run.sh` uses a **gate** of the must-never-fail
checks and treats the rest (Multi-AZ, access logs, replication...) as hardening backlog.
The public marketing bucket in `infra-fixed/` is an approved exception, recorded with
`#checkov:skip=CKV2_AWS_6: ... SEC-142`.

**GitHub Actions** (`ci/` and `ci-fixed/`, in sub-folders so GitHub never runs them):

| Mistake | Check |
|---|---|
| PR title pasted into a shell command | CKV_GHA_2 (built in) |
| `permissions: write-all` | CKV2_GHA_1 (built in) |
| `pull_request_target` + checking out the fork's code ("pwn request") | **CKV_KBX_101**, our Python check |
| action pinned to a tag, not a commit SHA | **CKV_KBX_102**, our Python check |

## How this makes you safer

- Misconfigurations are fixed in review, when they cost a comment, not an incident.
- The pipeline gets the same scrutiny as the infrastructure it deploys.
- Exceptions carry a reason and a review reference, so audits are easy.

## Run it

```bash
./09-checkov-iac-review/run.sh
checkov -d 09-checkov-iac-review/infra --external-checks-dir 09-checkov-iac-review/policies
```

## Try this next

1. Write a YAML policy that requires `deletion_protection = true` on every `aws_db_instance`.
2. Point Checkov at your own `.github/workflows` and fix what it finds.
3. Scan a Terraform plan instead of code: `terraform show -json plan > plan.json && checkov -f plan.json`.

## Sources

- Gartner prediction as quoted by [IBM](https://ibm.com/think/insights/cloud-security-evolution-progress-and-challenges)
- [TechTarget: Palo Alto to buy Checkov creator Bridgecrew](https://www.techtarget.com/news/Palo-Alto-to-buy-Checkov-creator-Bridgecrew/862955/)
- [Snyk: Trivy GitHub Actions supply chain compromise](https://snyk.io/articles/trivy-github-actions-supply-chain-compromise/)
- [Checkov docs: custom policies](https://www.checkov.io/3.Custom%20Policies/Custom%20Policies%20Overview.html)
