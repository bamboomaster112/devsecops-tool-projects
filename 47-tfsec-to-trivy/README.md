# 47 · tfsec Now Lives in Trivy: Migrate the Gate

> A team's CI still runs tfsec on its Terraform. tfsec's checks now live in Trivy, so the gate has to move. The lab runs the old tfsec gate and the new Trivy gate side by side on the same code, compares their findings by check number, and finds a quiet trap: one of the team's `tfsec:ignore` comments stops working in Trivy because the check was renamed. The exceptions move to `trivy:ignore` with stable numbers and expiry dates, one of which has already expired, and fixing the bucket makes the Trivy gate pass.

| | |
|---|---|
| Tools | tfsec 1.28.14, Trivy 0.77.0 (`trivy config`) |
| Run | `./47-tfsec-to-trivy/run.sh` |
| Builds on | Practical DevSecOps CDP 7.19 to 7.22 |
| Result | 9 checks |

## Did you know?

- Aqua Security folded tfsec's checks into Trivy. tfsec 1.28 still runs, and prints "tfsec is joining the Trivy family" when it starts.
- Trivy keeps tfsec's check numbers: tfsec's `AVD-AWS-0086` is `AWS-0086` in Trivy 0.77.
- Trivy still reads `tfsec:ignore` comments, but it matches them by long ID, and some long IDs changed. `trivy:ignore:AWS-0089` uses the number, which does not change.
- An ignore comment can carry an expiry date: `#trivy:ignore:AWS-0132:exp:2026-12-17`. After that date the finding comes back.

## The idea

| Step | What happens |
|---|---|
| 0 | `infra/main.tf` with two reviewed `tfsec:ignore` exceptions; `.tfsec/config.yml` (HIGH and above) and `trivy.yaml` (HIGH, CRITICAL, exit code 1) |
| 1 | tfsec gate: 6 findings, fails |
| 2 | Trivy gate: 4 findings, fails; 4 in both, 2 only in tfsec |
| 3 | The logging exception no longer works in Trivy; the exceptions move to `trivy:ignore` with expiry dates; the expired one brings AWS-0132 back |
| 4 | A public access block and a KMS key: the Trivy gate passes with 0 findings |

## Files

- `infra/main.tf`: the reports bucket and the bastion's security group, with the two `tfsec:ignore` comments and their reasons.
- `.tfsec/config.yml` and `trivy.yaml`: the old and the new gate.
- `fix-bucket.tf`: the public access block, the KMS key and the bucket encryption added in step 4.
- `run.sh`: works on a copy in `out/infra`. Trivy runs with `--skip-check-update`, so it uses the checks built into 0.77.0 and downloads nothing. tfsec and Trivy are installed by `setup/install-series2.sh`.

## Walkthrough

### Step 1: tfsec

`tfsec --config-file .tfsec/config.yml` reports 6 findings at HIGH or above: the four S3 public access block checks (0086, 0087, 0091, 0093), bucket encryption (0088) and public ingress on the security group (0107, CRITICAL).

### Step 2: Trivy

`trivy config --config trivy.yaml` reports the four public access block checks and exits 1. Two tfsec findings have no Trivy equivalent:

- **0088, enable bucket encryption.** Amazon S3 has encrypted every new object by default since January 2023, and Trivy no longer reports it.
- **0107, public ingress.** tfsec flags any non-private CIDR, including the office VPN range `203.0.113.0/24`. Trivy's check is about SSH or RDP open to any address.

### Step 3: The exceptions

A Trivy run at every severity shows that the customer-key exception (0132) still works, but the logging one does not: Trivy calls that check `aws-s3-enable-logging`, so `tfsec:ignore:aws-s3-enable-bucket-logging` matches nothing, and AWS-0089 is reported again.

The script rewrites each `tfsec:ignore:<long id>` as `trivy:ignore:AWS-<number>:exp:<date>`, taking the numbers from tfsec's own JSON report. The logging exception gets 180 more days. The customer-key exception, SEC-204, was approved until yesterday, so AWS-0132 comes back as HIGH.

### Step 4: Fix the bucket

`fix-bucket.tf` adds a public access block with all four settings, a KMS key with rotation, and SSE-KMS on the bucket. The expired exception is deleted. The Trivy gate exits 0, and a full scan reports 0 findings, with one exception left (AWS-0089, until its date).

## Results

- Both gates fail on the same four public access findings; tfsec reports two more that Trivy has dropped or narrowed.
- One `tfsec:ignore` that silently stopped working, found and migrated.
- Exceptions with expiry dates, and a gate that passes after the fix.

## How this makes you safer

- The gate keeps working after the tool change, and you know exactly where the two tools differ.
- Exceptions use stable IDs, so a rename in a future Trivy version cannot quietly drop them.
- Expiry dates turn "accepted for now" into a date on which the finding returns.

## Try this next

1. Write a `.trivyignore` file with `AWS-0089 exp:2027-06-16` instead of the inline comment, and compare the two styles in code review.
2. Run `trivy config --format sarif` and upload the result to a code scanning view.
3. Write a custom Rego check that requires `enable_key_rotation = true` on every `aws_kms_key`, and load it with `--config-check`.
4. Remove `--skip-check-update` on a machine with internet access and compare the results with the latest check bundle.
