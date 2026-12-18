# 46 · TFLint: Errors terraform plan Will Not Tell You

> A small Terraform stack asks for an EC2 instance type that does not exist (`t3.mega`) and a database engine with a typo (`postgress`). `terraform validate` and `terraform plan` accept both; AWS would reject them at apply, halfway through creating the stack. TFLint with the AWS ruleset finds them in about a second, with no cloud account, along with deprecated syntax, an unused variable, a previous-generation instance and missing cost tags. `tflint --fix` repairs three issues by itself.

| | |
|---|---|
| Tools | TFLint 0.66.0, tflint-ruleset-aws 0.50.0 |
| Run | `./46-tflint-aws/run.sh` |
| Builds on | Practical DevSecOps CDP 7.7 to 7.9 |
| Result | 8 checks |

## Did you know?

- Most rules in TFLint's AWS ruleset are generated from the AWS API definitions, so they know every valid value of fields such as `instance_type` or `engine`.
- `terraform plan` does not ask EC2 or RDS whether a value is valid. A bad value fails at `apply`, often after other resources have already been created.
- TFLint's tag rule reads the provider's `default_tags`, so one block on the provider satisfies it for every resource.
- `tflint --fix` rewrites code for rules that support it, such as deprecated interpolation, the old `list.0` index syntax and unused declarations.

## The idea

| Step | What happens |
|---|---|
| 0 | `infra/`: two EC2 instances and an RDS database, and `.tflint.hcl` with the AWS ruleset and two required tags |
| 1 | TFLint: 2 errors, 6 warnings and 3 notices; exit code 2 |
| 2 | `tflint --fix`: 3 issues fixed in the code |
| 3 | The two errors fixed by hand; `--minimum-failure-severity=error` passes while warnings stay in the report |
| 4 | `versions.tf`, a current instance type and `default_tags`: 0 issues |

## Files

- `infra/main.tf` and `infra/variables.tf`: the stack as written.
- `.tflint.hcl`: the `recommended` preset of the Terraform rules, the AWS ruleset pinned to 0.50.0, and `aws_resource_missing_tags` with `Owner` and `CostCenter`.
- `fix-versions.tf`: the `versions.tf` added in step 4.
- `run.sh`: works on a copy in `out/infra`, and saves each TFLint JSON report in `out/`. TFLint and the AWS ruleset are installed by `setup/install-series2.sh`, so no `tflint --init` call is needed.

## Walkthrough

### Step 1: Lint

| Severity | Rule | Where |
|---|---|---|
| error | `aws_instance_invalid_type`: `t3.mega` | main.tf:10 |
| error | `aws_db_instance_invalid_engine`: `postgress` | main.tf:31 |
| warning | `aws_instance_previous_type`: `m3.large` | main.tf:20 |
| warning | `terraform_deprecated_interpolation`: `"${var.subnet_ids[0]}"` | main.tf:11 |
| warning | `terraform_deprecated_index`: `var.subnet_ids.1` | main.tf:21 |
| warning | `terraform_required_version`, `terraform_required_providers` | main.tf |
| warning | `terraform_unused_declarations`: `legacy_vpc_id` | variables.tf:14 |
| notice | `aws_resource_missing_tags`, three times | main.tf |

The exit code is 2.

### Step 2: tflint --fix

TFLint rewrites the interpolation to `var.subnet_ids[0]`, the index to `var.subnet_ids[1]`, and removes the unused variable. The script shows the diff.

### Step 3: Gate on errors

The two errors are fixed by hand: `t3.medium` and `postgres`. With `--minimum-failure-severity=error`, TFLint exits 0 while the remaining warnings and notices are still listed. This is a common CI policy: errors block the merge, the rest is reported.

### Step 4: The rest

`versions.tf` sets `required_version` and pins the AWS provider, `m3.large` becomes `m7i.large`, and the provider gets `default_tags` with `Owner` and `CostCenter`. TFLint reports 0 issues.

## Results

- 11 issues before, 0 after: 3 fixed by `--fix`, the rest by small edits.
- An error-only gate that lets the team merge while they work through warnings.
- JSON reports for each run in `out/`.

## How this makes you safer

- Bad values are caught in a pull request, not in a half-applied stack.
- Required tags such as `Owner` mean every resource has someone to ask about it.
- Pinned providers and Terraform versions keep `apply` from picking up an untested version.

## Try this next

1. Run `tflint --format sarif` and upload the result to a code scanning view.
2. Add `rule "aws_instance_invalid_ami" { enabled = true }` with `deep_check = true` in the AWS plugin block; it calls AWS, so it needs credentials.
3. Write a custom rule with `tflint-ruleset-opa` that requires `storage_encrypted = true` on every `aws_db_instance`.
4. Run TFLint with `--recursive` on a repository with several Terraform folders.
