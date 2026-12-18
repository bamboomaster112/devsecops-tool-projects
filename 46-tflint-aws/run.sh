#!/usr/bin/env bash
# Project 46 - TFLint: errors terraform plan will not tell you. An instance type that does not exist, a
# misspelt database engine, deprecated syntax and missing tags, found without any cloud account.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need tflint jq
OUT="$(out_dir "$HERE")"
WORK="$OUT/infra"
# The AWS ruleset is installed by setup/install-series2.sh, so no tflint --init (and no GitHub API call) is needed.
export TFLINT_PLUGIN_DIR="${TFLINT_PLUGIN_DIR:-$HOME/.kbx/tflint-plugins}"
T0=$(date +%s)

lint() {  # lint <name> [tflint options...]: JSON report in out/, exit code returned
  (cd "$WORK" && tflint --config "$HERE/.tflint.hcl" --format json "${@:2}" </dev/null > "$OUT/$1.json" 2>"$OUT/$1.err")
}
show() {
  jq -r '.issues[] | [.rule.severity, .rule.name, "\(.range.filename):\(.range.start.line)", (if .fixed then "fixed" else .message end)] | @tsv' "$OUT/$1.json" |
    sort | awk -F'\t' '{printf "    %-8s %-34s %-15s %s\n", $1, $2, $3, substr($4, 1, 56)}'
}
count() { jq --arg s "$2" '[.issues[] | select(($s == "" or .rule.severity == $s) and (.fixed | not))] | length' "$OUT/$1.json"; }

banner "Project 46 - TFLint: errors terraform plan will not tell you" \
       "An instance type that does not exist and a misspelt engine pass validate and plan; TFLint finds them in a second."
fact "Most AWS ruleset rules are generated from the AWS API definitions, so they know every valid value of fields like instance_type."
fact "terraform plan does not call the EC2 or RDS APIs to check values like these; AWS rejects them at apply, after other resources exist."

step "0. The reporting stack"
cp -r "$HERE/infra" "$WORK"
note "infra/main.tf: two EC2 instances and an RDS database; infra/variables.tf: four variables."
note ".tflint.hcl: Terraform's recommended rules, the AWS ruleset 0.50.0, and two required tags (Owner, CostCenter)."
check "TFLint and the AWS ruleset are installed" bash -c "tflint --version | grep -q 'TFLint version' && test -x '$TFLINT_PLUGIN_DIR/github.com/terraform-linters/tflint-ruleset-aws/0.50.0/tflint-ruleset-aws'"

step "1. Lint"
lint first; rc=$?
show first
note "$(count first error) errors, $(count first warning) warnings, $(count first info) notices (info); exit code $rc."
expect_eq "errors" "$(count first error)" 2
check "the made-up instance type and the misspelt engine are the errors" \
  jqt '[.issues[] | select(.rule.severity == "error") | .rule.name] | sort == ["aws_db_instance_invalid_engine", "aws_instance_invalid_type"]' "$OUT/first.json"

step "2. tflint --fix"
cp -r "$WORK" "$OUT/infra-before-fix"
lint autofix --fix
note "Fixed automatically:"
jq -r '.issues[] | select(.fixed) | "      \(.rule.name)  \(.range.filename):\(.range.start.line)"' "$OUT/autofix.json"
diff -r "$OUT/infra-before-fix" "$WORK" | grep -E '^[<>]' | sed 's/^/      /'
expect_eq "issues fixed by --fix" "$(jq '[.issues[] | select(.fixed)] | length' "$OUT/autofix.json")" 3

step "3. Fix the errors; gate on errors only"
sed -i 's/"t3.mega" # not an EC2 instance type/"t3.medium"/; s/"postgress" # a typo: the engine is postgres/"postgres"/' "$WORK/main.tf"
note "main.tf: instance_type = \"t3.medium\", engine = \"postgres\"."
lint errors-fixed --minimum-failure-severity=error; rc=$?
show errors-fixed
note "Exit code $rc with --minimum-failure-severity=error: the build passes, and the warnings and notices stay in the report."
expect_eq "exit code" "$rc" 0
expect_eq "errors left" "$(count errors-fixed error)" 0

step "4. Fix the rest"
cp "$HERE/fix-versions.tf" "$WORK/versions.tf"
sed -i 's/"m3.large" # previous generation/"m7i.large"/' "$WORK/main.tf"
python3 - "$WORK/main.tf" <<'EOF'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace('provider "aws" {\n  region = var.region\n}',
              'provider "aws" {\n  region = var.region\n\n  default_tags {\n    tags = {\n      Owner      = "data-team"\n      CostCenter = "cc-4102"\n    }\n  }\n}')
open(p, "w").write(s)
EOF
note "versions.tf with required_version and the AWS provider pinned; m7i.large instead of m3.large;"
note "default_tags on the provider, so every resource gets Owner and CostCenter. TFLint's tags rule reads default_tags."
lint final; rc=$?
[[ "$(count final '')" == 0 ]] && note "0 issues"
expect_eq "issues left" "$(count final '')" 0
expect_eq "exit code" "$rc" 0

note "finished in $(( $(date +%s) - T0 ))s; JSON reports and the fixed files are in out/"
summary "Project 46 - TFLint"
