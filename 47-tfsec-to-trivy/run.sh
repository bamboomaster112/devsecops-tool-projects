#!/usr/bin/env bash
# Project 47 - tfsec now lives in Trivy: migrate the gate. The same Terraform, the old tfsec gate and the new
# Trivy gate side by side; the tfsec:ignore comments moved to trivy:ignore, with expiry dates.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need tfsec trivy jq python3
OUT="$(out_dir "$HERE")"
WORK="$OUT/infra"
TRIVY_HOME="$(mktemp -d /tmp/kbx-lab47.XXXXXX)"   # Trivy's cache, kept out of the user's home
trap 'rm -rf "$TRIVY_HOME"' EXIT
T0=$(date +%s)

tfsec_gate() {  # the old CI step
  (cd "$WORK" && tfsec . --config-file "$HERE/.tfsec/config.yml" --format json --no-color --include-ignored </dev/null 2>/dev/null) > "$OUT/$1.json"
  jq -e '[.results[] | select(.status == 0)] | length == 0' "$OUT/$1.json" >/dev/null
}
trivy_scan() {  # trivy_scan <name> [--config trivy.yaml]: the checks embedded in this Trivy version, no download
  (cd "$WORK" && HOME="$TRIVY_HOME" trivy config "${@:2}" --skip-check-update --quiet --format json . </dev/null 2>/dev/null) > "$OUT/$1.json"
}
num() { grep -oE '[0-9]{4}$'; }   # AVD-AWS-0086 / AWS-0086 -> 0086
tfsec_failed() { jq -r '.results[] | select(.status == 0) | "\(.severity)\t\(.rule_id)\t\(.long_id)"' "$OUT/$1.json" | sort -k2; }
trivy_found() { jq -r '.Results[]? | .Misconfigurations[]? | "\(.Severity)\t\(.ID)\t\(.Title)"' "$OUT/$1.json" | sort -k2; }
table() { awk -F'\t' '{printf "    %-9s %-13s %s\n", $1, $2, substr($3, 1, 80)}'; }

banner "Project 47 - tfsec now lives in Trivy: migrate the gate" \
       "Run the old tfsec gate and the new Trivy gate side by side, then move the exceptions to trivy:ignore."
fact "Aqua Security folded tfsec's checks into Trivy; tfsec 1.28 itself prints 'tfsec is joining the Trivy family'."
fact "Trivy's check IDs keep tfsec's numbers: AVD-AWS-0086 in tfsec is AWS-0086 in Trivy 0.77."

step "0. The Terraform and the two gates"
cp -r "$HERE/infra" "$WORK"
note "infra/main.tf: the reports bucket (versioned, no public access block) and the bastion's security group."
note "Two reviewed exceptions above the bucket: tfsec:ignore:aws-s3-enable-bucket-logging and ...:aws-s3-encryption-customer-key."
note ".tfsec/config.yml: minimum_severity HIGH.   trivy.yaml: severity HIGH, CRITICAL and exit-code 1."
check "tfsec $(tfsec --version 2>/dev/null | tail -1) and Trivy $(trivy --version 2>/dev/null | head -1 | awk '{print $2}') are installed" true

step "1. The old gate: tfsec"
tfsec_gate tfsec-before; rc=$?
tfsec_failed tfsec-before | table
note "$(tfsec_failed tfsec-before | wc -l) findings at HIGH or above; the gate fails."
check "the tfsec gate fails" test "$rc" -ne 0

step "2. The new gate: Trivy"
trivy_scan trivy-before --config "$HERE/trivy.yaml"
trivy_found trivy-before | table
note "$(trivy_found trivy-before | wc -l) findings at HIGH or above; the gate fails as well."
note "Compared by number:"
comm -3 <(tfsec_failed tfsec-before | cut -f2 | num | sort) <(trivy_found trivy-before | cut -f2 | num | sort) |
  awk -F'\t' '{ if ($1 != "") print "      AWS-" $1 "  tfsec only"; else print "      AWS-" $2 "  Trivy only" }'
note "  the other four: in both"
note "AWS-0088 (enable bucket encryption): S3 has encrypted every new object by default since January 2023."
note "AWS-0107: tfsec flags any non-private CIDR, such as the office VPN range; Trivy flags SSH or RDP open to any address."
expect_eq "findings in both gates" "$(comm -12 <(tfsec_failed tfsec-before | cut -f2 | num | sort) <(trivy_found trivy-before | cut -f2 | num | sort) | wc -l)" 4

step "3. The exceptions under Trivy"
trivy_scan trivy-all
note "Every severity, with the tfsec comments still in place:"
trivy_found trivy-all | table
note "The customer-key exception still works: Trivy reads tfsec:ignore comments. The logging one does not:"
note "Trivy renamed the check to aws-s3-enable-logging, so tfsec:ignore:aws-s3-enable-bucket-logging matches nothing."
check "AWS-0132 (customer key) is still ignored" bash -c "! jq -e '.Results[]?.Misconfigurations[]? | select(.ID == \"AWS-0132\")' '$OUT/trivy-all.json' >/dev/null"
check "AWS-0089 (logging) is no longer ignored" jqt '[.Results[]?.Misconfigurations[]? | select(.ID == "AWS-0089")] | length == 1' "$OUT/trivy-all.json"

note "Migrate: each tfsec:ignore becomes trivy:ignore with the stable number and an expiry date from the ticket."
LOGGING_UNTIL="$(date -d '+180 days' +%F)"; CMK_UNTIL="$(date -d 'yesterday' +%F)"
cp "$WORK/main.tf" "$OUT/main.tf.before-migration"
python3 - "$OUT/tfsec-before.json" "$WORK/main.tf" "$LOGGING_UNTIL" "$CMK_UNTIL" <<'EOF'
import json, re, sys
ids = {r["long_id"]: r["rule_id"].replace("AVD-", "") for r in json.load(open(sys.argv[1]))["results"]}
until = {"aws-s3-enable-bucket-logging": sys.argv[3], "aws-s3-encryption-customer-key": sys.argv[4]}
path = sys.argv[2]
text = re.sub(r"#tfsec:ignore:([a-z0-9-]+)", lambda m: f"#trivy:ignore:{ids[m.group(1)]}:exp:{until[m.group(1)]}", open(path).read())
open(path, "w").write(text)
EOF
diff "$OUT/main.tf.before-migration" "$WORK/main.tf" | grep -E '^[<>]' | sed 's/^/      /'
note "SEC-204 (the customer-key exception) was approved until yesterday, $CMK_UNTIL."
trivy_scan trivy-migrated
trivy_found trivy-migrated | table
check "the logging exception works again" bash -c "! jq -e '.Results[]?.Misconfigurations[]? | select(.ID == \"AWS-0089\")' '$OUT/trivy-migrated.json' >/dev/null"
check "the expired exception no longer hides AWS-0132" jqt '[.Results[]?.Misconfigurations[]? | select(.ID == "AWS-0132")] | length == 1' "$OUT/trivy-migrated.json"

step "4. Fix the bucket"
cp "$HERE/fix-bucket.tf" "$WORK/"
sed -i '/trivy:ignore:AWS-0132/d; /SSE-S3 instead of a customer-managed key/d' "$WORK/main.tf"
note "fix-bucket.tf: a public access block with all four settings, a KMS key with rotation, and SSE-KMS on the bucket."
note "The expired AWS-0132 exception is deleted, since the finding is now fixed."
trivy_scan trivy-gate --config "$HERE/trivy.yaml"; rc=$?
trivy_scan trivy-final
if [[ "$(trivy_found trivy-final | wc -l)" == 0 ]]; then note "Trivy: 0 findings at any severity; one exception left (AWS-0089, until $LOGGING_UNTIL)."; else trivy_found trivy-final | table; fi
expect_eq "Trivy gate exit code" "$rc" 0
expect_eq "findings at any severity" "$(trivy_found trivy-final | wc -l)" 0

note "finished in $(( $(date +%s) - T0 ))s; JSON reports from both tools and the migrated files are in out/"
summary "Project 47 - tfsec to Trivy"
