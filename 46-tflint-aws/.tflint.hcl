# The team's TFLint config: Terraform's recommended rules plus the AWS ruleset, pinned by version.
config {
  call_module_type = "local"
}

plugin "terraform" {
  enabled = true
  preset  = "recommended"
}

plugin "aws" {
  enabled = true
  version = "0.50.0"
  source  = "github.com/terraform-linters/tflint-ruleset-aws"
}

# Every resource that supports tags must carry these two.
rule "aws_resource_missing_tags" {
  enabled = true
  tags    = ["Owner", "CostCenter"]
}
