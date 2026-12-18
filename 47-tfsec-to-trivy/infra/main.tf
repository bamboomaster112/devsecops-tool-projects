# The reports bucket and the bastion's security group, with the team's reviewed tfsec exceptions.

# Access logs for this bucket come from CloudTrail data events (SEC-118).
# Public reports only: SSE-S3 instead of a customer-managed key is accepted until the KMS rollout (SEC-204).
#tfsec:ignore:aws-s3-enable-bucket-logging
#tfsec:ignore:aws-s3-encryption-customer-key
resource "aws_s3_bucket" "reports" {
  bucket = "kbx-reports"
}

resource "aws_s3_bucket_versioning" "reports" {
  bucket = aws_s3_bucket.reports.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_security_group" "bastion" {
  name        = "bastion"
  description = "SSH to the bastion"

  ingress {
    description = "SSH from the office VPN"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.0/24"]
  }

  egress {
    description = "Out to the VPC only"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
