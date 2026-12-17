# The same infrastructure after review.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

provider "aws" {
  region = "ap-south-1"
}

locals {
  tags = { owner = "platform-team", data_classification = "confidential" }
}

# 1. Private bucket: public access blocked, encrypted, versioned.
resource "aws_s3_bucket" "reports" {
  bucket = "kbx-customer-reports"
  tags   = local.tags
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_versioning" "reports" {
  bucket = aws_s3_bucket.reports.id
  versioning_configuration {
    status = "Enabled"
  }
}

# 2. SSH only from the office VPN range.
resource "aws_security_group" "bastion" {
  name        = "bastion"
  description = "bastion access from the office VPN only"
  tags        = local.tags

  ingress {
    description = "ssh from VPN"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}

# 3. Private, encrypted database.
resource "aws_db_instance" "orders" {
  identifier                  = "orders"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "orders_admin"
  manage_master_user_password = true
  publicly_accessible         = false
  storage_encrypted           = true
  skip_final_snapshot         = true
  tags                        = local.tags
}

# 4. Least privilege: deploy one service, nothing else.
resource "aws_iam_policy" "ci_deployer" {
  name = "ci-deployer"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ecs:UpdateService", "ecs:DescribeServices"]
      Resource = "arn:aws:ecs:ap-south-1:123456789012:service/prod/orders"
    }]
  })
}

# 5. A bucket that is public on purpose (the marketing site), with the reason on record.
resource "aws_s3_bucket" "website" {
  #checkov:skip=CKV2_AWS_6: public website bucket, approved by security in review SEC-142
  bucket = "kbx-marketing-site"
  tags   = local.tags
}
