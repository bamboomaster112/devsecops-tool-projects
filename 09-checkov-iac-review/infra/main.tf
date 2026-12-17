# "It works in the demo" infrastructure. Scan target only: never apply this.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

provider "aws" {
  region = "ap-south-1"
}

# 1. A bucket anyone on the internet can list and read.
resource "aws_s3_bucket" "reports" {
  bucket = "kbx-customer-reports"
}

resource "aws_s3_bucket_acl" "reports" {
  bucket = aws_s3_bucket.reports.id
  acl    = "public-read"
}

# 2. SSH open to the whole internet.
resource "aws_security_group" "bastion" {
  name        = "bastion"
  description = "bastion access"

  ingress {
    description = "ssh"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# 3. A database with a public endpoint and unencrypted storage.
resource "aws_db_instance" "orders" {
  identifier          = "orders"
  engine              = "postgres"
  instance_class      = "db.t4g.micro"
  allocated_storage   = 20
  username            = "orders_admin"
  password            = var.db_password
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}

# 4. A policy that can do anything to anything.
resource "aws_iam_policy" "ci_deployer" {
  name = "ci-deployer"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

variable "db_password" {
  type      = string
  sensitive = true
}
