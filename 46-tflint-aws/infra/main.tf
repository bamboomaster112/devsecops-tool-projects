# The reporting stack: one web server and one database. terraform validate and terraform plan both accept
# this file; the problems below only show up when AWS is asked to create the resources.

provider "aws" {
  region = var.region
}

resource "aws_instance" "web" {
  ami           = var.ami_id
  instance_type = "t3.mega" # not an EC2 instance type
  subnet_id     = "${var.subnet_ids[0]}"

  tags = {
    Name = "reports-web"
  }
}

resource "aws_instance" "batch" {
  ami           = var.ami_id
  instance_type = "m3.large" # previous generation
  subnet_id     = var.subnet_ids.1

  tags = {
    Name  = "reports-batch"
    Owner = "data-team"
  }
}

resource "aws_db_instance" "reports" {
  identifier                  = "reports"
  engine                      = "postgress" # a typo: the engine is postgres
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "reports"
  manage_master_user_password = true
  skip_final_snapshot         = false
}
