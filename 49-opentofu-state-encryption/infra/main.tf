# The reports database settings. terraform_data is built into OpenTofu, so the lab needs no cloud provider;
# a real aws_db_instance stores its password in the state file the same way.

variable "db_password" {
  type      = string
  sensitive = true
}

resource "terraform_data" "reports_db" {
  input = {
    host     = "reports-db.internal"
    user     = "reports"
    password = var.db_password
  }
}

output "db_password" {
  value     = var.db_password
  sensitive = true
}
