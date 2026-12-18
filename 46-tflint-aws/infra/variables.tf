variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "ami_id" {
  type = string
}

variable "subnet_ids" {
  type = list(string)
}

variable "legacy_vpc_id" {
  type        = string
  description = "Used by the old network module; nothing reads it now."
  default     = ""
}
