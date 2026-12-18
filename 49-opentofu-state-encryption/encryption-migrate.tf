# Step 2: encrypt the state and the plan files with AES-GCM, using a key derived from a passphrase (PBKDF2).
# The fallback lets OpenTofu read the existing unencrypted state once, during the migration.
variable "state_passphrase" {
  type      = string
  sensitive = true
}

terraform {
  encryption {
    key_provider "pbkdf2" "main" {
      passphrase = var.state_passphrase
    }
    method "aes_gcm" "main" {
      keys = key_provider.pbkdf2.main
    }
    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.main
      fallback {
        method = method.unencrypted.migrate
      }
    }
    plan {
      method = method.aes_gcm.main
    }
  }
}
