# FIX: Removed aws_access_key and aws_secret_key variables — credentials must
# never be passed as Terraform variables (they end up in state files and tfvars).
# Use the AWS provider's default credential chain instead (env vars, profiles,
# IAM role, OIDC). See terraform.tfvars for local guidance.

variable "db_password" {
  type      = string
  sensitive = true
}

# ExternalId for the vendor analytics cross-account assume-role.
# Must be agreed with Nucleus Analytics and stored in your secrets manager.
variable "vendor_analytics_external_id" {
  type      = string
  sensitive = true
}
