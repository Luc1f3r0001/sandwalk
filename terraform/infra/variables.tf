variable "aws_region" {
  description = "AWS region for all sandwalk resources"
  type        = string
  default     = "us-east-1"
}

variable "aws_profile" {
  description = "AWS CLI profile to use"
  type        = string
  default     = "security"
}

variable "stable_version" {
  description = "Stable agent version served to the full fleet"
  type        = string
  default     = "1.3.64"
}

variable "presign_expiry_seconds" {
  description = "S3 presigned URL expiry for agent download links"
  type        = number
  default     = 604800 # 7 days
}

# ── Sensitive values — supply via TF_VAR_ env vars or a tfvars file ──────────

variable "agent_key" {
  description = "Shared secret between agents and the authorizer Lambda"
  type        = string
  sensitive   = true
}

# Rotation window only. Set to the OLD key while the fleet moves to a release
# carrying the new agent_key, then set back to "" so the old key is rejected
# everywhere. See terraform/lambda/authorizer/lambda_function.py.
variable "agent_key_previous" {
  description = "Previous agent key, accepted alongside agent_key during a rotation; empty otherwise"
  type        = string
  sensitive   = true
  default     = ""
}

variable "policy_admin_key" {
  description = "Key for dashboard → Lambda policy write operations"
  type        = string
  sensitive   = true
}

variable "db_password" {
  description = "RDS MySQL password (legacy — used during migration from shared-db only)"
  type        = string
  sensitive   = true
  default     = ""
}

variable "db_user" {
  description = "RDS MySQL username for sandwalk-db"
  type        = string
  default     = "sandwalkroot"
}

variable "db_name" {
  description = "MySQL database name for sandwalk schema"
  type        = string
  default     = "sandwalk"
}

variable "db_host" {
  description = "RDS endpoint hostname for sandwalk-db"
  type        = string
  default     = "sandwalk-db.abcdefghijkl.us-east-1.rds.amazonaws.com"
}

variable "db_secret_arn" {
  description = "Secrets Manager ARN for sandwalk-db auto-rotated credentials"
  type        = string
  default     = "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds!db-00000000-0000-4000-8000-000000000801-AbCdEf"
  sensitive   = true
}

# ── sandwalk-db credentials ───────────────────────────────────────────────────

variable "sandwalk_db_user" {
  description = "Master username for the dedicated sandwalk-db RDS instance"
  type        = string
  default     = "sandwalkroot"
}

# sandwalk_db_password is NOT defined here — manage_master_user_password=true
# in rds.tf means AWS Secrets Manager owns and rotates the password. The secret
# ARN is read from aws_db_instance.sandwalk.master_user_secret[0].secret_arn.

variable "google_client_id" {
  description = "Google OAuth client ID for dashboard SSO"
  type        = string
  sensitive   = true
}

variable "google_client_secret" {
  description = "Google OAuth client secret for dashboard SSO"
  type        = string
  sensitive   = true
}

variable "dashboard_secret_key" {
  description = "FastAPI session secret key"
  type        = string
  sensitive   = true
}

variable "dashboard_base_url" {
  description = "Public URL of the dashboard (used for OAuth redirect)"
  type        = string
  default     = "https://dashboard.sandwalk.example.com"
}

variable "dashboard_image_tag" {
  description = "ECR image tag to deploy for the dashboard ECS service. Update this and apply to deploy a new build."
  type        = string
  # No default. "latest" is never pushed (deploy.sh pushes build-<ts>) and ECR
  # tags are mutable, so a missing value must fail the plan, not deploy :latest.
}

variable "lambda_zip_consumer" {
  description = "Path to the consumer Lambda deployment zip. Terraform manages config; re-zip and re-deploy code separately."
  type        = string
  default     = "../lambda/consumer/sandwalk-consumer-final-fix.zip"
}



# ── key-list reap controls ───────────────────────────────────────────────────
variable "reap_min_agent_version" {
  description = "Reaping is enabled only for agents at or above this version. Older agents insert and resurrect but never delete."
  type        = string
  default     = "1.4.37"
}

variable "reap_max_fraction" {
  description = "Refuse a reconcile that would remove more than this fraction of a source. A correct run removes a handful."
  type        = string
  default     = "0.30"
}

variable "reap_min_absolute" {
  description = "Floor below which the fraction breaker does not apply, so a small new machine is not blocked by churn."
  type        = string
  default     = "50"
}

# ── archive (phase 2) ────────────────────────────────────────────────────────
variable "archive_enabled" {
  description = "Move long-removed rows out of `software` into `software_archive`. Off until reaping has run fleet-wide long enough for the volume to be worth moving."
  type        = bool
  default     = false
}

variable "archive_after_days" {
  description = "Days a row must sit at status='removed' before it is eligible to archive. Long enough for a wrongly-reaped row to be resurrected in place first."
  type        = string
  default     = "7"
}

# ── release channels ─────────────────────────────────────────────────────────
# These render sandwalk-rollout.json, which the config Lambda reads to decide
# which version each machine is offered. Promotion is therefore a variable
# change plus `terraform apply`, not an `aws s3 cp` — the object is the
# deployment control surface for hundreds of machines and should not be hand-edited.
variable "beta_channel" {
  description = "Version served to machines in beta_machines, and to the rollout_pct slice."
  type        = string
  default     = "1.4.38"
}

variable "rollout_pct" {
  description = "Percent of the non-beta fleet also offered beta_channel, by hash of machine_id. 0 = beta list only."
  type        = number
  default     = 0
}

variable "bootstrap_admin_email" {
  description = "Seeded into admin_users on first run. Without it the first deploy has zero admins, and the admin-management UI is itself admin-gated — nobody could ever grant access."
  type        = string
  default     = "admin@example.com"
}

variable "stable_rollback" {
  description = "Release immediately before stable_version. Retained in S3 so a bad stable promotion can be reverted without a rebuild."
  type        = string
}

variable "beta_rollback" {
  description = "Release immediately before beta_channel. Retained so a bad beta can be reverted without a rebuild."
  type        = string
}
