# ── Application secrets ──────────────────────────────────────────────────────
#
# Every credential below used to sit in the task definition's `environment`
# block, which is readable by anyone holding ecs:DescribeTaskDefinition — an
# unremarkable read permission. That matters most for SECRET_KEY: it signs both
# session cookies and CLI API tokens, so reading it is enough to FORGE an admin
# token for any address in admin_users, bypassing SSO and MFA entirely.
#
# Moving them into the ECS `secrets` block means DescribeTaskDefinition returns
# only this ARN. Reading the value now needs secretsmanager:GetSecretValue on
# this specific secret — a separate, grantable, CloudTrail-audited permission.
#
# One secret with JSON keys rather than four secrets: one ARN to grant, one
# thing to rotate, and the values stay together so they cannot drift apart.
resource "aws_secretsmanager_secret" "app" {
  name        = "sandwalk/dashboard"
  description = "Sandwalk dashboard application secrets — injected into ECS at container start"

  # Deleting this breaks every task start, so keep the default recovery window
  # rather than force-destroying it.
  recovery_window_in_days = 7

  tags = { ServiceName = "sandwalk" }
}

resource "aws_secretsmanager_secret_version" "app" {
  secret_id = aws_secretsmanager_secret.app.id
  secret_string = jsonencode({
    SECRET_KEY           = var.dashboard_secret_key
    GOOGLE_CLIENT_SECRET = var.google_client_secret
  })
}
