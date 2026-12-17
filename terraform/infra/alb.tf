# ── ALB target group ─────────────────────────────────────────────────────────
#
# Promoted from a data source so its ServiceName tag can be normalised to
# "sandwalk" (it read "sandwalk-dashboard"). ELBv2 has no single-tag resource
# like aws_ec2_tag, so managing it is the only way to own the tag.
#
# Every argument below mirrors the live target group exactly — it is imported,
# never created. `name` in particular must not drift: changing it forces
# REPLACEMENT, which would detach the ALB listener and take the dashboard down.
resource "aws_lb_target_group" "sandwalk" {
  name        = "sandwalk-tg"
  port        = 8000
  protocol    = "HTTP"
  vpc_id      = data.aws_vpc.secops.id
  target_type = "ip"

  health_check {
    enabled             = true
    path                = "/health"
    port                = "traffic-port"
    protocol            = "HTTP"
    matcher             = "200"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = { ServiceName = "sandwalk" }

  lifecycle {
    # The dashboard is served through this target group. A replacement is never
    # an acceptable outcome of a tag edit.
    prevent_destroy = true
  }
}

import {
  to = aws_lb_target_group.sandwalk
  id = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/sandwalk-tg/0123456789abcdef"
}
