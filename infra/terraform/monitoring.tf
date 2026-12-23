# Email alerts, created only when alert_email is set.

locals {
  alerts_enabled = var.alert_email != ""
  alarm_topics   = local.alerts_enabled ? [aws_sns_topic.alerts[0].arn] : []
}

data "aws_iam_policy_document" "alerts_kms" {
  count = local.alerts_enabled ? 1 : 0

  statement {
    sid       = "AccountAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }

  statement {
    sid       = "CloudWatchPublishesEncryptedAlarms"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }
  }
}

resource "aws_kms_key" "alerts" {
  count                   = local.alerts_enabled ? 1 : 0
  description             = "CMK for the ${local.name_prefix} alerts topic"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.alerts_kms[0].json
}

resource "aws_sns_topic" "alerts" {
  count             = local.alerts_enabled ? 1 : 0
  name              = "${local.name_prefix}-alerts"
  kms_master_key_id = aws_kms_key.alerts[0].arn
}

# AWS sends a confirmation email; alerts are delivered only after it is accepted.
resource "aws_sns_topic_subscription" "alerts_email" {
  count     = local.alerts_enabled ? 1 : 0
  topic_arn = aws_sns_topic.alerts[0].arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_metric_alarm" "gateway_unhealthy" {
  count               = local.alerts_enabled ? 1 : 0
  alarm_name          = "${local.name_prefix}-gateway-no-healthy-tasks"
  alarm_description   = "No healthy Gateway task is behind the load balancer."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HealthyHostCount"
  statistic           = "Minimum"
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  period              = 60
  evaluation_periods  = 2
  treat_missing_data  = "breaching"
  alarm_actions       = local.alarm_topics
  ok_actions          = local.alarm_topics

  dimensions = {
    LoadBalancer = aws_lb.gateway.arn_suffix
    TargetGroup  = aws_lb_target_group.gateway.arn_suffix
  }
}

resource "aws_cloudwatch_metric_alarm" "gateway_5xx" {
  count               = local.alerts_enabled ? 1 : 0
  alarm_name          = "${local.name_prefix}-gateway-5xx"
  alarm_description   = "The Gateway returned more than 5 server errors in 5 minutes."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HTTPCode_Target_5XX_Count"
  statistic           = "Sum"
  comparison_operator = "GreaterThanThreshold"
  threshold           = 5
  period              = 300
  evaluation_periods  = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_topics
  ok_actions          = local.alarm_topics

  dimensions = {
    LoadBalancer = aws_lb.gateway.arn_suffix
    TargetGroup  = aws_lb_target_group.gateway.arn_suffix
  }
}

resource "aws_cloudwatch_metric_alarm" "worker_not_running" {
  count               = local.alerts_enabled && var.worker_desired_count > 0 ? 1 : 0
  alarm_name          = "${local.name_prefix}-agent-worker-not-running"
  alarm_description   = "No agent-worker task is running, so incidents are queued but not triaged."
  namespace           = "ECS/ContainerInsights"
  metric_name         = "RunningTaskCount"
  statistic           = "Minimum"
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  period              = 60
  evaluation_periods  = 5
  treat_missing_data  = "breaching"
  alarm_actions       = local.alarm_topics
  ok_actions          = local.alarm_topics

  dimensions = {
    ClusterName = aws_ecs_cluster.main.name
    ServiceName = aws_ecs_service.agent_worker.name
  }
}

resource "aws_cloudwatch_metric_alarm" "database_storage_low" {
  count               = local.alerts_enabled ? 1 : 0
  alarm_name          = "${local.name_prefix}-database-storage-low"
  alarm_description   = "The Gateway database has less than 5 GiB of free storage."
  namespace           = "AWS/RDS"
  metric_name         = "FreeStorageSpace"
  statistic           = "Minimum"
  comparison_operator = "LessThanThreshold"
  threshold           = 5368709120
  period              = 300
  evaluation_periods  = 1
  treat_missing_data  = "missing"
  alarm_actions       = local.alarm_topics
  ok_actions          = local.alarm_topics

  dimensions = {
    DBInstanceIdentifier = aws_db_instance.postgres.identifier
  }
}
