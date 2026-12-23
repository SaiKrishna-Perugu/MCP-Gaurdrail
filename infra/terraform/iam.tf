data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

# ---- Per-Service ECS Execution Roles (scoped boot-time secret injection) ----

resource "aws_iam_role" "gateway_execution" {
  name               = "${local.name_prefix}-gateway-exec-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy_attachment" "gateway_exec_base" {
  role       = aws_iam_role.gateway_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "worker_execution" {
  name               = "${local.name_prefix}-worker-exec-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy_attachment" "worker_exec_base" {
  role       = aws_iam_role.worker_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "logs_server_execution" {
  name               = "${local.name_prefix}-logs-server-exec-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy_attachment" "logs_server_exec_base" {
  role       = aws_iam_role.logs_server_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "github_server_execution" {
  name               = "${local.name_prefix}-github-server-exec-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy_attachment" "github_server_exec_base" {
  role       = aws_iam_role.github_server_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "runbooks_server_execution" {
  name               = "${local.name_prefix}-runbooks-server-exec-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy_attachment" "runbooks_server_exec_base" {
  role       = aws_iam_role.runbooks_server_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "migrate_execution" {
  name               = "${local.name_prefix}-migrate-exec-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy_attachment" "migrate_exec_base" {
  role       = aws_iam_role.migrate_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

# ---- Least-Privilege Per-Service Task Roles ----

resource "aws_iam_role" "gateway_task" {
  name               = "${local.name_prefix}-gateway-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role" "agent_worker_task" {
  name               = "${local.name_prefix}-agent-worker-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role" "logs_server_task" {
  name               = "${local.name_prefix}-logs-server-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role" "github_server_task" {
  name               = "${local.name_prefix}-github-server-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role" "runbooks_server_task" {
  name               = "${local.name_prefix}-runbooks-server-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role" "migrate_task" {
  name               = "${local.name_prefix}-migrate-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

# ---- Secret Access Policies ----

# Gateway can read JWT secret, DB URL/password, and all three south service tokens
data "aws_iam_policy_document" "gateway_secrets" {
  statement {
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
    ]
    resources = [
      aws_secretsmanager_secret.jwt_secret.arn,
      aws_secretsmanager_secret.agent_client_id.arn,
      aws_secretsmanager_secret.agent_client_secret.arn,
      aws_secretsmanager_secret.metrics_auth_token.arn,
      aws_secretsmanager_secret.db_password.arn,
      aws_secretsmanager_secret.database_url.arn,
      aws_secretsmanager_secret.logs_service_token.arn,
      aws_secretsmanager_secret.github_service_token.arn,
      aws_secretsmanager_secret.runbooks_service_token.arn,
    ]
  }

  statement {
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_policy" "gateway_secrets" {
  name   = "${local.name_prefix}-gateway-secrets"
  policy = data.aws_iam_policy_document.gateway_secrets.json
}

resource "aws_iam_role_policy_attachment" "gateway_exec_secrets" {
  role       = aws_iam_role.gateway_execution.name
  policy_arn = aws_iam_policy.gateway_secrets.arn
}

resource "aws_iam_role_policy_attachment" "gateway_task_secrets" {
  role       = aws_iam_role.gateway_task.name
  policy_arn = aws_iam_policy.gateway_secrets.arn
}

# Agent Worker can ONLY read LLM keys, its scoped agent JWT token, and its isolated checkpoint DB URL — NEVER south service tokens, Gateway DB URL, or JWT signing secret!
data "aws_iam_policy_document" "agent_worker_secrets" {
  statement {
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
    ]
    resources = [
      aws_secretsmanager_secret.agent_client_id.arn,
      aws_secretsmanager_secret.agent_client_secret.arn,
      aws_secretsmanager_secret.checkpoint_database_url.arn,
      aws_secretsmanager_secret.anthropic_api_key.arn,
      aws_secretsmanager_secret.gemini_api_key.arn,
    ]
  }

  statement {
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_policy" "agent_worker_secrets" {
  name   = "${local.name_prefix}-agent-worker-secrets"
  policy = data.aws_iam_policy_document.agent_worker_secrets.json
}

resource "aws_iam_role_policy_attachment" "worker_exec_secrets" {
  role       = aws_iam_role.worker_execution.name
  policy_arn = aws_iam_policy.agent_worker_secrets.arn
}

resource "aws_iam_role_policy_attachment" "worker_task_secrets" {
  role       = aws_iam_role.agent_worker_task.name
  policy_arn = aws_iam_policy.agent_worker_secrets.arn
}

# South MCP servers: dedicated per-server execution and task secret policies
# Each server can ONLY decrypt its own service token and its own connector secrets.

data "aws_iam_policy_document" "logs_server_secrets" {
  statement {
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
    ]
    resources = [
      aws_secretsmanager_secret.logs_service_token.arn,
      aws_secretsmanager_secret.datadog_api_key.arn,
      aws_secretsmanager_secret.datadog_app_key.arn,
      aws_secretsmanager_secret.opensearch_username.arn,
      aws_secretsmanager_secret.opensearch_password.arn,
    ]
  }
  statement {
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_policy" "logs_server_secrets" {
  name   = "${local.name_prefix}-logs-server-secrets"
  policy = data.aws_iam_policy_document.logs_server_secrets.json
}

resource "aws_iam_role_policy_attachment" "logs_server_exec_secrets" {
  role       = aws_iam_role.logs_server_execution.name
  policy_arn = aws_iam_policy.logs_server_secrets.arn
}

resource "aws_iam_role_policy_attachment" "logs_server_task_secrets" {
  role       = aws_iam_role.logs_server_task.name
  policy_arn = aws_iam_policy.logs_server_secrets.arn
}

data "aws_iam_policy_document" "github_server_secrets" {
  statement {
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
    ]
    resources = [
      aws_secretsmanager_secret.github_service_token.arn,
      aws_secretsmanager_secret.github_token.arn,
    ]
  }
  statement {
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_policy" "github_server_secrets" {
  name   = "${local.name_prefix}-github-server-secrets"
  policy = data.aws_iam_policy_document.github_server_secrets.json
}

resource "aws_iam_role_policy_attachment" "github_server_exec_secrets" {
  role       = aws_iam_role.github_server_execution.name
  policy_arn = aws_iam_policy.github_server_secrets.arn
}

resource "aws_iam_role_policy_attachment" "github_server_task_secrets" {
  role       = aws_iam_role.github_server_task.name
  policy_arn = aws_iam_policy.github_server_secrets.arn
}

data "aws_iam_policy_document" "runbooks_server_secrets" {
  statement {
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
    ]
    resources = [
      aws_secretsmanager_secret.runbooks_service_token.arn,
      aws_secretsmanager_secret.runbooks_database_url.arn,
    ]
  }
  statement {
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_policy" "runbooks_server_secrets" {
  name   = "${local.name_prefix}-runbooks-server-secrets"
  policy = data.aws_iam_policy_document.runbooks_server_secrets.json
}

resource "aws_iam_role_policy_attachment" "runbooks_server_exec_secrets" {
  role       = aws_iam_role.runbooks_server_execution.name
  policy_arn = aws_iam_policy.runbooks_server_secrets.arn
}

resource "aws_iam_role_policy_attachment" "runbooks_server_task_secrets" {
  role       = aws_iam_role.runbooks_server_task.name
  policy_arn = aws_iam_policy.runbooks_server_secrets.arn
}

data "aws_iam_policy_document" "migrate_secrets" {
  statement {
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
    ]
    resources = [
      aws_secretsmanager_secret.migrate_database_url.arn,
    ]
  }
  statement {
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_policy" "migrate_secrets" {
  name   = "${local.name_prefix}-migrate-secrets"
  policy = data.aws_iam_policy_document.migrate_secrets.json
}

resource "aws_iam_role_policy_attachment" "migrate_exec_secrets" {
  role       = aws_iam_role.migrate_execution.name
  policy_arn = aws_iam_policy.migrate_secrets.arn
}

resource "aws_iam_role_policy_attachment" "migrate_task_secrets" {
  role       = aws_iam_role.migrate_task.name
  policy_arn = aws_iam_policy.migrate_secrets.arn
}
