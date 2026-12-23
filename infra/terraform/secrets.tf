resource "aws_kms_key" "data" {
  description             = "CMK for ${local.name_prefix} RDS and Secrets Manager encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  tags = {
    Name = "${local.name_prefix}-data-kms"
  }
}

resource "aws_kms_alias" "data" {
  name          = "alias/${local.name_prefix}-data"
  target_key_id = aws_kms_key.data.key_id
}

# Secret containers only — secret values MUST be populated out-of-band via AWS CLI,
# CI/CD OIDC deploy, or AWS Console. Never commit plaintext secrets into HCL.

resource "aws_secretsmanager_secret" "jwt_secret" {
  name                    = "${local.name_prefix}/jwt-secret"
  description             = "HS256 signing secret for Gateway JWT authentication"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "agent_jwt_token" {
  name                    = "${local.name_prefix}/agent-jwt-token"
  description             = "Scoped triage_agent JWT credential for agent_worker (cannot mint admin tokens)"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "agent_client_id" {
  name                    = "${local.name_prefix}/agent-client-id"
  description             = "OAuth 2.0 client_id for agent_worker client_credentials token exchange"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "agent_client_secret" {
  name                    = "${local.name_prefix}/agent-client-secret"
  description             = "OAuth 2.0 client_secret shared strictly between Gateway and agent_worker"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "metrics_auth_token" {
  name                    = "${local.name_prefix}/metrics-auth-token"
  description             = "Bearer token authorizing Prometheus scraping of Gateway /metrics"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "db_password" {
  name                    = "${local.name_prefix}/rds-master-password"
  description             = "PostgreSQL database password for mcp-guardrail"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "database_url" {
  name                    = "${local.name_prefix}/database-url"
  description             = "Async SQLAlchemy DATABASE_URL (postgresql+asyncpg://...) for gateway ONLY (mcp_gateway role)"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "migrate_database_url" {
  name                    = "${local.name_prefix}/migrate-database-url"
  description             = "Async SQLAlchemy MIGRATE_DATABASE_URL (postgresql+asyncpg://...) for migrate task ONLY (mcp_migrate role)"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "runbooks_database_url" {
  name                    = "${local.name_prefix}/runbooks-database-url"
  description             = "Async SQLAlchemy RUNBOOKS_DATABASE_URL (postgresql+asyncpg://...) for runbooks-server ONLY (mcp_runbooks role)"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "checkpoint_database_url" {
  name                    = "${local.name_prefix}/checkpoint-database-url"
  description             = "PostgreSQL CHECKPOINT_DATABASE_URL (postgresql://...?sslmode=require) for agent_worker LangGraph checkpoints ONLY"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "logs_service_token" {
  name                    = "${local.name_prefix}/south/logs-service-token"
  description             = "South-network service token shared strictly between Gateway and logs-server"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "github_service_token" {
  name                    = "${local.name_prefix}/south/github-service-token"
  description             = "South-network service token shared strictly between Gateway and github-server"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "runbooks_service_token" {
  name                    = "${local.name_prefix}/south/runbooks-service-token"
  description             = "South-network service token shared strictly between Gateway and runbooks-server"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "anthropic_api_key" {
  name                    = "${local.name_prefix}/llm/anthropic-api-key"
  description             = "Anthropic API key for agent_worker primary LLM provider"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "gemini_api_key" {
  name                    = "${local.name_prefix}/llm/gemini-api-key"
  description             = "Gemini API key for agent_worker fallback LLM provider"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "github_token" {
  name                    = "${local.name_prefix}/south/github-token"
  description             = "Upstream GitHub REST API token for github-server ONLY when github_backend=live"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "datadog_api_key" {
  name                    = "${local.name_prefix}/south/datadog-api-key"
  description             = "Datadog API key for logs-server ONLY when logs_backend=datadog"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "datadog_app_key" {
  name                    = "${local.name_prefix}/south/datadog-app-key"
  description             = "Datadog application key for logs-server ONLY when logs_backend=datadog"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "opensearch_username" {
  name                    = "${local.name_prefix}/south/opensearch-username"
  description             = "OpenSearch username for logs-server ONLY when logs_backend=opensearch"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "opensearch_password" {
  name                    = "${local.name_prefix}/south/opensearch-password"
  description             = "OpenSearch password for logs-server ONLY when logs_backend=opensearch"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}
