variable "project_name" {
  description = "Project identifier prefix for all AWS resources."
  type        = string
  default     = "mcp-guardrail"
}

variable "environment" {
  description = "Deployment environment name (e.g., staging, prod)."
  type        = string
  default     = "prod"
}

variable "aws_region" {
  description = "AWS region for deployment."
  type        = string
  default     = "us-east-1"
}

variable "vpc_cidr" {
  description = "CIDR block for the mcp-guardrail VPC."
  type        = string
  default     = "10.40.0.0/16"
}

variable "az_count" {
  description = "Number of Availability Zones to span across public, north, and south subnets."
  type        = number
  default     = 2
}

variable "container_image" {
  description = "Container image URI (e.g., ECR URI with immutable tag) for mcp-guardrail services."
  type        = string
}

variable "alb_internal" {
  description = "Whether the Gateway ALB is internal-only (recommended) or internet-facing."
  type        = bool
  default     = true
}

variable "acm_certificate_arn" {
  description = "Optional ACM certificate ARN for HTTPS (443) listener on the Gateway ALB."
  type        = string
  default     = ""
}

variable "db_instance_class" {
  description = "RDS PostgreSQL instance class."
  type        = string
  default     = "db.t4g.medium"
}

variable "db_allocated_storage" {
  description = "Initial RDS storage in GiB."
  type        = number
  default     = 50
}

variable "db_max_allocated_storage" {
  description = "Maximum RDS autoscaling storage in GiB."
  type        = number
  default     = 200
}

variable "db_name" {
  description = "PostgreSQL database name."
  type        = string
  default     = "mcp_guardrail"
}

variable "db_username" {
  description = "PostgreSQL master username."
  type        = string
  default     = "mcp_guardrail"
}

variable "db_backup_retention_days" {
  description = "Automated RDS backup retention period in days."
  type        = number
  default     = 14
}

variable "db_deletion_protection" {
  description = "Enable RDS deletion protection in production."
  type        = bool
  default     = true
}

variable "db_multi_az" {
  description = "Deploy RDS PostgreSQL across multiple Availability Zones."
  type        = bool
  default     = true
}

variable "checkpoint_db_instance_class" {
  description = "RDS PostgreSQL instance class for agent_worker LangGraph checkpoints."
  type        = string
  default     = "db.t4g.micro"
}

variable "checkpoint_db_allocated_storage" {
  description = "Initial checkpoint RDS storage in GiB."
  type        = number
  default     = 20
}

variable "checkpoint_db_max_allocated_storage" {
  description = "Maximum checkpoint RDS autoscaling storage in GiB."
  type        = number
  default     = 100
}

variable "checkpoint_db_name" {
  description = "PostgreSQL database name for LangGraph checkpoints."
  type        = string
  default     = "mcp_checkpoint"
}

variable "checkpoint_db_username" {
  description = "PostgreSQL master username for LangGraph checkpoints."
  type        = string
  default     = "mcp_checkpoint"
}

variable "checkpoint_db_backup_retention_days" {
  description = "Automated checkpoint RDS backup retention period in days."
  type        = number
  default     = 14
}

variable "checkpoint_db_deletion_protection" {
  description = "Enable checkpoint RDS deletion protection in production."
  type        = bool
  default     = true
}

variable "checkpoint_db_multi_az" {
  description = "Deploy checkpoint RDS PostgreSQL across multiple Availability Zones."
  type        = bool
  default     = true
}

variable "gateway_cpu" {
  description = "Fargate CPU units for the gateway task."
  type        = number
  default     = 512
}

variable "gateway_memory" {
  description = "Fargate memory (MiB) for the gateway task."
  type        = number
  default     = 1024
}

variable "gateway_desired_count" {
  description = "Desired number of gateway ECS tasks."
  type        = number
  default     = 2
}

variable "worker_cpu" {
  description = "Fargate CPU units for the agent_worker task."
  type        = number
  default     = 512
}

variable "worker_memory" {
  description = "Fargate memory (MiB) for the agent_worker task."
  type        = number
  default     = 1024
}

variable "worker_desired_count" {
  description = "Desired number of agent_worker ECS tasks."
  type        = number
  default     = 1
}

variable "mcp_server_cpu" {
  description = "Fargate CPU units for each south-network MCP tool server."
  type        = number
  default     = 256
}

variable "mcp_server_memory" {
  description = "Fargate memory (MiB) for each south-network MCP tool server."
  type        = number
  default     = 512
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention in days."
  type        = number
  default     = 30
}

variable "llm_primary_provider" {
  description = "Primary LLM provider for agent_worker (anthropic or gemini)."
  type        = string
  default     = "anthropic"
}

variable "llm_fallback_provider" {
  description = "Fallback LLM provider for agent_worker (gemini or anthropic)."
  type        = string
  default     = "gemini"
}

variable "jwt_issuer" {
  description = "Expected JWT issuer claim."
  type        = string
  default     = "mcp-guardrail"
}

variable "jwt_audience" {
  description = "Expected JWT audience claim."
  type        = string
  default     = "mcp-guardrail-gateway"
}

variable "github_backend" {
  description = "GitHub MCP server backend implementation ('mock' or 'live')."
  type        = string
  default     = "mock"

  validation {
    condition     = contains(["mock", "live"], var.github_backend)
    error_message = "github_backend must be either 'mock' or 'live'."
  }
}

variable "github_api_base_url" {
  description = "GitHub REST API v3 base URL (e.g., https://api.github.com or internal GHES URL)."
  type        = string
  default     = "https://api.github.com"
}

variable "github_timeout_seconds" {
  description = "Upstream request timeout in seconds for github-server."
  type        = number
  default     = 15
}

variable "github_max_diff_bytes" {
  description = "Maximum diff payload bytes read from GitHub before bounded truncation."
  type        = number
  default     = 131072
}

variable "github_max_response_bytes" {
  description = "Maximum JSON response bytes accepted by github-server."
  type        = number
  default     = 1048576
}

variable "logs_backend" {
  description = "Logs MCP server backend implementation ('mock', 'datadog', or 'opensearch')."
  type        = string
  default     = "mock"

  validation {
    condition     = contains(["mock", "datadog", "opensearch"], var.logs_backend)
    error_message = "logs_backend must be one of 'mock', 'datadog', or 'opensearch'."
  }
}

variable "logs_timeout_seconds" {
  description = "Upstream request timeout in seconds for logs-server."
  type        = number
  default     = 15
}

variable "logs_max_response_bytes" {
  description = "Maximum JSON response bytes accepted by logs-server."
  type        = number
  default     = 1048576
}

variable "datadog_site" {
  description = "Datadog site domain (e.g., datadoghq.com, datadoghq.eu)."
  type        = string
  default     = "datadoghq.com"
}

variable "datadog_api_base_url" {
  description = "Optional explicit Datadog Logs API base URL override."
  type        = string
  default     = ""
}

variable "datadog_lookback_hours" {
  description = "Default lookback window in hours for Datadog log searches."
  type        = number
  default     = 24
}

variable "opensearch_url" {
  description = "OpenSearch cluster base URL when logs_backend is 'opensearch'."
  type        = string
  default     = ""
}

variable "opensearch_index" {
  description = "OpenSearch index or index pattern when logs_backend is 'opensearch'."
  type        = string
  default     = "logs-*"
}

variable "anthropic_model" {
  description = "Anthropic Claude model identifier used by agent_worker."
  type        = string
  default     = "claude-sonnet-5-6"
}

variable "allow_mock_backends" {
  description = "Allow mock south backends in production (default false; fail-closed)."
  type        = bool
  default     = false
}

variable "policy_allowed_repos" {
  description = "Optional comma-separated owner/repo allowlist overriding github__* repo ABAC constraints."
  type        = string
  default     = ""
}

variable "policy_read_only_mode" {
  description = "When true, hides and denies all mutating/write MCP tools at the Gateway."
  type        = bool
  default     = false
}

variable "max_token_ttl_seconds" {
  description = "Maximum permitted JWT lifetime (exp - iat) enforced by Gateway."
  type        = number
  default     = 3600
}

variable "audit_retention_days" {
  description = "WORM retention period in days for audit chain-hash anchors (S3 Object Lock COMPLIANCE)."
  type        = number
  default     = 365

  validation {
    condition     = var.audit_retention_days >= 1 && var.audit_retention_days <= 3650
    error_message = "audit_retention_days must be between 1 and 3650."
  }
}

variable "enable_audit_worm_bucket" {
  description = "Provision S3 Object Lock COMPLIANCE bucket for WORM audit chain-hash anchoring."
  type        = bool
  default     = true
}

variable "enable_redis" {
  description = "Provision ElastiCache for Redis so all Gateway tasks share one rate limit and circuit breaker."
  type        = bool
  default     = false
}

variable "redis_node_type" {
  description = "ElastiCache node type when enable_redis is true."
  type        = string
  default     = "cache.t4g.small"
}

variable "alert_email" {
  description = "Email address for CloudWatch alarms. Leave empty to create no alarms."
  type        = string
  default     = ""
}
